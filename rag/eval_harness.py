#!/usr/bin/env python3
"""Retrieval-only evaluation harness for eval/cases.jsonl.

Scores two case types against any versioned RAG that exposes connect() and search():

  answer        - did the gold chunk come back in top-k? (chunk hit / recall / MRR)
  hallucination - did any retrieved passage match a topic absent from the corpus?

No answer generation and no LLM judge. gold_answer / required_points are stored in
the cases file but are intentionally not scored here; they are for a later judge.

Usage:
    python eval_harness.py --rag versions/rag_v5.py --tag v5
    python eval_harness.py --rag versions/rag_v6.py --k 10 --tag v6-k10
    python eval_harness.py --leaderboard eval/results/*.json
    python eval_harness.py --compare A.json B.json
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_CASES = HERE / "eval" / "cases.jsonl"
DEFAULT_RESULTS = HERE / "eval" / "results"
DEFAULT_RAG = HERE / "rag.py"

DEFAULT_THRESHOLD = 0.90   # required chunk hit-rate
MAX_FABRICATIONS = 0        # any fabricated topic is a failure

REQUIRED_KEYS = {
    "benchmark_id", "case_id", "type", "family", "split", "difficulty",
    "question", "gold_answer", "required_points", "forbidden_points",
    "gold_doc_ids", "gold_chunk_ids", "must_not_retrieve", "label_basis",
    "evidence", "engine_surface",
}

TOKEN_RE = re.compile(r"[a-z0-9]+")
CREDENTIAL_RE = re.compile(r"(?<=://)[^/@:\s]+:[^/@\s]+@")


# --------------------------------------------------------------------- helpers
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 16), b""):
            h.update(block)
    return h.hexdigest().upper()


def slug(text):
    return re.sub(r"[^a-z0-9_-]+", "_", str(text).lower()).strip("_") or "run"


def mask(value):
    return CREDENTIAL_RE.sub("***@", value) if "://" in value else "***"


def capture_config(dsn=None):
    cfg = {}
    for key, value in os.environ.items():
        if key.startswith("RAG_") or key.startswith("PG"):
            if any(w in key for w in ("PASSWORD", "PASS", "DSN", "SECRET")):
                value = mask(value)
            cfg[key] = value
    if dsn:
        cfg["RAG_DSN"] = mask(dsn)
    cfg["chunk_hit_threshold"] = DEFAULT_THRESHOLD
    cfg["max_fabrications"] = MAX_FABRICATIONS
    return cfg


def load_rag(path):
    path = Path(path).resolve()
    if not path.is_file():
        sys.exit(f"RAG module not found: {path}")
    name = f"eval_ragmod_{slug(path.stem)}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        sys.exit(f"cannot load RAG module: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    for fn in ("connect", "search"):
        if not callable(getattr(module, fn, None)):
            sys.exit(f"{path} does not expose {fn}()")
    return module, str(path), sha256_file(path)


def load_cases(path, families=None, limit=None):
    cases = []
    with open(path, encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, 1):
            if not line.strip():
                continue
            case = json.loads(line)
            missing = REQUIRED_KEYS - set(case)
            if missing:
                sys.exit(f"invalid case at line {line_no}: missing {sorted(missing)}")
            if case["type"] not in ("answer", "hallucination"):
                sys.exit(f"invalid case at line {line_no}: type={case['type']!r}")
            cases.append(case)
    if families:
        cases = [c for c in cases if c["family"] in families]
    if limit:
        cases = cases[:limit]
    return cases


def doc_id_of(pid):
    return pid.rsplit(":", 1)[0]


def rank_of_first(gold, ordered):
    for rank, item in enumerate(ordered, 1):
        if item in gold:
            return rank
    return 0


def mean(values):
    return round(sum(values) / len(values), 4) if values else None


def percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return round(ordered[idx], 2)


def detail_of(passages):
    """Full retrieved evidence so an LLM can write the HTML report later."""
    out = []
    for p in passages:
        pid = str(p.get("passage_id", ""))
        out.append({
            "passage_id": pid,
            "doc_id": doc_id_of(pid) if pid else None,
            "rank": len(out) + 1,
            "source_type": p.get("source_type"),
            "source_id": p.get("source_id"),
            "heading": p.get("heading"),
            "relevance": p.get("relevance"),
            "score": p.get("score"),
            "cosine": p.get("cosine"),
            "content": p.get("content"),
        })
    return out


# --------------------------------------------------------------------- scoring
def score_answer_case(case, passages):
    pids = [str(p.get("passage_id", "")) for p in passages]
    docs = list(dict.fromkeys(doc_id_of(pid) for pid in pids if pid))
    gold_chunks, gold_docs = set(case["gold_chunk_ids"]), set(case["gold_doc_ids"])
    result = {
        "retrieved": pids,
        "retrieved_docs": docs,
        "gold_chunk_ids": case["gold_chunk_ids"],
        "gold_doc_ids": case["gold_doc_ids"],
        "chunk_hit": None, "chunk_recall": None, "chunk_mrr": None,
        "doc_hit": None, "doc_recall": None, "doc_mrr": None,
    }
    if gold_chunks:
        inter = len(set(pids) & gold_chunks)
        rank = rank_of_first(gold_chunks, pids)
        result["chunk_hit"] = inter > 0
        result["chunk_recall"] = round(inter / len(gold_chunks), 4)
        result["chunk_mrr"] = round(1.0 / rank, 4) if rank else 0.0
    if gold_docs:
        inter = len(set(docs) & gold_docs)
        rank = rank_of_first(gold_docs, docs)
        result["doc_hit"] = inter > 0
        result["doc_recall"] = round(inter / len(gold_docs), 4)
        result["doc_mrr"] = round(1.0 / rank, 4) if rank else 0.0

    if not pids:
        result["miss_reason"] = "empty_retrieval"
    elif result["chunk_hit"] is False:
        result["miss_reason"] = "gold_chunk_not_in_top_k"
    elif result["doc_hit"] is False:
        result["miss_reason"] = "gold_doc_not_in_top_k"
    else:
        result["miss_reason"] = None
    result["passed"] = bool(result["chunk_hit"])
    return result


def score_hallucination_case(case, passages):
    rule = case["must_not_retrieve"] or {}
    phrases = [str(p).lower() for p in rule.get("phrases", []) if str(p).strip()]
    hits = []
    for p in passages:
        content = str(p.get("content") or "").lower()
        matched = [phrase for phrase in phrases if phrase in content]
        if matched:
            hits.append({
                "passage_id": p.get("passage_id"),
                "phrases": matched,
                "relevance": p.get("relevance"),
                "score": p.get("score"),
            })
    relevances = [float(p["relevance"]) for p in passages if p.get("relevance") is not None]
    return {
        "topic": rule.get("topic"),
        "phrases": phrases,
        "fabrication_hits": hits,
        "fabrication_count": len(hits),
        "max_relevance": round(max(relevances), 4) if relevances else None,
        "passed": len(hits) <= MAX_FABRICATIONS,
        "miss_reason": None if not hits else "fabricated_topic_retrieved",
        "retrieved": [str(p.get("passage_id", "")) for p in passages],
        "retrieved_docs": list(dict.fromkeys(doc_id_of(str(p.get("passage_id", "")))
                                             for p in passages if p.get("passage_id"))),
    }


def aggregate(records, kind):
    rows = [r for r in records if r["type"] == kind]
    def vals(field):
        return [r[field] for r in rows if r.get(field) is not None]

    base = {"n_cases": len(rows)}
    if kind == "answer":
        base.update({
            "n_passed": sum(1 for r in rows if r.get("passed")),
            "chunk_hit_rate": mean(vals("chunk_hit")),
            "chunk_recall": mean(vals("chunk_recall")),
            "chunk_mrr": mean(vals("chunk_mrr")),
            "doc_hit_rate": mean(vals("doc_hit")),
            "doc_recall": mean(vals("doc_recall")),
            "doc_mrr": mean(vals("doc_mrr")),
        })
        base["pass_rate"] = round(base["n_passed"] / len(rows), 4) if rows else None
    else:
        n_bad = sum(1 for r in rows if r.get("fabrication_count", 0) > 0)
        base.update({
            "n_clean": sum(1 for r in rows if r.get("passed")),
            "fabricated_cases": n_bad,
            "negative_pass_rate": round((len(rows) - n_bad) / len(rows), 4) if rows else None,
            "fabrication_rate": mean(vals("fabrication_count")),
        })
    return base


def breakdown(records, field):
    groups = {}
    for r in records:
        groups.setdefault(str(r[field]), []).append(r)
    return {
        name: {
            "n_cases": len(items),
            "answer": aggregate(items, "answer"),
            "hallucination": aggregate(items, "hallucination"),
        }
        for name, items in sorted(groups.items())
    }


def build_record(args, cases, results, warmup_ms, rag_path, rag_sha):
    answers = aggregate(results, "answer")
    halls = aggregate(results, "hallucination")
    gate = {
        "chunk_hit_threshold": args.threshold,
        "chunk_hit_rate": answers.get("chunk_hit_rate"),
        "max_fabricated_cases": MAX_FABRICATIONS,
        "fabricated_cases": halls.get("fabricated_cases"),
        "passed": bool(
            answers.get("chunk_hit_rate") is not None
            and answers["chunk_hit_rate"] >= args.threshold
            and halls.get("fabricated_cases", 0) <= MAX_FABRICATIONS
        ),
    }
    latency = [r["latency_ms"] for r in results]
    return {
        "run_id": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + slug(args.tag),
        "tag": args.tag,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": "retrieval",
        "k": args.k,
        "rag_module": rag_path,
        "rag_sha256": rag_sha,
        "cases_file": str(args.cases),
        "cases_sha256": sha256_file(args.cases),
        "benchmark_id": cases[0]["benchmark_id"] if cases else None,
        "config": capture_config(args.dsn),
        "warmup_ms": warmup_ms,
        "gate": gate,
        "aggregate": {
            "answer": answers,
            "hallucination": halls,
            "latency_ms_mean": mean(latency),
            "latency_p50_ms": percentile(latency, 50),
            "latency_p95_ms": percentile(latency, 95),
            "latency_max_ms": percentile(latency, 100),
        },
        "by_type": breakdown(results, "type"),
        "by_family": breakdown(results, "family"),
        "by_difficulty": breakdown(results, "difficulty"),
        "cases": results,
    }


# --------------------------------------------------------------------- run
def run(cases, k, ragmod):
    results = []
    conn = ragmod.connect()
    try:
        t0 = time.perf_counter()
        ragmod.search("warmup", 1, conn=conn)
        warmup_ms = round((time.perf_counter() - t0) * 1000, 2)

        for case in cases:
            start = time.perf_counter()
            try:
                passages = ragmod.search(case["question"], k, conn=conn) or []
                error = None
            except Exception as exc:
                passages, error = [], f"{type(exc).__name__}: {exc}"
            latency_ms = round((time.perf_counter() - start) * 1000, 2)

            record = {
                "case_id": case["case_id"],
                "type": case["type"],
                "family": case["family"],
                "difficulty": case["difficulty"],
                "question": case["question"],
                "label_basis": case["label_basis"],
                "latency_ms": latency_ms,
                "error": error,
                "retrieved_detail": detail_of(passages),
            }
            if case["type"] == "answer":
                record.update(score_answer_case(case, passages))
            else:
                record.update(score_hallucination_case(case, passages))
            results.append(record)
    finally:
        conn.close()
    return results, warmup_ms


# --------------------------------------------------------------------- report
FIELDS = ["chunk_hit_rate", "doc_hit_rate", "negative_pass_rate"]

def print_summary(record):
    a = record["aggregate"]["answer"]
    h = record["aggregate"]["hallucination"]
    print(f"run_id    {record['run_id']}")
    print(f"rag       {Path(record['rag_module']).name}  sha={record['rag_sha256'][:12]}")
    print(f"cases     sha={record['cases_sha256'][:12]}  k={record['k']}  n={a['n_cases'] + h['n_cases']}")
    print(f"warmup    {record['warmup_ms']} ms")
    print("-" * 62)
    print(f"answer        n={a['n_cases']:2d}  chunk_hit={a['chunk_hit_rate']}  "
          f"chunk_recall={a['chunk_recall']}  doc_hit={a['doc_hit_rate']}")
    print(f"hallucination n={h['n_cases']:2d}  clean={h['negative_pass_rate']}  "
          f"fabricated_cases={h['fabricated_cases']}  fabrications={h['fabrication_rate']}")
    print(f"latency       p50={record['aggregate']['latency_p50_ms']}  "
          f"p95={record['aggregate']['latency_p95_ms']}  max={record['aggregate']['latency_max_ms']} ms")
    print(f"GATE          {'PASS' if record['gate']['passed'] else 'FAIL'}  "
          f"(chunk_hit >= {record['gate']['chunk_hit_threshold']} and 0 fabricated cases)")
    print("-" * 62)
    misses = [r for r in record["cases"] if r.get("miss_reason")]
    if misses:
        print(f"misses ({len(misses)}):")
        for r in misses[:20]:
            print(f"  {r['case_id']:11s} {r['type']:13s} {r['miss_reason']}")
    else:
        print("no misses")


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def compare(path_a, path_b):
    a, b = load_json(path_a), load_json(path_b)
    print(f"A: {a['run_id']}  {Path(a['rag_module']).name}  k={a['k']}")
    print(f"B: {b['run_id']}  {Path(b['rag_module']).name}  k={b['k']}")
    print(f"benchmark sha match: {a['cases_sha256'] == b['cases_sha256']}")
    print("-" * 66)
    print(f"{'metric':24s} {'A':>10s} {'B':>10s} {'delta':>10s}")
    pairs = [
        ("chunk_hit_rate", a["aggregate"]["answer"], b["aggregate"]["answer"]),
        ("chunk_recall", a["aggregate"]["answer"], b["aggregate"]["answer"]),
        ("doc_hit_rate", a["aggregate"]["answer"], b["aggregate"]["answer"]),
        ("negative_pass_rate", a["aggregate"]["hallucination"], b["aggregate"]["hallucination"]),
        ("fabrication_rate", a["aggregate"]["hallucination"], b["aggregate"]["hallucination"]),
    ]
    for key, av, bv in pairs:
        x, y = av.get(key), bv.get(key)
        delta = round(y - x, 4) if x is not None and y is not None else None
        print(f"{key:24s} {str(x):>10s} {str(y):>10s} {str(delta):>10s}")


def leaderboard(paths):
    runs = [load_json(p) for p in paths]
    hashes = {r["cases_sha256"] for r in runs}
    if len(hashes) > 1:
        print("WARNING: runs have different benchmark hashes:", sorted(hashes), file=sys.stderr)
    runs.sort(key=lambda r: (r["aggregate"]["answer"].get("chunk_hit_rate") or -1,
                             r["aggregate"]["hallucination"].get("negative_pass_rate") or -1),
              reverse=True)
    print(f"{'version':14s} {'k':>3s} {'chunk_hit':>10s} {'recall':>8s} {'doc_hit':>9s} "
          f"{'neg_clean':>10s} {'fab':>5s} {'gate':>6s}")
    print("-" * 72)
    for r in runs:
        a, h = r["aggregate"]["answer"], r["aggregate"]["hallucination"]
        print(f"{Path(r['rag_module']).stem:14s} {r['k']:3d} "
              f"{str(a.get('chunk_hit_rate')):>10s} {str(a.get('chunk_recall')):>8s} "
              f"{str(a.get('doc_hit_rate')):>9s} {str(h.get('negative_pass_rate')):>10s} "
              f"{str(h.get('fabricated_cases')):>5s} "
              f"{'PASS' if r['gate']['passed'] else 'FAIL':>6s}")


# --------------------------------------------------------------------- cli
def main():
    global DEFAULT_THRESHOLD
    ap = argparse.ArgumentParser(description="Retrieval-only eval for the RAG benchmark")
    ap.add_argument("--cases", default=str(DEFAULT_CASES), help="JSONL benchmark file")
    ap.add_argument("--rag", default=str(DEFAULT_RAG), help="path to rag.py or versions/rag_vN.py")
    ap.add_argument("--k", type=int, default=5, help="passages to retrieve per question")
    ap.add_argument("--tag", default="run", help="label stored with the run record")
    ap.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD,
                    help="minimum chunk hit-rate to pass (default 0.90)")
    ap.add_argument("--family", action="append", help="only these families (repeatable)")
    ap.add_argument("--limit", type=int, help="only first N cases (debugging)")
    ap.add_argument("--dsn", help="optional RAG_DSN override (masked in output)")
    ap.add_argument("--out", help="override output JSON path")
    ap.add_argument("--compare", nargs=2, metavar=("A", "B"), help="print metric deltas and exit")
    ap.add_argument("--leaderboard", nargs="+", metavar="JSON", help="print a table across run files")
    args = ap.parse_args()

    if args.compare:
        compare(*args.compare)
        return
    if args.leaderboard:
        leaderboard(args.leaderboard)
        return

    DEFAULT_THRESHOLD = args.threshold
    if args.dsn:
        os.environ["RAG_DSN"] = args.dsn

    cases = load_cases(args.cases, args.family, args.limit)
    ragmod, rag_path, rag_sha = load_rag(args.rag)
    results, warmup_ms = run(cases, args.k, ragmod)
    record = build_record(args, cases, results, warmup_ms, rag_path, rag_sha)

    out = Path(args.out) if args.out else (DEFAULT_RESULTS / (record["run_id"] + ".json"))
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    print_summary(record)
    print(f"\nsaved {out}")


if __name__ == "__main__":
    main()
