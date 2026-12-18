#!/usr/bin/env python3
"""RAGAS-shaped eval harness for the RAG version files. Retrieval metrics run offline now;
generation/judge metrics (Faithfulness, Answer Relevancy, Answer Correctness) light up when a
local LLM is plugged into llm_adapter.py.

It only READS cases.jsonl and IMPORTS versions/rag_v*.py (read-only). It changes no other file.

Usage:
  python3 harness.py                         # all versions, k=5, cases.jsonl
  python3 harness.py --k 5 --versions rag_v5
  python3 harness.py --limit 5               # quick smoke test on 5 cases
  python3 harness.py --out results.csv

Metrics (per version):
  answer cases -------------------------------------------------------------
    hit@k           - gold document in the top-k (any)
    ctx_recall      - fraction of gold docs retrieved in top-k (coverage)
    MAP             - average precision of gold docs over the ranked list (RAGAS-ish context precision)
    MRR             - 1/rank of the first gold-doc hit
    nDCG@k          - rank-weighted gold-doc gain
    chunk_hit@k     - exact gold chunk id in the top-k (only meaningful at the benchmark chunk size)
  hallucination cases -----------------------------------------------------
    abstain_rate    - share where nothing was returned above must_not_retrieve.max_relevance
  LLM (only if llm_adapter.active()) --------------------------------------
    faithfulness, answer_relevancy, answer_correctness
"""
import os, sys, csv, json, math, argparse, importlib

HERE = os.path.dirname(os.path.abspath(__file__))
RAGDIR = os.path.dirname(HERE)                      # .../rag
sys.path.insert(0, os.path.join(RAGDIR, "versions"))
sys.path.insert(0, HERE)
import llm_adapter

VERSIONS = ["rag_v1", "rag_v2", "rag_v3", "rag_v4", "rag_v5", "rag_v6", "rag_v7", "rag_v8"]
LABEL = {"rag_v1": "vector only", "rag_v2": "+hybrid RRF", "rag_v3": "+per-type & weights",
         "rag_v4": "+cross-encoder", "rag_v5": "+heading (prod)", "rag_v6": "+BM25 keyword",
         "rag_v7": "decoupled: RRF rank + BM25 gate", "rag_v8": "multi-query (query rewrite)"}


# ---------------------------------------------------------------- retrieval metric helpers
def doc_ids_ranked(results):
    """ranked, de-duplicated list of 'source_type:source_id' (doc-level rank = first chunk of each doc)."""
    seen, out = set(), []
    for r in results:
        d = f'{r["source_type"]}:{r["source_id"]}'
        if d not in seen:
            seen.add(d); out.append(d)
    return out

def average_precision(ranked, gold):
    if not gold:
        return 0.0
    hits, ap = 0, 0.0
    for i, d in enumerate(ranked, 1):
        if d in gold:
            hits += 1
            ap += hits / i
    return ap / min(len(gold), len(ranked)) if hits else 0.0

def ndcg(ranked, gold, k):
    dcg = sum((1.0 / math.log2(i + 1)) for i, d in enumerate(ranked[:k], 1) if d in gold)
    idcg = sum(1.0 / math.log2(i + 1) for i in range(1, min(len(gold), k) + 1))
    return dcg / idcg if idcg else 0.0

def mrr(ranked, gold):
    for i, d in enumerate(ranked, 1):
        if d in gold:
            return 1.0 / i
    return 0.0


# ---------------------------------------------------------------- shared models (one load)
def load_versions(which):
    mods = {v: importlib.import_module(v) for v in which}
    base = mods[which[0]]
    shared_e = base.embedder()
    shared_r = None
    for v in which:
        m = mods[v]
        m._embedder = shared_e
        if hasattr(m, "reranker"):
            if shared_r is None:
                shared_r = m.reranker()
            m._reranker = shared_r
    return mods


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cases", nargs="?", default=os.path.join(HERE, "cases.jsonl"))
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--versions", default=",".join(VERSIONS))
    ap.add_argument("--limit", type=int, default=0, help="use only the first N cases (smoke test)")
    ap.add_argument("--out", default=None,
                    help="CSV path. Default: a unique timestamped file per run (preserves every run's data).")
    a = ap.parse_args()

    which = [v.strip() for v in a.versions.split(",") if v.strip()]
    if a.out is None:                                   # unique file per run so no run overwrites another
        import datetime
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        tag = "-".join(v.replace("rag_", "") for v in which)
        a.out = os.path.join(HERE, f"harness_{ts}_k{a.k}_{tag}.csv")
    cases = [json.loads(l) for l in open(a.cases, encoding="utf-8") if l.strip()]
    if a.limit:
        cases = cases[:a.limit]
    answer_cases = [c for c in cases if c.get("type") != "hallucination"]
    halluc_cases = [c for c in cases if c.get("type") == "hallucination"]

    mods = load_versions(which)
    use_llm = llm_adapter.active()

    rows = []
    for vi, v in enumerate(which, 1):
        conn = mods[v].connect()
        A = dict(hit=0, ctx_recall=0.0, MAP=0.0, MRR=0.0, ndcg=0.0, chunk=0)
        llm = dict(faith=0.0, relev=0.0, correct=0.0, n=0)
        print(f"[{vi}/{len(which)}] scoring {v}  ({len(answer_cases)} answer + {len(halluc_cases)} halluc) ...", file=sys.stderr, flush=True)
        try:
            for i, c in enumerate(answer_cases, 1):
                print(f"\r    {v}: answer {i}/{len(answer_cases)}   ", end="", file=sys.stderr, flush=True)
                res = mods[v].search(c["question"], a.k, conn=conn)
                ranked = doc_ids_ranked(res)
                gold = set(c.get("gold_doc_ids") or [])
                gchunks = set(c.get("gold_chunk_ids") or [])
                got_chunks = {r["passage_id"] for r in res}
                A["hit"] += 1 if (set(ranked) & gold) else 0
                A["ctx_recall"] += len(set(ranked) & gold) / len(gold) if gold else 0.0
                A["MAP"] += average_precision(ranked, gold)
                A["MRR"] += mrr(ranked, gold)
                A["ndcg"] += ndcg(ranked, gold, a.k)
                A["chunk"] += 1 if (got_chunks & gchunks) else 0
                if use_llm:
                    ctx = [r["content"] for r in res]
                    ans = llm_adapter.GENERATE(c["question"], ctx)
                    for key, metric in (("faith", "faithfulness"), ("relev", "answer_relevancy"), ("correct", "answer_correctness")):
                        llm[key] += llm_adapter.JUDGE(metric, question=c["question"], answer=ans, contexts=ctx,
                                                      ground_truth=c.get("gold_answer"),
                                                      required_points=c.get("required_points"),
                                                      forbidden_points=c.get("forbidden_points"))
                    llm["n"] += 1

            abstain = 0
            for j, c in enumerate(halluc_cases, 1):
                print(f"\r    {v}: halluc {j}/{len(halluc_cases)}   ", end="", file=sys.stderr, flush=True)
                res = mods[v].search(c["question"], a.k, conn=conn)
                thr = (c.get("must_not_retrieve") or {}).get("max_relevance", 0.5)
                scores = [r["relevance"] if r.get("relevance") is not None else r.get("cosine", 0.0) for r in res]
                top = max(scores) if scores else 0.0
                abstain += 1 if top < thr else 0       # correctly did NOT surface the forbidden topic confidently
        finally:
            conn.close()

        na = len(answer_cases) or 1
        nh = len(halluc_cases) or 1
        row = {
            "version": v, "label": LABEL.get(v, ""), "k": a.k,
            "n_answer": len(answer_cases),
            "hit@k": round(A["hit"] / na, 3),
            "ctx_recall": round(A["ctx_recall"] / na, 3),
            "MAP": round(A["MAP"] / na, 3),
            "MRR": round(A["MRR"] / na, 3),
            "nDCG@k": round(A["ndcg"] / na, 3),
            "chunk_hit@k": round(A["chunk"] / na, 3),
            "n_halluc": len(halluc_cases),
            "abstain_rate": round(abstain / nh, 3),
            "faithfulness": round(llm["faith"] / llm["n"], 3) if use_llm and llm["n"] else "",
            "answer_relevancy": round(llm["relev"] / llm["n"], 3) if use_llm and llm["n"] else "",
            "answer_correctness": round(llm["correct"] / llm["n"], 3) if use_llm and llm["n"] else "",
        }
        rows.append(row)
        print(f"\r    {v}: done  (hit@k {row['hit@k']}, abstain {row['abstain_rate']})            ", file=sys.stderr, flush=True)

    cols = list(rows[0].keys())
    with open(a.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols); w.writeheader(); w.writerows(rows)

    print(f"\nRAG eval  cases={len(cases)} (answer={len(answer_cases)}, halluc={len(halluc_cases)})  "
          f"k={a.k}  LLM={'ON' if use_llm else 'off (retrieval only)'}")
    print("-" * 92)
    hdr = f'{"version":8} {"hit@k":>6} {"ctxRec":>7} {"MAP":>6} {"MRR":>6} {"nDCG":>6} {"chunk":>6} {"abstain":>8}'
    print(hdr); print("-" * 92)
    for r in rows:
        print(f'{r["version"]:8} {r["hit@k"]:>6} {r["ctx_recall"]:>7} {r["MAP"]:>6} {r["MRR"]:>6} '
              f'{r["nDCG@k"]:>6} {r["chunk_hit@k"]:>6} {r["abstain_rate"]:>8}   {r["label"]}')
    print("-" * 92)
    if use_llm:
        print(f'{"version":8} {"faith":>6} {"relev":>6} {"correct":>8}   (LLM-as-judge)')
        print("-" * 92)
        for r in rows:
            print(f'{r["version"]:8} {str(r["faithfulness"]):>6} {str(r["answer_relevancy"]):>6} {str(r["answer_correctness"]):>8}')
        print("-" * 92)
    else:
        print("LLM metrics (faithfulness / answer_relevancy / answer_correctness) are blank until a local model is plugged into llm_adapter.py.")
    print(f"written: {a.out}")


if __name__ == "__main__":
    main()
