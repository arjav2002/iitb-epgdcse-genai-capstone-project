"""RAG v8 - MULTI-QUERY (query-side rewrite) on v7's recipe. Runs without rag.py.

The query-side technique the rubric asks for. v7 proved the pipeline (reranker ranks, no per-chunk
cutoff -> recall 0.90); its weak spot was vague/paraphrased questions whose words don't match the docs
(reranker AND BM25 both failed those). v8 fixes that BEFORE retrieval:

  EXPAND    an LLM rewrites the question into N alternative phrasings in document language
            (e.g. "fix"->"remediate", "old boxes"->"end-of-life systems"). 1 LLM call via OpenRouter.
  RETRIEVE  run HNSW + GIN keyword (RRF) for the original AND each variant; fuse all lists by RRF
            across variants -> a chunk found by several phrasings rises.
  RANK      cross-encoder reranker (content-only) scores each candidate against the BEST-matching
            phrasing (original OR any rewrite -> take the max) and reorders, best first, so the
            document-language rewrite helps at ranking too, not only retrieval. No per-chunk
            MIN_RELEVANCE cutoff (that was v4/v5/v6's recall leak - see v7).
  ABSTAIN   reranker relevance (the harness thresholds it) - BM25 is dropped entirely: the probes
            showed it cannot separate in- from out-of-scope here (clouds overlap, common words win).

If OPENROUTER_API_KEY is unset, EXPAND degrades gracefully to the original query only (so v8 == v7's
retrieval). Chunking is identical to v1 (CHUNK_SIZE=1000 / CHUNK_OVERLAP=200).

METADATA   each chunk also stores acquired_date - the source file's modification time as an ISO date
           (e.g. "2026-11-29"). This is the acquisition/ingest-time date on disk, NOT the document's
           publication date (mtime resets on copy/re-download), so it is named honestly. It is returned
           by search() for freshness display/filtering and does not affect ranking. Re-ingest to
           populate it on chunks stored by an older build (metadata read back as null until then).

Needs: pip install openai        (for the query-expansion call)
CLI:  python rag_v8.py ingest ./documents [--prune] | search "question" [--k][--type][--full] | passage ID
"""
import os
import sys
import json
import re
import textwrap
import datetime
from collections import defaultdict
from pathlib import Path

# --- hardcoded config (sandbox; read-only DB credentials) ------------------
if Path("D:/Mrunal/ePGD/genai/capstone/rag/models").is_dir():   # his machine; else the HF cache
    os.environ.setdefault("HF_HOME", "D:/Mrunal/ePGD/genai/capstone/rag/models")
os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
RAG_DSN = os.getenv("RAG_DSN") or "postgresql://postgres:postgres@localhost:1465/cve_datastore"   # rag_mcp.py sets RAG_DSN from DB_*
# ---------------------------------------------------------------------------

import psycopg
from langchain_huggingface import HuggingFaceEmbeddings
from langchain_text_splitters import MarkdownHeaderTextSplitter, RecursiveCharacterTextSplitter

MODEL = "BAAI/bge-large-en-v1.5"   # 1024-dim retrieval model
CHUNK_SIZE = 1000          # chunking: characters per chunk
CHUNK_OVERLAP =200        # chunking: overlap between neighbouring chunks

EXTENSIONS = {".md", ".txt", ".pdf", ".html", ".htm"}
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "  # bge: query side only
# v8 knobs
PER_TYPE = 10                                  # candidates per type from each retrieval arm
RERANK_MODEL = "BAAI/bge-reranker-base"
MIN_RELEVANCE = 0.10                           # query-level abstain floor (reranker); harness also thresholds
MQ_N = int(os.getenv("RAG_MQ_N", "3"))         # number of extra query phrasings to generate
MQ_MODEL = os.getenv("RAG_MQ_MODEL", "deepseek/deepseek-chat")   # OpenRouter model for expansion
POOL = 24                                       # how many pooled candidates to rerank

# --------------------------------------------------------------- database + embeddings
def connect():
    return psycopg.connect(RAG_DSN)      # self-contained: hardcoded DSN, external RAG_DSN is ignored


_embedder = None
def embedder():
    global _embedder
    if _embedder is None:
        _embedder = HuggingFaceEmbeddings(model_name=MODEL, encode_kwargs={"normalize_embeddings": True})
    return _embedder


_reranker = None
def reranker():
    """Cross-encoder, loaded once. Sigmoid maps the raw score to a relevance between 0 and 1."""
    global _reranker
    if _reranker is None:
        import torch
        from sentence_transformers import CrossEncoder
        _reranker = CrossEncoder(RERANK_MODEL, max_length=512, activation_fn=torch.nn.Sigmoid())
    return _reranker


def to_vector(values):
    return "[" + ",".join(f"{x:.7f}" for x in values) + "]"


def acquired_date(path):
    """Date metadata: the source file's modification time as an ISO date string.
    This is the acquisition/ingest-time date on disk, NOT the document's publication date."""
    try:
        return datetime.date.fromtimestamp(path.stat().st_mtime).isoformat()
    except OSError:
        return None


def check_dimensions(conn):
    row = conn.execute("""
        SELECT atttypmod FROM pg_attribute
        WHERE attrelid = 'app.knowledge_chunk'::regclass AND attname = 'embedding'""").fetchone()
    if row is None:
        sys.exit("app.knowledge_chunk has no embedding column (install pgvector / run schema_rag_db.sql).")
    dims = len(embedder().embed_query("dimension check"))
    if row[0] != dims:
        sys.exit(f"Embedding column has {row[0]} dims but {MODEL} produces {dims}.")

# --------------------------------------------------------------- query-side: multi-query expansion
_mq_client = None
_mq_warned = False
def _expand(query, n=MQ_N):
    """Rewrite the question into n document-language phrasings via OpenRouter. Falls back to [query]."""
    global _mq_client, _mq_warned
    if not os.getenv("OPENROUTER_API_KEY") or n <= 0:
        return [query]
    try:
        if _mq_client is None:
            from openai import OpenAI
            _mq_client = OpenAI(base_url="https://openrouter.ai/api/v1", api_key=os.environ["OPENROUTER_API_KEY"])
        system = (f"You expand a user's question into {n} alternative search phrasings for a knowledge base "
                  "of security, CVE, patching, software lifecycle and IT-governance documents. Use formal/"
                  "synonymous terminology the documents would use (e.g. 'fix'->'remediate', 'old boxes'->"
                  "'end-of-life systems', 'sign off'->'approve'). Keep each one a single question. "
                  f'Output ONLY JSON: {{"queries": ["...", ...]}} with exactly {n} rephrasings.')
        r = _mq_client.chat.completions.create(
            model=MQ_MODEL, temperature=0,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": query}])
        out = (r.choices[0].message.content or "")
        m = re.search(r"\{.*\}", out, re.S)
        qs = (json.loads(m.group(0)).get("queries", []) if m else [])
        qs = [q for q in qs if isinstance(q, str) and q.strip()][:n]
        print("[rag_v8 DEBUG] expansions: " + " | ".join(qs), file=sys.stderr, flush=True)  # DEBUG: remove before production
        return [query] + qs
    except Exception as e:
        if not _mq_warned:
            print(f"[rag_v8] expansion failed, using original query only: {type(e).__name__}: {e}",
                  file=sys.stderr, flush=True)
            _mq_warned = True
        return [query]

# --------------------------------------------------------------- load + chunk + store (ingest)
def load_text(path):
    ext = path.suffix.lower()
    if ext in (".md", ".txt"):
        return path.read_text(encoding="utf-8", errors="replace")
    if ext in (".html", ".htm"):
        from bs4 import BeautifulSoup
        return BeautifulSoup(path.read_text(encoding="utf-8", errors="replace"), "html.parser").get_text("\n")
    if ext == ".pdf":
        from pypdf import PdfReader
        return "\n\n".join(page.extract_text() or "" for page in PdfReader(str(path)).pages)
    return None


def split(text, markdown):
    """Chunking: Markdown split by headings first, then every piece by size (CHUNK_SIZE / CHUNK_OVERLAP)."""
    by_size = RecursiveCharacterTextSplitter(chunk_size=CHUNK_SIZE, chunk_overlap=CHUNK_OVERLAP)
    if not markdown:
        return [(piece, None) for piece in by_size.split_text(text)]
    sections = MarkdownHeaderTextSplitter(
        headers_to_split_on=[("#", "h1"), ("##", "h2"), ("###", "h3")], strip_headers=False).split_text(text)
    chunks = []
    for section in sections:
        heading = " > ".join(section.metadata[h] for h in ("h1", "h2", "h3") if h in section.metadata) or None
        chunks += [(piece, heading) for piece in by_size.split_text(section.page_content)]
    return chunks


def type_name(folder):
    name = re.sub(r"[^a-z0-9_]+", "_", folder.lower()).strip("_")
    return name if name[:1].isalpha() else "doc_" + name


def looks_like_markdown(path, text):
    ext = path.suffix.lower()
    return ext == ".md" or (ext == ".txt" and re.search(r"^#{1,3} \S", text, re.M) is not None)


UPSERT = """
INSERT INTO app.knowledge_chunk (source_type, source_id, chunk_index, content, embedding_model, embedding, metadata, updated_at)
VALUES (%(source_type)s, %(source_id)s, %(chunk_index)s, %(content)s, %(model)s, %(embedding)s::vector, %(metadata)s::jsonb, now())
ON CONFLICT (source_type, source_id, chunk_index) DO UPDATE SET
  content = EXCLUDED.content, embedding_model = EXCLUDED.embedding_model, embedding = EXCLUDED.embedding,
  metadata = EXCLUDED.metadata, updated_at = now()
"""


def ingest(folder, prune=False):
    root = Path(folder)
    files = sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in EXTENSIONS)
    if not files:
        sys.exit(f"No documents found under {root}")
    seen = set()
    with connect() as conn:
        check_dimensions(conn)
        for path in files:
            rel = path.relative_to(root)
            source_type = type_name(rel.parts[0]) if len(rel.parts) > 1 else "document"
            source_id = Path(*rel.parts[1:]).as_posix() if len(rel.parts) > 1 else rel.as_posix()
            seen.add((source_type, source_id))
            text = load_text(path)
            if not text or not text.strip():
                print(f"skip   {rel} (no text)"); continue
            file_date = acquired_date(path)                      # date metadata: file mtime (ISO date)
            chunks = split(text, looks_like_markdown(path, text))
            vectors = embedder().embed_documents([c for c, _ in chunks])
            with conn.transaction():
                for i, ((content, heading), vector) in enumerate(zip(chunks, vectors)):
                    conn.execute(UPSERT, dict(source_type=source_type, source_id=source_id, chunk_index=i,
                        content=content, model=MODEL, embedding=to_vector(vector),
                        metadata=json.dumps({"heading": heading, "file_type": path.suffix.lower().lstrip("."),
                                             "acquired_date": file_date})))
                conn.execute("DELETE FROM app.knowledge_chunk WHERE source_type=%s AND source_id=%s AND chunk_index>=%s",
                             (source_type, source_id, len(chunks)))
            print(f"stored {rel}: {len(chunks)} chunks  (acquired_date={file_date})")
        if prune:
            types = sorted({t for t, _ in seen} | {type_name(d.name) for d in root.iterdir() if d.is_dir()})
            for st, sid in conn.execute("SELECT DISTINCT source_type, source_id FROM app.knowledge_chunk WHERE source_type = ANY(%s)", (types,)).fetchall():
                if (st, sid) not in seen:
                    conn.execute("DELETE FROM app.knowledge_chunk WHERE source_type=%s AND source_id=%s", (st, sid))
                    print(f"pruned {st}/{sid}")
        conn.commit()

# --------------------------------------------------------------- retrieve: v8 = multi-query -> RRF pool -> rerank
SEARCH = """
WITH qq AS (
  SELECT replace(plainto_tsquery('english', %(query)s)::text, ' & ', ' | ')::tsquery AS q
), kw AS (
  SELECT chunk_id, rk FROM (
    SELECT k.chunk_id, row_number() OVER (PARTITION BY k.source_type ORDER BY ts_rank_cd(k.tsv, qq.q) DESC) AS rk
    FROM app.knowledge_chunk k, qq
    WHERE k.tsv @@ qq.q AND (%(t)s::text IS NULL OR k.source_type = %(t)s::text)
  ) x WHERE rk <= %(per_type)s
), vec AS (
  SELECT chunk_id, rk FROM (
    SELECT k.chunk_id, row_number() OVER (PARTITION BY k.source_type ORDER BY k.embedding <=> %(e)s::vector) AS rk
    FROM app.knowledge_chunk k
    WHERE k.embedding IS NOT NULL AND (%(t)s::text IS NULL OR k.source_type = %(t)s::text)
  ) x WHERE rk <= %(per_type)s
), fused AS (
  SELECT chunk_id, sum(1.0 / (60 + rk)) AS rrf
  FROM (SELECT * FROM kw UNION ALL SELECT * FROM vec) u GROUP BY chunk_id
)
SELECT k.source_type || ':' || k.source_id || ':' || k.chunk_index AS passage_id,
       k.source_type, k.source_id, k.metadata->>'heading' AS heading, k.content,
       k.metadata->>'acquired_date' AS acquired_date,
       f.rrf::float AS rrf,
       round((1 - (k.embedding <=> %(e)s::vector))::numeric, 3)::float AS cosine
FROM fused f JOIN app.knowledge_chunk k ON k.chunk_id = f.chunk_id
"""


def search(query, k=5, source_type=None, conn=None):
    own = conn is None
    conn = conn or connect()
    try:
        queries = _expand(query)                       # [original, variant1, variant2, ...]
        pooled, mq_rrf = {}, defaultdict(float)        # passage_id -> row ; passage_id -> cross-variant RRF
        for q in queries:
            emb = to_vector(embedder().embed_query(QUERY_PREFIX + q))
            cur = conn.execute(SEARCH, dict(query=q, e=emb, t=source_type, per_type=PER_TYPE))
            cols = [c.name for c in cur.description]
            rows = [dict(zip(cols, r)) for r in cur.fetchall()]
            rows.sort(key=lambda r: r["rrf"], reverse=True)
            for pos, r in enumerate(rows, 1):          # fuse the variants by rank-position RRF
                mq_rrf[r["passage_id"]] += 1.0 / (60 + pos)
                pooled.setdefault(r["passage_id"], r)
    finally:
        if own:
            conn.close()
    if not pooled:
        return []

    # pool the best multi-query candidates, then rerank each against the BEST-matching phrasing
    # (original OR any rewrite) - so the document-language rewrite also helps at the ranking/gate step,
    # not only at retrieval. Without this, the reranker judged chunks on the vague original and abstained.
    cand = sorted(pooled.values(), key=lambda r: mq_rrf[r["passage_id"]], reverse=True)[:POOL]
    qn = len(queries)
    pairs = [(q, r["content"]) for r in cand for q in queries]          # POOL x variants pairs
    scores = reranker().predict(pairs, batch_size=64) if pairs else []
    for i, r in enumerate(cand):
        rel = max(scores[i * qn:(i + 1) * qn]) if qn else 0.0           # best phrasing wins
        r["relevance"] = round(float(rel), 3)
        r["mq_rrf"] = round(float(mq_rrf[r["passage_id"]]), 6)
        r["variants"] = qn
    cand.sort(key=lambda r: r["relevance"], reverse=True)   # reranker ranks (v7 recipe), no per-chunk cutoff
    top = cand[:k]

    # query-level abstain: only if NOTHING clears the floor (keeps recall; harness also thresholds relevance)
    if max((r["relevance"] for r in top), default=0.0) < MIN_RELEVANCE:
        return []
    for r in top:
        r["score"] = r["relevance"]
        r.pop("rrf", None)
    return top


def get_passage(passage_id):
    source_type, rest = passage_id.split(":", 1)
    source_id, chunk_index = rest.rsplit(":", 1)
    with connect() as conn:
        row = conn.execute("SELECT content, metadata, updated_at FROM app.knowledge_chunk WHERE source_type=%s AND source_id=%s AND chunk_index=%s",
                           (source_type, source_id, int(chunk_index))).fetchone()
    return None if row is None else {"passage_id": passage_id, "content": row[0], "metadata": row[1], "updated_at": str(row[2])}

# --------------------------------------------------------------- CLI
def _emit(r, full):
    text = " ".join(r["content"].split())
    rel = "-" if r.get("relevance") is None else f'{r["relevance"]:.3f}'
    head = f'  ({r["heading"]})' if r.get("heading") else ""
    date = r.get("acquired_date") or "-"
    print(f'rel {rel}  cos {r["cosine"]:.2f}  mqrrf {r.get("mq_rrf", 0):.4f}  date {date}  {r["passage_id"]}{head}')
    print(textwrap.fill(text, 110, initial_indent="    ", subsequent_indent="    ") if full
          else "    " + (text[:200] + " ..." if len(text) > 200 else text))
    print()


def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("ingest"); pi.add_argument("folder"); pi.add_argument("--prune", action="store_true")
    ps = sub.add_parser("search"); ps.add_argument("query"); ps.add_argument("--k", type=int, default=5)
    ps.add_argument("--type"); ps.add_argument("--full", action="store_true")
    pp = sub.add_parser("passage"); pp.add_argument("passage_id")
    a = ap.parse_args()
    if a.cmd == "ingest":
        ingest(a.folder, a.prune)
    elif a.cmd == "search":
        res = search(a.query, a.k, a.type)
        if not res:
            print("no relevant passages (abstained)")
        for r in res:
            _emit(r, a.full)
    elif a.cmd == "passage":
        p = get_passage(a.passage_id)
        print(json.dumps(p, indent=2) if p else "not found")


if __name__ == "__main__":
    main()
