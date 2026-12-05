"""RAG v7 - split the two jobs: RERANKER ranks, BM25 abstains. Runs without rag.py.

In v4/v5/v6 the cross-encoder did BOTH jobs: it reordered the candidates (RANK) and its MIN_RELEVANCE
cutoff decided answer-or-abstain (GATE). v7 keeps the reranker for RANK but hands the GATE to BM25:

  RETRIEVE  vector HNSW (pgvector, semantic) + keyword GIN (Postgres full-text), fused by RRF.
  RANK      cross-encoder reranker (bge-reranker-base), content-only (like v4; heading input added
            noise and hurt the score, so it is dropped) - reorders the candidates, best first.
            (its normal job; NO relevance cutoff here anymore.)
  GATE      BM25 (rank_bm25, in Python) - the ONLY abstain signal: score the query against the whole
            corpus; if even the best lexical match is below BM25_GATE, the question is out-of-scope
            -> return []. The reranker no longer abstains.

So the reranker gives the best ORDER (quality for the LLM), and BM25 gives the yes/no ANSWER decision.
Because the reranker still reorders, recall tracks v5 (~0.76); what v7 tests is whether a cheap BM25
gate abstains as well as (or better than) the reranker's calibrated cutoff.

Caveat: BM25 is lexical + uncalibrated, so BM25_GATE must be TUNED on the 20 hallucination cases
(print best_bm25 for in-scope vs out-of-scope and pick the split).

The BM25 index is built ONCE per process from the chunks in Postgres (in memory); restart after
re-ingest. Chunking is identical to v1 (CHUNK_SIZE=1000 / CHUNK_OVERLAP=200).

Needs: pip install rank_bm25
CLI:  python rag_v7.py ingest ./documents [--prune] | search "question" [--k][--type][--full] | passage ID
"""
import os
import sys
import json
import re
import textwrap
from pathlib import Path

# --- hardcoded config (sandbox; read-only DB credentials) ------------------
os.environ.setdefault("HF_HOME", "/Users/mrunal.gangurde/models/hf")
os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
RAG_DSN = "postgresql://app_admin:app_admin@10.224.0.252:1465/cve_test"
# ---------------------------------------------------------------------------

import psycopg
from rank_bm25 import BM25Okapi
from langchain_huggingface import HuggingFaceEmbeddings
from langchain_text_splitters import MarkdownHeaderTextSplitter, RecursiveCharacterTextSplitter

MODEL = "BAAI/bge-large-en-v1.5"   # 1024-dim retrieval model
CHUNK_SIZE = 1000          # chunking: characters per chunk
CHUNK_OVERLAP =200        # chunking: overlap between neighbouring chunks

EXTENSIONS = {".md", ".txt", ".pdf", ".html", ".htm"}
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "  # bge: query side only
# v7 knobs
PER_TYPE = 10                        # candidates per type from each retrieval arm (vector + keyword)
RERANK_MODEL = "BAAI/bge-reranker-base"
BM25_GATE = 20.0                      # ABSTAIN if the best BM25 score for the query is below this.
                                     # TUNE on the 20 hallucination cases (see docstring).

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


def check_dimensions(conn):
    row = conn.execute("""
        SELECT atttypmod FROM pg_attribute
        WHERE attrelid = 'app.knowledge_chunk'::regclass AND attname = 'embedding'""").fetchone()
    if row is None:
        sys.exit("app.knowledge_chunk has no embedding column (install pgvector / run schema_rag_db.sql).")
    dims = len(embedder().embed_query("dimension check"))
    if row[0] != dims:
        sys.exit(f"Embedding column has {row[0]} dims but {MODEL} produces {dims}.")

# --------------------------------------------------------------- BM25 abstain index (in memory)
def _tok(s):
    return re.findall(r"[a-z0-9_]+", s.lower())


_bm25 = None       # BM25Okapi over the whole corpus - used ONLY as the abstain gate in v7
def bm25_index():
    """Build the BM25 index once from every chunk in the database (held in memory)."""
    global _bm25
    if _bm25 is None:
        with connect() as conn:
            rows = conn.execute("SELECT content FROM app.knowledge_chunk ORDER BY chunk_id").fetchall()
        _bm25 = BM25Okapi([_tok(r[0]) for r in rows])
    return _bm25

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
            chunks = split(text, looks_like_markdown(path, text))
            vectors = embedder().embed_documents([c for c, _ in chunks])
            with conn.transaction():
                for i, ((content, heading), vector) in enumerate(zip(chunks, vectors)):
                    conn.execute(UPSERT, dict(source_type=source_type, source_id=source_id, chunk_index=i,
                        content=content, model=MODEL, embedding=to_vector(vector),
                        metadata=json.dumps({"heading": heading, "file_type": path.suffix.lower().lstrip(".")})))
                conn.execute("DELETE FROM app.knowledge_chunk WHERE source_type=%s AND source_id=%s AND chunk_index>=%s",
                             (source_type, source_id, len(chunks)))
            print(f"stored {rel}: {len(chunks)} chunks")
        if prune:
            types = sorted({t for t, _ in seen} | {type_name(d.name) for d in root.iterdir() if d.is_dir()})
            for st, sid in conn.execute("SELECT DISTINCT source_type, source_id FROM app.knowledge_chunk WHERE source_type = ANY(%s)", (types,)).fetchall():
                if (st, sid) not in seen:
                    conn.execute("DELETE FROM app.knowledge_chunk WHERE source_type=%s AND source_id=%s", (st, sid))
                    print(f"pruned {st}/{sid}")
        conn.commit()

# --------------------------------------------------------------- retrieve: v7 = (HNSW+GIN) RRF -> reranker RANK -> BM25 GATE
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
       f.rrf::float AS rrf,
       round((1 - (k.embedding <=> %(e)s::vector))::numeric, 3)::float AS cosine
FROM fused f JOIN app.knowledge_chunk k ON k.chunk_id = f.chunk_id
"""


def search(query, k=5, source_type=None, conn=None):
    own = conn is None
    conn = conn or connect()
    try:
        cur = conn.execute(SEARCH, dict(query=query, e=to_vector(embedder().embed_query(QUERY_PREFIX + query)),
                                        t=source_type, per_type=PER_TYPE))
        cols = [c.name for c in cur.description]
        rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    finally:
        if own:
            conn.close()
    if not rows:
        return []

    # (1) RANK with the cross-encoder reranker (content-only, like v4 - heading input added noise and
    #     hurt the score, so it is dropped). No MIN_RELEVANCE cutoff here - the reranker only orders;
    #     it does not decide abstention anymore.
    relevance = reranker().predict([(query, r["content"]) for r in rows], batch_size=32)
    for r, rel in zip(rows, relevance):
        r["relevance"] = round(float(rel), 3)
    rows.sort(key=lambda r: r["relevance"], reverse=True)
    top = rows[:k]

    # (2) ABSTAIN GATE = BM25 (the ONLY abstain signal). Best lexical match weak -> out-of-scope -> [].
    best_bm25 = float(max(bm25_index().get_scores(_tok(query)), default=0.0))
    if best_bm25 < BM25_GATE:
        return []

    # (3) return the reranker-ranked top-k; expose scores for the CLI / harness.
    for r in top:
        r["bm25"] = round(best_bm25, 3)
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
    print(f'rel {rel}  bm25 {r.get("bm25", 0):.2f}  cos {r["cosine"]:.2f}  {r["passage_id"]}{head}')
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
            print("no passages (abstained - best BM25 below BM25_GATE)")
        for r in res:
            _emit(r, a.full)
    elif a.cmd == "passage":
        p = get_passage(a.passage_id)
        print(json.dumps(p, indent=2) if p else "not found")


if __name__ == "__main__":
    main()
