"""Minimal document RAG for the CVE engine, stored in PostgreSQL (app.knowledge_chunk + pgvector).

Follows the RAG Basics notebook (load -> split -> embed -> store -> retrieve -> generate), but stores the
vectors in the project database instead of Chroma, and searches with keyword + vector search (hybrid, RRF).

Documents live in one folder, one sub-folder per document type:
    documents/runbook/jenkins-upgrade.md
    documents/policy/patch-sla.md
    documents/incident/2026-03-kafka-lag.md
The sub-folder name becomes source_type; passage IDs look like  runbook:jenkins-upgrade.md:2

Connection: standard PostgreSQL environment variables (PGHOST, PGPORT, PGDATABASE, PGUSER, PGPASSWORD)
or RAG_DSN="postgresql://user@host:port/db". Never put passwords in this file.

Search (no --type needed):
  1. candidates  - each document type gives its best keyword and vector matches (RAG_PER_TYPE, default 10)
  2. rerank      - a cross-encoder reads the question with each candidate and scores relevance 0..1
                   (RAG_RERANK_MODEL, default cross-encoder/ms-marco-MiniLM-L-6-v2; "" = off, use RRF order)
  3. cut off     - candidates below RAG_MIN_RELEVANCE (default 0.10) are dropped, so 0..k passages come back
  4. order       - relevance x type weight (RAG_TYPE_WEIGHTS, default "sops=1.1,policy=1.05,lifecycle=1.0",
                   a small tie-breaker so own SOPs win when equally relevant)
  5. reserve     - at least RAG_RESERVE (default 2) of the k slots are kept for own docs
                   (RAG_RESERVE_TYPES, default "sops,policy"), if any are above the cut-off, so a reply
                   carries our own process/owners/CRs alongside the vendor steps. The reranker also reads
                   each chunk's heading, so a generic clause under a telling title ranks fairly.

Usage:
    python rag.py ingest ./documents [--prune]        # load, split, embed and store (re-runnable)
    python rag.py search "how do we patch jenkins" [--k 5] [--type runbook] [--full]
    python rag.py passage "runbook:jenkins-upgrade.md:2"
    python rag.py ask "How do we patch Jenkins?" [--k 5] [--llm]
    python rag.py eval questions.jsonl [--k 5]         # Recall@k; one JSON per line:
                                                       # {"question": "...", "expected": ["runbook:x.md:0"]}
First time only (psql):  \\i rag/schema_rag.sql   (sets the embedding size to the model's, default 768)
"""
import argparse
import json
import os
import re
import sys
import textwrap
from pathlib import Path

import psycopg
from langchain_huggingface import HuggingFaceEmbeddings
from langchain_text_splitters import MarkdownHeaderTextSplitter, RecursiveCharacterTextSplitter

#MODEL = os.getenv("RAG_EMBED_MODEL", "sentence-transformers/all-mpnet-base-v2")   # 768 dims, as in the notebook
MODEL = os.getenv("RAG_EMBED_MODEL", "BAAI/bge-large-en-v1.5")   # 1024-dim retrieval model
CHUNK_SIZE = int(os.getenv("RAG_CHUNK_SIZE", "1000"))
CHUNK_OVERLAP = int(os.getenv("RAG_CHUNK_OVERLAP", "200"))
EXTENSIONS = {".md", ".txt", ".pdf", ".html", ".htm"}
QUERY_PREFIX = os.getenv("RAG_QUERY_PREFIX", "Represent this sentence for searching relevant passages: ")
# Search settings (see the top of this file). Unknown document types get weight 1.0.
PER_TYPE = int(os.getenv("RAG_PER_TYPE", "10"))        # keyword and vector candidates taken from each type
RERANK_MODEL = os.getenv("RAG_RERANK_MODEL", "cross-encoder/ms-marco-MiniLM-L-6-v2")

MIN_RELEVANCE = float(os.getenv("RAG_MIN_RELEVANCE", "0.10"))
RESERVE_TYPES = [t.strip() for t in os.getenv("RAG_RESERVE_TYPES", "sops,policy").split(",") if t.strip()]
RESERVE = int(os.getenv("RAG_RESERVE", "2"))           # keep at least this many slots for RESERVE_TYPES (own docs)
TYPE_WEIGHTS = {t.strip(): float(w) for t, w in (pair.split("=") for pair in
                os.getenv("RAG_TYPE_WEIGHTS", "sops=1.1,policy=1.05,lifecycle=1.0").split(",") if "=" in pair)}

# ----------------------------------------------------------------------------- database and embeddings
def connect():
    return psycopg.connect(os.getenv("RAG_DSN", ""))          # "" = use the PG* environment variables


_embedder = None
def embedder():
    global _embedder
    if _embedder is None:
        _embedder = HuggingFaceEmbeddings(model_name=MODEL, encode_kwargs={"normalize_embeddings": True})
    return _embedder


_reranker = None
def reranker():
    """Cross-encoder, loaded once. Sigmoid turns its raw score into a relevance between 0 and 1."""
    global _reranker
    if _reranker is None and RERANK_MODEL:
        import torch
        from sentence_transformers import CrossEncoder
        _reranker = CrossEncoder(RERANK_MODEL, max_length=512, activation_fn=torch.nn.Sigmoid())
    return _reranker


def to_vector(values):
    return "[" + ",".join(f"{x:.7f}" for x in values) + "]"


def check_dimensions(conn):
    """Stop early if the database column and the embedding model have different sizes."""
    row = conn.execute("""
        SELECT atttypmod FROM pg_attribute
        WHERE attrelid = 'app.knowledge_chunk'::regclass AND attname = 'embedding'""").fetchone()
    if row is None:
        sys.exit("app.knowledge_chunk has no embedding column: install pgvector and run setup / schema_rag.sql.")
    model_dims = len(embedder().embed_query("dimension check"))
    if row[0] != model_dims:
        sys.exit(f"Embedding column has {row[0]} dimensions but {MODEL} produces {model_dims}. "
                 f"In psql run:  \\set dims {model_dims}  then  \\i rag/schema_rag.sql")

# ----------------------------------------------------------------------------- 1. load
def load_text(path: Path):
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

# ----------------------------------------------------------------------------- 2. split
def split(text: str, markdown: bool):
    """Markdown is split by headings first, then every piece by size. Returns [(chunk_text, heading)]."""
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

def type_name(folder: str) -> str:
    """Folder name -> source_type: lower case, letters/digits/underscore only (e.g. 'SOPs' -> 'sops')."""
    name = re.sub(r"[^a-z0-9_]+", "_", folder.lower()).strip("_")
    return name if name[:1].isalpha() else "doc_" + name


def looks_like_markdown(path: Path, text: str) -> bool:
    """.md files, and .txt files written with Markdown headings (# Title / ## Clause)."""
    ext = path.suffix.lower()
    return ext == ".md" or (ext == ".txt" and re.search(r"^#{1,3} \S", text, re.M) is not None)

# ----------------------------------------------------------------------------- 3 + 4. embed and store
UPSERT = """
INSERT INTO app.knowledge_chunk (source_type, source_id, chunk_index, content, embedding_model, embedding, metadata, updated_at)
VALUES (%(source_type)s, %(source_id)s, %(chunk_index)s, %(content)s, %(model)s, %(embedding)s::vector, %(metadata)s::jsonb, now())
ON CONFLICT (source_type, source_id, chunk_index) DO UPDATE SET
  content = EXCLUDED.content, embedding_model = EXCLUDED.embedding_model, embedding = EXCLUDED.embedding,
  metadata = EXCLUDED.metadata, updated_at = now()
"""


def ingest(folder: str, prune: bool = False):
    root = Path(folder)
    files = sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in EXTENSIONS)
    if not files:
        sys.exit(f"No documents ({', '.join(sorted(EXTENSIONS))}) found under {root}")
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
                print(f"skip   {rel} (no text)")
                continue
            chunks = split(text, looks_like_markdown(path, text))
            vectors = embedder().embed_documents([c for c, _ in chunks])
            with conn.transaction():
                for i, ((content, heading), vector) in enumerate(zip(chunks, vectors)):
                    conn.execute(UPSERT, dict(
                        source_type=source_type, source_id=source_id, chunk_index=i, content=content, model=MODEL,
                        embedding=to_vector(vector),
                        metadata=json.dumps({"heading": heading, "file_type": path.suffix.lower().lstrip(".")})))
                # the document got shorter: drop its old trailing chunks
                conn.execute("DELETE FROM app.knowledge_chunk WHERE source_type = %s AND source_id = %s AND chunk_index >= %s",
                             (source_type, source_id, len(chunks)))
            print(f"stored {rel}: {len(chunks)} chunks")
        if prune:   # documents deleted from the folder: remove their chunks (only for the document types in the folder)
            types = sorted({t for t, _ in seen} | {type_name(d.name) for d in root.iterdir() if d.is_dir()})
            rows = conn.execute("SELECT DISTINCT source_type, source_id FROM app.knowledge_chunk WHERE source_type = ANY(%s)",
                                (types,)).fetchall()
            for source_type, source_id in rows:
                if (source_type, source_id) not in seen:
                    conn.execute("DELETE FROM app.knowledge_chunk WHERE source_type = %s AND source_id = %s",
                                 (source_type, source_id))
                    print(f"pruned {source_type}/{source_id}")
        conn.commit()

# ----------------------------------------------------------------------------- 5. retrieve (hybrid: keyword + vector, RRF)
SEARCH = """
WITH qq AS (
  -- any word may match (OR); plainto_tsquery alone would need ALL words in one chunk
  SELECT replace(plainto_tsquery('english', %(query)s)::text, ' & ', ' | ')::tsquery AS q
), kw AS (                       -- best keyword matches within each document type
  SELECT chunk_id, rk FROM (
    SELECT k.chunk_id,
           row_number() OVER (PARTITION BY k.source_type ORDER BY ts_rank_cd(k.tsv, qq.q) DESC) AS rk
    FROM app.knowledge_chunk k, qq
    WHERE k.tsv @@ qq.q AND (%(source_type)s::text IS NULL OR k.source_type = %(source_type)s::text)
  ) x WHERE rk <= %(per_type)s
), vec AS (                      -- closest embeddings within each document type
  SELECT chunk_id, rk FROM (
    SELECT k.chunk_id,
           row_number() OVER (PARTITION BY k.source_type ORDER BY k.embedding <=> %(embedding)s::vector) AS rk
    FROM app.knowledge_chunk k
    WHERE k.embedding IS NOT NULL AND (%(source_type)s::text IS NULL OR k.source_type = %(source_type)s::text)
  ) x WHERE rk <= %(per_type)s
), fused AS (                    -- Reciprocal Rank Fusion (used for the order only if reranking is off)
  SELECT chunk_id, sum(1.0 / (60 + rk)) AS rrf
  FROM (SELECT * FROM kw UNION ALL SELECT * FROM vec) u
  GROUP BY chunk_id
)
SELECT k.source_type || ':' || k.source_id || ':' || k.chunk_index AS passage_id,
       k.source_type, k.source_id, k.metadata->>'heading' AS heading, k.content,
       f.rrf::float AS rrf,
       round((1 - (k.embedding <=> %(embedding)s::vector))::numeric, 3)::float AS cosine
FROM fused f JOIN app.knowledge_chunk k ON k.chunk_id = f.chunk_id
"""


def search(query: str, k: int = 5, source_type: str = None, conn=None):
    """Top passages for the question: [{passage_id, score, relevance, cosine, source_type, source_id, heading, content}].
    Returns fewer than k (or none) when nothing is relevant enough."""
    own = conn is None
    conn = conn or connect()
    try:
        cur = conn.execute(SEARCH, dict(query=query, embedding=to_vector(embedder().embed_query(QUERY_PREFIX + query)),
                                        source_type=source_type, per_type=PER_TYPE))
        cols = [c.name for c in cur.description]
        rows = [dict(zip(cols, row)) for row in cur.fetchall()]
    finally:
        if own:
            conn.close()
    if not rows:
        return []
    model = reranker()
    if model is not None:
        relevance = model.predict([(query, (r["heading"] + "\n" + r["content"]) if r["heading"] else r["content"])
                                   for r in rows], batch_size=32)
        for r, rel in zip(rows, relevance):
            r["relevance"] = round(float(rel), 3)
        rows = [r for r in rows if r["relevance"] >= MIN_RELEVANCE]
        for r in rows:
            r["score"] = round(r["relevance"] * TYPE_WEIGHTS.get(r["source_type"], 1.0), 3)
    else:                                        # no reranker: RRF order with type weights, no cut-off
        for r in rows:
            r["relevance"] = None
            r["score"] = round(r["rrf"] * TYPE_WEIGHTS.get(r["source_type"], 1.0), 5)
    rows.sort(key=lambda r: r["score"], reverse=True)
    for r in rows:
        r.pop("rrf", None)
    top = rows[:k]
    own = [r for r in rows if r["source_type"] in RESERVE_TYPES]          # own docs above the cut-off, best first
    want = min(RESERVE, len(own), k)
    in_top = {r["passage_id"] for r in top}
    have = sum(1 for r in top if r["source_type"] in RESERVE_TYPES)
    for r in own:                                                        # promote best own docs not already shown
        if have >= want:
            break
        if r["passage_id"] in in_top:
            continue
        victims = [t for t in top if t["source_type"] not in RESERVE_TYPES]   # drop the weakest external result
        if not victims:
            break
        top.remove(victims[-1])
        top.append(r)
        in_top.add(r["passage_id"])
        have += 1
    top.sort(key=lambda r: r["score"], reverse=True)
    return top


def get_passage(passage_id: str):
    source_type, rest = passage_id.split(":", 1)
    source_id, chunk_index = rest.rsplit(":", 1)
    with connect() as conn:
        row = conn.execute("""SELECT content, metadata, updated_at FROM app.knowledge_chunk
                              WHERE source_type = %s AND source_id = %s AND chunk_index = %s""",
                           (source_type, source_id, int(chunk_index))).fetchone()
    return None if row is None else {"passage_id": passage_id, "content": row[0], "metadata": row[1], "updated_at": str(row[2])}

# ----------------------------------------------------------------------------- 6. generate
PROMPT = """Answer the question based only on the following context. Cite the passage ID in brackets after every
statement, e.g. [runbook:jenkins-upgrade.md:2]. If the context does not contain the answer, say "not in the documents".

Context:
{context}

Question: {question}
"""


def build_prompt(question: str, passages):
    context = "\n\n".join(f"[{p['passage_id']}]\n{p['content']}" for p in passages)
    return PROMPT.format(context=context, question=question)


def ask(question: str, k: int = 5, use_llm: bool = False):
    passages = search(question, k)
    prompt = build_prompt(question, passages)
    if not use_llm:          # the agents (or any LLM) take the prompt from here
        return prompt
    from langchain_huggingface import ChatHuggingFace, HuggingFacePipeline   # local model, as in the notebook
    from transformers import pipeline
    pipe = pipeline("text-generation", model=os.getenv("RAG_LLM_MODEL", "microsoft/Phi-3-mini-4k-instruct"),
                    max_new_tokens=256, device=int(os.getenv("RAG_LLM_DEVICE", "-1")))
    return ChatHuggingFace(llm=HuggingFacePipeline(pipeline=pipe)).invoke(prompt).content

# ----------------------------------------------------------------------------- evaluation: Recall@k
def evaluate(path: str, k: int = 5):
    cases = [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]
    hits = 0
    with connect() as conn:
        for case in cases:
            found = [p["passage_id"] for p in search(case["question"], k, conn=conn)]
            hit = any(e in found for e in case["expected"])
            hits += hit
            print(f"{'HIT ' if hit else 'MISS'}  {case['question']}\n      expected {case['expected']}\n      got      {found}")
    print(f"\nRecall@{k}: {hits}/{len(cases)} = {hits / len(cases):.2f}")

# ----------------------------------------------------------------------------- command line
def main():
    ap = argparse.ArgumentParser(description="Document RAG stored in PostgreSQL")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("ingest"); p.add_argument("folder"); p.add_argument("--prune", action="store_true")
    p = sub.add_parser("search"); p.add_argument("query"); p.add_argument("--k", type=int, default=5); p.add_argument("--type")
    p.add_argument("--full", action="store_true", help="print the whole chunk instead of a 200-character preview")
    p = sub.add_parser("passage"); p.add_argument("passage_id")
    p = sub.add_parser("ask"); p.add_argument("question"); p.add_argument("--k", type=int, default=5); p.add_argument("--llm", action="store_true")
    p = sub.add_parser("eval"); p.add_argument("file"); p.add_argument("--k", type=int, default=5)
    a = ap.parse_args()
    if a.cmd == "ingest":
        ingest(a.folder, a.prune)
    elif a.cmd == "search":
        results = search(a.query, a.k, a.type)
        if not results:
            print("no relevant passages (all below RAG_MIN_RELEVANCE)")
        for r in results:
            rel = "-" if r["relevance"] is None else f"{r['relevance']:.3f}"
            print(f"relevance {rel}  cosine {r['cosine']:.3f}  {r['passage_id']}"
                  + (f"  ({r['heading']})" if r["heading"] else ""))
            text = " ".join(r["content"].split())           # collapse line breaks and repeated spaces
            if a.full:
                print(textwrap.fill(text, width=110, initial_indent="    ", subsequent_indent="    ") + "\n")
            else:
                print("    " + (text[:200] + " ..." if len(text) > 200 else text) + "\n")
    elif a.cmd == "passage":
        passage = get_passage(a.passage_id)
        print(json.dumps(passage, indent=2) if passage else "not found")
    elif a.cmd == "ask":
        print(ask(a.question, a.k, a.llm))
    elif a.cmd == "eval":
        evaluate(a.file, a.k)


if __name__ == "__main__":
    main()
