-- =============================================================================
-- Policy RAG - standalone database (separate from the CVE database)
-- =============================================================================
-- Holds only the document chunks for the policy RAG: company policies, public
-- guidelines (NIST, CISA, FedRAMP, NCSC, ASD, OWASP) and vendor lifecycle /
-- upgrade pages. No CVE data lives here.
--
-- The table keeps the name app.knowledge_chunk so rag.py works unchanged;
-- only the connection points to this database.
--
-- Run once (as a user allowed to create the extensions):
--   createdb cve_rag
--   psql -d cve_rag -f schema_rag_db.sql                 -- 768 dims (all-mpnet-base-v2)
--   psql -d cve_rag -v dims=384 -f schema_rag_db.sql     -- another model size
-- Safe to re-run: creates only what is missing, deletes no data
-- (except clearing embeddings if you change the dimension).
--
-- Document folders -> source_type (the first sub-folder under documents/):
--   documents/policy/      company policies + public guidelines   -> 'policy'
--   documents/lifecycle/   vendor support dates and upgrade paths  -> 'lifecycle'
--   (evidence-web-mcp may later cache fetched vendor pages as 'vendor_page')
-- Passage ID = source_type:source_id:chunk_index, e.g. policy:nist-sp-800-40r4-enterprise-patch-management.pdf:12
-- =============================================================================
\set ON_ERROR_STOP on
\if :{?dims}
\else
  \set dims 768
\endif

CREATE EXTENSION IF NOT EXISTS vector;      -- pgvector 0.5+ (HNSW index)
CREATE SCHEMA IF NOT EXISTS app;

-- ----------------------------------------------------------------------------- chunks
CREATE TABLE IF NOT EXISTS app.knowledge_chunk (
  chunk_id         bigint       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  source_type      text         NOT NULL,
  source_id        text         NOT NULL,
  chunk_index      integer      NOT NULL DEFAULT 0,
  content          text         NOT NULL,
  tsv              tsvector     GENERATED ALWAYS AS (to_tsvector('english', content)) STORED,
  embedding        vector(768),
  embedding_model  text,
  metadata         jsonb,
  updated_at       timestamptz  NOT NULL DEFAULT now(),
  CONSTRAINT knowledge_chunk_uniq UNIQUE (source_type, source_id, chunk_index),
  CONSTRAINT knowledge_chunk_type_chk CHECK (source_type ~ '^[a-z][a-z0-9_]*$')
);
-- columns that an older copy of the table may be missing
ALTER TABLE app.knowledge_chunk ADD COLUMN IF NOT EXISTS metadata jsonb;
ALTER TABLE app.knowledge_chunk ADD COLUMN IF NOT EXISTS embedding_model text;

-- Set the embedding column to the model's size (only if it differs; clears embeddings -> re-ingest)
SELECT 'DROP INDEX IF EXISTS app.knowledge_chunk_embedding_idx' AS stmt
WHERE (SELECT atttypmod FROM pg_attribute
       WHERE attrelid = 'app.knowledge_chunk'::regclass AND attname = 'embedding') <> :dims
UNION ALL
SELECT format('ALTER TABLE app.knowledge_chunk ALTER COLUMN embedding TYPE vector(%s) USING NULL', :dims)
WHERE (SELECT atttypmod FROM pg_attribute
       WHERE attrelid = 'app.knowledge_chunk'::regclass AND attname = 'embedding') <> :dims
\gexec

-- Indexes: keyword search, vector search (cosine), filter by type
CREATE INDEX IF NOT EXISTS knowledge_chunk_tsv_idx       ON app.knowledge_chunk USING gin (tsv);
CREATE INDEX IF NOT EXISTS knowledge_chunk_embedding_idx ON app.knowledge_chunk USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS knowledge_chunk_type_idx      ON app.knowledge_chunk (source_type);

COMMENT ON TABLE  app.knowledge_chunk IS 'Policy RAG: document chunks with a keyword index and an embedding, searched with hybrid (keyword + vector) search. Documents only, no CVE data.';
COMMENT ON COLUMN app.knowledge_chunk.chunk_id        IS 'Surrogate key.';
COMMENT ON COLUMN app.knowledge_chunk.source_type     IS 'Document folder: policy, lifecycle (vendor_page if fetched pages are cached).';
COMMENT ON COLUMN app.knowledge_chunk.source_id       IS 'File path inside the folder, e.g. nist-sp-800-40r4-enterprise-patch-management.pdf.';
COMMENT ON COLUMN app.knowledge_chunk.chunk_index     IS 'Position of the chunk within the document (0 = first).';
COMMENT ON COLUMN app.knowledge_chunk.content         IS 'The chunk text.';
COMMENT ON COLUMN app.knowledge_chunk.tsv             IS 'Keyword index of the content (English).';
COMMENT ON COLUMN app.knowledge_chunk.embedding       IS 'Normalized embedding; dimension must match the model (768 for all-mpnet-base-v2).';
COMMENT ON COLUMN app.knowledge_chunk.embedding_model IS 'Model that produced the embedding. Re-ingest when it changes.';
COMMENT ON COLUMN app.knowledge_chunk.metadata        IS 'Chunk details, e.g. {"heading": "Upgrade > Rollback", "file_type": "pdf"}.';
COMMENT ON COLUMN app.knowledge_chunk.updated_at      IS 'When the chunk was last stored.';

-- ----------------------------------------------------------------------------- overview views
CREATE OR REPLACE VIEW app.v_rag_document AS
SELECT source_type, source_id,
       count(*)                                   AS chunks,
       count(*) FILTER (WHERE embedding IS NULL)  AS chunks_without_embedding,
       max(metadata->>'file_type')                AS file_type,
       string_agg(DISTINCT embedding_model, ', ') AS embedding_model,
       sum(length(content))                       AS characters,
       max(updated_at)                            AS last_ingested
FROM app.knowledge_chunk
GROUP BY source_type, source_id;
COMMENT ON VIEW app.v_rag_document IS 'One row per ingested document: chunk count, missing embeddings, model, last ingest.';

CREATE OR REPLACE VIEW app.v_rag_summary AS
SELECT source_type,
       count(DISTINCT source_id)                  AS documents,
       count(*)                                   AS chunks,
       count(*) FILTER (WHERE embedding IS NULL)  AS chunks_without_embedding,
       max(updated_at)                            AS last_ingested
FROM app.knowledge_chunk
GROUP BY source_type;
COMMENT ON VIEW app.v_rag_summary IS 'Documents and chunks per type (policy, lifecycle, ...).';

-- ----------------------------------------------------------------------------- access (optional)
-- Two roles: ingest writes, cve-mcp only reads. Create the login users yourself, e.g.
--   CREATE ROLE rag_ingest LOGIN PASSWORD '...';   CREATE ROLE rag_reader LOGIN PASSWORD '...';
-- Grants are applied only for roles that already exist.
SELECT format('GRANT USAGE ON SCHEMA app TO %I', r) AS stmt
FROM unnest(ARRAY['rag_reader', 'rag_ingest']) r WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r)
UNION ALL
SELECT 'GRANT SELECT ON ALL TABLES IN SCHEMA app TO rag_reader'
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rag_reader')
UNION ALL
SELECT 'GRANT SELECT, INSERT, UPDATE, DELETE ON app.knowledge_chunk TO rag_ingest'
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rag_ingest')
UNION ALL
SELECT 'GRANT SELECT ON app.v_rag_document, app.v_rag_summary TO rag_ingest'
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rag_ingest')
\gexec

-- ----------------------------------------------------------------------------- result
SELECT (SELECT extversion FROM pg_extension WHERE extname = 'vector') AS pgvector_version,
       atttypmod                                                     AS embedding_dimensions,
       (SELECT count(*) FROM app.knowledge_chunk)                    AS chunks
FROM pg_attribute
WHERE attrelid = 'app.knowledge_chunk'::regclass AND attname = 'embedding';

