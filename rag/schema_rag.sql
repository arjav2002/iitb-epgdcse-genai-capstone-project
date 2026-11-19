-- Prepare app.knowledge_chunk for the document RAG (run once before the first ingest, from psql).
--   \i <cve_db>/rag/schema_rag.sql                     -- 768 dimensions (sentence-transformers/all-mpnet-base-v2)
--   \set dims 384  then  \i <cve_db>/rag/schema_rag.sql   -- if you choose a model with another size
-- Changing the dimension clears existing embeddings (re-run rag.py ingest afterwards). Needs pgvector.
\set ON_ERROR_STOP on
\if :{?dims}
\else
  \set dims 768
\endif

-- Where the chunk came from inside the document (section heading, file type)
ALTER TABLE app.knowledge_chunk ADD COLUMN IF NOT EXISTS metadata jsonb;
COMMENT ON COLUMN app.knowledge_chunk.metadata IS 'Chunk details, e.g. {"heading": "Upgrade > Rollback", "file_type": "md"}.';

-- Set the embedding column to the model's size (only if it differs)
SELECT 'DROP INDEX IF EXISTS app.knowledge_chunk_embedding_idx' AS stmt
WHERE (SELECT atttypmod FROM pg_attribute
       WHERE attrelid = 'app.knowledge_chunk'::regclass AND attname = 'embedding') <> :dims
UNION ALL
SELECT format('ALTER TABLE app.knowledge_chunk ALTER COLUMN embedding TYPE vector(%s) USING NULL', :dims)
WHERE (SELECT atttypmod FROM pg_attribute
       WHERE attrelid = 'app.knowledge_chunk'::regclass AND attname = 'embedding') <> :dims
\gexec

CREATE INDEX IF NOT EXISTS knowledge_chunk_embedding_idx
  ON app.knowledge_chunk USING hnsw (embedding vector_cosine_ops);

SELECT atttypmod AS embedding_dimensions,
       (SELECT count(*) FROM app.knowledge_chunk) AS chunks
FROM pg_attribute
WHERE attrelid = 'app.knowledge_chunk'::regclass AND attname = 'embedding';

