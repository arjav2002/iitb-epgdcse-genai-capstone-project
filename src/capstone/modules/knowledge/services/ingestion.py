import hashlib
from datetime import UTC, datetime

from capstone.core.security import scrub
from capstone.modules.knowledge.models.passage import EvidenceText, IngestRequest, Passage

CHUNK_SIZE = 1600


async def index_text(
    repository,
    embedder,
    tenant: str,
    scope: str,
    *,
    source: str,
    date: str,
    version: str,
    text: str,
) -> list[Passage]:
    texts = [text[start : start + CHUNK_SIZE] for start in range(0, len(text), CHUNK_SIZE)]
    vectors = await embedder.embed_many([part.strip() or part for part in texts])
    prefix = f"{scope}:" if scope else ""
    chunks = [
        Passage(
            id=hashlib.sha256(f"{prefix}{source}:{version}:{index}".encode()).hexdigest(),
            tenant_id=tenant,
            scope=scope,
            source=source,
            date=date,
            version=version,
            text=chunk,
            embedding=vector,
            embedding_model=embedder.model_id,
            embedding_dimensions=len(vector),
        )
        for index, (chunk, vector) in enumerate(zip(texts, vectors, strict=True))
    ]
    await repository.put_passages(chunks)
    return chunks


def passage_output(passage: Passage) -> dict:
    return passage.model_copy(update={"embedding": []}).model_dump(mode="json")


class KnowledgeService:
    def __init__(self, runtime):
        self.runtime = runtime

    async def list(self, tenant: str):
        return await self.runtime.repository.list_passages(tenant)

    async def ingest(self, tenant: str, body: IngestRequest):
        runtime = self.runtime
        scope = ""
        if body.case_id:
            await runtime.repository.get_case(tenant, body.case_id)
            scope = f"case:{body.case_id}"
        result = await runtime.tools.call(
            "knowledge.read_file",
            body.model_dump(exclude={"case_id"}),
            role="ingestion",
            tenant=tenant,
            allowlist=["knowledge.read_file"],
        )
        chunks = await index_text(
            runtime.repository,
            runtime.tools.services.retriever.embedder,
            tenant,
            scope,
            source=result["source"],
            date=result["date"],
            version=result["version"],
            text=result["text"],
        )
        return {"passages": len(chunks), "source": result["source"]}

    async def ingest_text(self, tenant: str, case_id: str, body: EvidenceText) -> dict:
        await self.runtime.repository.get_case(tenant, case_id)
        text = scrub(body.text)
        source = f"user-supplied:{body.label}"
        passages = await index_text(
            self.runtime.repository,
            self.runtime.tools.services.retriever.embedder,
            tenant,
            f"case:{case_id}",
            source=source,
            date=datetime.now(UTC).isoformat(),
            version=hashlib.sha256(text.encode()).hexdigest(),
            text=text,
        )
        return {"passages": len(passages), "source": source}
