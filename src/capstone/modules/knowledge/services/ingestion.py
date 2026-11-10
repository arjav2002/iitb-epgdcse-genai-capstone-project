import hashlib

from capstone.modules.knowledge.models.passage import IngestRequest, Passage


class KnowledgeService:
    def __init__(self, runtime):
        self.runtime = runtime

    async def list(self, tenant: str):
        return await self.runtime.repository.list_passages(tenant)

    async def ingest(self, tenant: str, body: IngestRequest):
        runtime = self.runtime
        result = await runtime.tools.call(
            "knowledge.read_file",
            body.model_dump(),
            role="ingestion",
            tenant=tenant,
            allowlist=["knowledge.read_file"],
        )
        text = result["text"]
        chunks = []
        for index, start in enumerate(range(0, len(text), 1600)):
            chunk = text[start : start + 1600]
            embedding = await runtime.tools.services.retriever.embedder.embed(chunk)
            chunks.append(
                Passage(
                    id=hashlib.sha256(
                        f"{result['source']}:{result['version']}:{index}".encode()
                    ).hexdigest(),
                    tenant_id=tenant,
                    source=result["source"],
                    date=result["date"],
                    version=result["version"],
                    text=chunk,
                    embedding=embedding,
                    embedding_model=runtime.tools.services.retriever.embedder.model_id,
                )
            )
        await runtime.repository.put_passages(chunks)
        return {"passages": len(chunks), "source": result["source"]}
