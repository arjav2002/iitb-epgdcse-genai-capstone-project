import asyncio
import hashlib
import logging
import math
import re
from collections import defaultdict

import httpx
from rank_bm25 import BM25Okapi

from capstone.core.config import RetrievalConfig
from capstone.core.security import DomainError
from capstone.modules.knowledge.models.passage import Passage

logger = logging.getLogger(__name__)


def words(text: str) -> list[str]:
    return re.findall(r"\w+", text.lower())


class Embedder:
    def __init__(self, config: RetrievalConfig, api_key: str = "", base_url: str = ""):
        self.config, self.api_key, self.base_url = config, api_key, base_url
        self.local_model = None
        self.request_count = 0
        self.usage: dict = {}

    @property
    def model_id(self) -> str:
        return "test-hash-64" if self.config.embeddings == "hash" else self.config.embedding_model

    async def embed(self, text: str) -> list[float]:
        if self.config.embeddings == "hash":
            vector = [0.0] * 64
            for word in words(text):
                vector[int(hashlib.sha256(word.encode()).hexdigest()[:8], 16) % 64] += 1
            norm = math.sqrt(sum(value * value for value in vector)) or 1
            return [value / norm for value in vector]
        if self.config.embeddings == "local":
            from sentence_transformers import SentenceTransformer

            if self.local_model is None:
                self.local_model = await asyncio.to_thread(
                    SentenceTransformer, self.config.embedding_model
                )
            vector = await asyncio.to_thread(
                self.local_model.encode, text, normalize_embeddings=True
            )
            return vector.tolist()
        vectors = await self.embed_many([text])
        return vectors[0]

    async def embed_many(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        if self.config.embeddings != "openai":
            return [await self.embed(text) for text in texts]
        if not self.api_key:
            raise DomainError("MODEL_NOT_CONFIGURED", "An embedding API key is required.")
        vectors = []
        async with httpx.AsyncClient(timeout=30) as client:
            for start in range(0, len(texts), 32):
                batch = texts[start : start + 32]
                self.request_count += 1
                try:
                    response = await client.post(
                        self.base_url.rstrip("/") + "/embeddings",
                        headers={"Authorization": f"Bearer {self.api_key}"},
                        json={"model": self.config.embedding_model, "input": batch},
                    )
                    response.raise_for_status()
                    body = response.json()
                    rows = sorted(body["data"], key=lambda row: row["index"])
                    if [row["index"] for row in rows] != list(range(len(batch))):
                        raise ValueError("Unexpected embedding response indices.")
                    current = [[float(x) for x in row["embedding"]] for row in rows]
                    if any(
                        not vector or not all(math.isfinite(x) for x in vector) or not any(vector)
                        for vector in current
                    ):
                        raise ValueError("Invalid embedding vector.")
                    if len({len(vector) for vector in vectors + current}) != 1:
                        raise ValueError("Inconsistent embedding dimensions.")
                except httpx.HTTPError as error:
                    raise DomainError(
                        "EMBEDDINGS_UNAVAILABLE", "Embedding request failed.", True
                    ) from error
                except (KeyError, ValueError, TypeError) as error:
                    raise DomainError(
                        "EMBEDDINGS_RESPONSE", "Invalid embedding response."
                    ) from error
                vectors.extend(current)
                usage = body.get("usage", {})
                for key in ("prompt_tokens", "total_tokens", "cost"):
                    value = usage.get(key)
                    if isinstance(value, (int, float)):
                        self.usage[key] = self.usage.get(key, 0) + value
                logger.info(
                    "embedding model=%s requests=%s usage=%s",
                    self.model_id,
                    self.request_count,
                    self.usage,
                )
        return vectors


class Retriever:
    def __init__(self, repository, config: RetrievalConfig, embedder: Embedder):
        self.repository, self.config, self.embedder = repository, config, embedder
        self.cross_encoder = None

    async def search_scoped(self, tenant: str, scope: str, query: str, limit: int) -> list[Passage]:
        corpus = await self.repository.list_passages(tenant, self.config.corpus_limit, scope)
        if not corpus:
            return []
        corpus = [p for p in corpus if p.embedding_model == self.embedder.model_id]
        if not corpus:
            raise DomainError("REINDEX_REQUIRED", "Reindex this corpus for the current model.")
        vector = await self.embedder.embed(query)
        if not any(vector):
            return []
        corpus = [p for p in corpus if p.embedding_dimensions == len(vector)]
        if not corpus:
            raise DomainError("REINDEX_REQUIRED", "Reindex this corpus for the current dimensions.")
        semantic = await self.repository.rank_passages(
            tenant,
            scope,
            self.embedder.model_id,
            vector,
            20,
        )
        scores = BM25Okapi([words(p.text) for p in corpus]).get_scores(words(query))
        lexical_rank = sorted(range(len(corpus)), key=lambda i: (-scores[i], corpus[i].id))
        lexical = [corpus[i] for i in lexical_rank[:20] if scores[i] > 0]
        passages = {p.id: p for p in lexical + semantic}
        fused = defaultdict(float)
        for ordered in (lexical, semantic):
            for rank, passage in enumerate(ordered, 1):
                fused[passage.id] += 1 / (60 + rank)
        return [passages[key] for key in sorted(fused, key=lambda key: (-fused[key], key))[:limit]]

    async def search(self, tenant: str, query: str, limit: int) -> list[Passage]:
        corpus = await self.repository.list_passages(tenant, self.config.corpus_limit)
        if not corpus:
            return []
        if any(passage.embedding_model != self.embedder.model_id for passage in corpus):
            raise DomainError(
                "REINDEX_REQUIRED", "Reingest data after changing the embedding model."
            )
        fused = defaultdict(float)
        bm25 = BM25Okapi([words(passage.text) for passage in corpus])
        # Decomposition supplies a query-side technique without a model call.
        queries = [query] + [
            part.strip() for part in re.split(r"\band\b|[?;]", query) if part.strip() != query
        ][:3]
        for subquery in queries:
            vector = await self.embedder.embed(subquery)
            lexical = bm25.get_scores(words(subquery))
            semantic = [
                sum(a * b for a, b in zip(vector, passage.embedding, strict=True))
                for passage in corpus
            ]
            for scores in [lexical, semantic]:
                for rank, index in enumerate(
                    sorted(range(len(corpus)), key=lambda index: scores[index], reverse=True)[:20],
                    1,
                ):
                    if scores[index] > 0:
                        fused[index] += 1 / (60 + rank)
        candidates = sorted(fused, key=fused.get, reverse=True)[:20]
        if self.config.reranker == "cross_encoder" and candidates:
            from sentence_transformers import CrossEncoder

            if self.cross_encoder is None:
                self.cross_encoder = await asyncio.to_thread(
                    CrossEncoder, self.config.reranker_model
                )
            scores = await asyncio.to_thread(
                self.cross_encoder.predict, [(query, corpus[index].text) for index in candidates]
            )
            candidates = [
                index for _, index in sorted(zip(scores, candidates, strict=True), reverse=True)
            ]
        else:
            terms = set(words(query))
            candidates.sort(
                key=lambda index: (
                    len(terms.intersection(words(corpus[index].text))),
                    fused[index],
                ),
                reverse=True,
            )
        return [corpus[index] for index in candidates[:limit]]
