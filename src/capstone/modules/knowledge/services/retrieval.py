import asyncio
import hashlib
import math
import re
from collections import defaultdict

import httpx
from rank_bm25 import BM25Okapi

from capstone.core.config import RetrievalConfig
from capstone.core.security import DomainError
from capstone.modules.knowledge.models.passage import Passage


def words(text: str) -> list[str]:
    return re.findall(r"\w+", text.lower())


class Embedder:
    def __init__(self, config: RetrievalConfig, api_key: str = "", base_url: str = ""):
        self.config, self.api_key, self.base_url = config, api_key, base_url
        self.local_model = None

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
        if not self.api_key:
            raise DomainError("MODEL_NOT_CONFIGURED", "An embedding API key is required.")
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(
                self.base_url.rstrip("/") + "/embeddings",
                headers={"Authorization": f"Bearer {self.api_key}"},
                json={"model": self.config.embedding_model, "input": text},
            )
            response.raise_for_status()
            return response.json()["data"][0]["embedding"]


class Retriever:
    def __init__(self, repository, config: RetrievalConfig, embedder: Embedder):
        self.repository, self.config, self.embedder = repository, config, embedder
        self.cross_encoder = None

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
