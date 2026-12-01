"""Vector (ChromaDB) + BM25 ingestion pipeline for GRC Nexus AI Engine.

Stores persistent ChromaDB embeddings and BM25 index inside ``AI_DATA_DIR``
(default ``/app/data``) from workbooks in ``AI_POLICIES_DIR`` (default ``/app/policies``).
Runs 100% offline by default using ``all-MiniLM-L6-v2``; optionally swaps to
OpenAI embeddings when ``EMBEDDING_PROVIDER=openai`` and ``OPENAI_API_KEY`` are set.
"""

from __future__ import annotations

import os
import pickle
import sys
from pathlib import Path
from typing import List, Optional

BACKEND_DIR = Path(__file__).resolve().parent
POLICIES_DIR = Path(os.getenv("AI_POLICIES_DIR", str(BACKEND_DIR / "policies")))
DATA_DIR = Path(os.getenv("AI_DATA_DIR", str(BACKEND_DIR / "data")))
CHROMA_DIR = DATA_DIR / "chroma_db"
BM25_CACHE_FILE = DATA_DIR / "bm25_index.pkl"

EMBEDDING_PROVIDER = os.getenv("EMBEDDING_PROVIDER", "local").lower()
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
CHROMA_COLLECTION_NAME = "grcnexus_policies"

sys.path.insert(0, str(BACKEND_DIR))
from chunk import PolicyChunk, PolicyChunker


class EmbeddingModel:
    """Embedding provider abstraction (local sentence-transformers or OpenAI)."""

    def __init__(self):
        self.provider = EMBEDDING_PROVIDER
        self._model = None
        self._openai_client = None
        self.dimension = 384

        if self.provider == "openai" and OPENAI_API_KEY:
            self._init_openai()
        else:
            self._init_local()

    def _init_local(self):
        from sentence_transformers import SentenceTransformer

        self._model = SentenceTransformer("all-MiniLM-L6-v2")
        self.dimension = 384
        self.provider = "local"

    def _init_openai(self):
        from openai import OpenAI

        self._openai_client = OpenAI(api_key=OPENAI_API_KEY)
        self.dimension = 1536
        self.provider = "openai"

    def embed(self, texts: List[str]) -> List[List[float]]:
        if self.provider == "local":
            vectors = self._model.encode(texts, show_progress_bar=False, normalize_embeddings=True)
            return vectors.tolist()
        if self.provider == "openai":
            response = self._openai_client.embeddings.create(
                model="text-embedding-3-small",
                input=texts,
            )
            return [item.embedding for item in response.data]
        raise ValueError(f"Unknown embedding provider: {self.provider}")

    def embed_single(self, text: str) -> List[float]:
        return self.embed([text])[0]


class VectorStore:
    """Persistent ChromaDB store inside AI_DATA_DIR."""

    def __init__(self, embedding_model: EmbeddingModel):
        import chromadb

        CHROMA_DIR.mkdir(parents=True, exist_ok=True)
        self.client = chromadb.PersistentClient(path=str(CHROMA_DIR))
        self.embedding_model = embedding_model
        self.collection = self.client.get_or_create_collection(
            name=CHROMA_COLLECTION_NAME,
            metadata={"hnsw:space": "cosine"},
        )

    def count(self) -> int:
        return self.collection.count()

    def is_populated(self) -> bool:
        return self.collection.count() > 0

    def clear(self):
        self.client.delete_collection(CHROMA_COLLECTION_NAME)
        self.collection = self.client.get_or_create_collection(
            name=CHROMA_COLLECTION_NAME,
            metadata={"hnsw:space": "cosine"},
        )

    def add_chunks(self, chunks: List[PolicyChunk], batch_size: int = 32):
        total = len(chunks)
        for batch_start in range(0, total, batch_size):
            batch = chunks[batch_start:batch_start + batch_size]
            texts = [c.full_text_with_context for c in batch]
            vectors = self.embedding_model.embed(texts)
            ids = [c.chunk_id for c in batch]
            metadatas = [
                {
                    "document_code": c.document_code,
                    "document_title": c.document_title,
                    "section_title": c.section_title,
                    "category": c.category,
                    "citation": c.citation,
                    "keywords": ",".join(c.keywords[:30]),
                    "token_estimate": c.token_estimate,
                }
                for c in batch
            ]
            documents = [c.content for c in batch]
            self.collection.add(
                ids=ids,
                embeddings=vectors,
                documents=documents,
                metadatas=metadatas,
            )

    def similarity_search(
        self,
        query: str,
        top_k: int = 20,
        category_filter: Optional[str] = None,
    ) -> List[dict]:
        query_vector = self.embedding_model.embed_single(query)
        where_filter = {"category": category_filter} if category_filter else None
        results = self.collection.query(
            query_embeddings=[query_vector],
            n_results=min(top_k, max(1, self.count())),
            where=where_filter,
            include=["documents", "metadatas", "distances"],
        )
        hits = []
        if results and results["ids"] and results["ids"][0]:
            for i, chunk_id in enumerate(results["ids"][0]):
                distance = results["distances"][0][i]
                similarity = 1.0 - (distance / 2.0)
                hits.append({
                    "chunk_id": chunk_id,
                    "content": results["documents"][0][i],
                    "metadata": results["metadatas"][0][i],
                    "dense_score": round(similarity, 4),
                })
        return hits


class BM25Index:
    """In-memory BM25 sparse keyword index persisted under AI_DATA_DIR."""

    def __init__(self):
        self._bm25 = None
        self._chunks: List[PolicyChunk] = []
        self._corpus: List[List[str]] = []

    def build(self, chunks: List[PolicyChunk]):
        from rank_bm25 import BM25Okapi

        self._chunks = chunks
        self._corpus = [c.keywords + c.content.lower().split() for c in chunks]
        self._bm25 = BM25Okapi(self._corpus) if self._corpus else None

    def save(self):
        BM25_CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(BM25_CACHE_FILE, "wb") as f:
            pickle.dump({"bm25": self._bm25, "chunks": self._chunks, "corpus": self._corpus}, f)

    def load(self) -> bool:
        if not BM25_CACHE_FILE.exists():
            return False
        with open(BM25_CACHE_FILE, "rb") as f:
            data = pickle.load(f)
        self._bm25 = data["bm25"]
        self._chunks = data["chunks"]
        self._corpus = data["corpus"]
        return True

    def search(self, query: str, top_k: int = 20) -> List[dict]:
        if self._bm25 is None:
            return []
        tokens = query.lower().split()
        scores = self._bm25.get_scores(tokens)
        top_indices = sorted(range(len(scores)), key=lambda i: scores[i], reverse=True)[:top_k]
        results = []
        for idx in top_indices:
            if scores[idx] > 0:
                chunk = self._chunks[idx]
                results.append({
                    "chunk_id": chunk.chunk_id,
                    "content": chunk.content,
                    "metadata": {
                        "document_code": chunk.document_code,
                        "document_title": chunk.document_title,
                        "section_title": chunk.section_title,
                        "category": chunk.category,
                        "citation": chunk.citation,
                        "keywords": ",".join(chunk.keywords[:30]),
                        "token_estimate": chunk.token_estimate,
                    },
                    "sparse_score": round(float(scores[idx]), 4),
                })
        return results


class KnowledgeBase:
    """Single entry point exposing ChromaDB vector store and BM25 index."""

    def __init__(self):
        self.embedding_model = EmbeddingModel()
        self.vector_store = VectorStore(self.embedding_model)
        self.bm25 = BM25Index()
        self._all_chunks: List[PolicyChunk] = []

    def load(self, force_reingest: bool = False):
        bm25_loaded = self.bm25.load()
        if force_reingest or not self.vector_store.is_populated() or not bm25_loaded:
            self._ingest()
        else:
            self._all_chunks = self.bm25._chunks

    def _ingest(self):
        chunker = PolicyChunker(chunk_size=500, chunk_overlap=60)
        self._all_chunks = chunker.chunk_directory(POLICIES_DIR)
        if self.vector_store.is_populated():
            self.vector_store.clear()
        if self._all_chunks:
            self.vector_store.add_chunks(self._all_chunks)
        self.bm25.build(self._all_chunks)
        self.bm25.save()

    @property
    def all_chunks(self) -> List[PolicyChunk]:
        return self._all_chunks

    def count(self) -> int:
        return self.vector_store.count()

    def ingest(self, force: bool = False) -> List[PolicyChunk]:
        self.load(force_reingest=force)
        return self._all_chunks
