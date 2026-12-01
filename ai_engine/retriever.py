"""Hybrid Retriever: Query Rewriter + ChromaDB + BM25 + RRF + Cross-Encoder Reranker."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import List, Optional

BACKEND_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BACKEND_DIR))

from ingest import KnowledgeBase


class RetrievedChunk:
    """Single retrieved and scored policy chunk."""

    def __init__(
        self,
        chunk_id: str,
        document_code: str,
        document_title: str,
        section_title: str,
        category: str,
        citation: str,
        content: str,
        dense_score: float = 0.0,
        sparse_score: float = 0.0,
        rrf_score: float = 0.0,
        rerank_score: float = 0.0,
    ):
        self.chunk_id = chunk_id
        self.document_code = document_code
        self.document_title = document_title
        self.section_title = section_title
        self.category = category
        self.citation = citation
        self.content = content
        self.dense_score = dense_score
        self.sparse_score = sparse_score
        self.rrf_score = rrf_score
        self.rerank_score = rerank_score

    def format_for_prompt(self, index: int) -> str:
        return (
            f"### Reference [{index}]: {self.citation}\n"
            f"Document: {self.document_title} ({self.document_code})\n"
            f"Section: {self.section_title}\n"
            f"Content:\n{self.content}\n"
        )


def reciprocal_rank_fusion(
    dense_hits: List[dict],
    sparse_hits: List[dict],
    k: int = 60,
    dense_weight: float = 0.6,
    sparse_weight: float = 0.4,
) -> List[dict]:
    scores: dict[str, float] = {}
    meta_map: dict[str, dict] = {}

    for rank, hit in enumerate(dense_hits, start=1):
        cid = hit["chunk_id"]
        scores[cid] = scores.get(cid, 0.0) + dense_weight / (k + rank)
        if cid not in meta_map:
            meta_map[cid] = {**hit, "dense_score": hit.get("dense_score", 0.0), "sparse_score": 0.0}

    for rank, hit in enumerate(sparse_hits, start=1):
        cid = hit["chunk_id"]
        scores[cid] = scores.get(cid, 0.0) + sparse_weight / (k + rank)
        if cid not in meta_map:
            meta_map[cid] = {**hit, "dense_score": 0.0, "sparse_score": hit.get("sparse_score", 0.0)}
        else:
            meta_map[cid]["sparse_score"] = hit.get("sparse_score", 0.0)

    ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)
    results = []
    for cid, rrf_score in ranked:
        entry = meta_map[cid].copy()
        entry["rrf_score"] = round(rrf_score, 6)
        results.append(entry)
    return results


class CrossEncoderReranker:
    """Local cross-encoder reranker (cross-encoder/ms-marco-MiniLM-L-6-v2)."""

    def __init__(self):
        self._model = None

    def _load(self):
        if self._model is None:
            from sentence_transformers import CrossEncoder
            self._model = CrossEncoder("cross-encoder/ms-marco-MiniLM-L-6-v2", max_length=512)

    def rerank(self, query: str, candidates: List[dict], top_k: int = 5) -> List[dict]:
        if not candidates:
            return []
        self._load()
        pairs = [(query, c["content"]) for c in candidates]
        scores = self._model.predict(pairs, show_progress_bar=False)
        for i, candidate in enumerate(candidates):
            candidate["rerank_score"] = float(scores[i])
        reranked = sorted(candidates, key=lambda x: x["rerank_score"], reverse=True)
        return reranked[:top_k]


def rewrite_query_for_retrieval(
    current_query: str,
    conversation_history: Optional[List[dict]] = None,
) -> str:
    if not conversation_history or len(conversation_history) < 2:
        return current_query
    follow_up_indicators = [
        "that", "those", "it", "this", "them", "they",
        "what about", "and also", "how about", "same for",
        "what if", "what's the", "and what",
    ]
    query_lower = current_query.lower().strip()
    is_follow_up = any(
        query_lower.startswith(ind) or f" {ind} " in query_lower
        for ind in follow_up_indicators
    )
    if not is_follow_up:
        return current_query

    context_terms = []
    for msg in reversed(conversation_history[-4:]):
        if msg.get("role") == "user" and msg.get("content") != current_query:
            words = msg["content"].lower().split()
            domain_terms = [
                w for w in words
                if len(w) > 4 and w not in {
                    "what", "tell", "about", "show", "does", "give",
                    "please", "explain", "describe", "policy",
                }
            ]
            context_terms.extend(domain_terms[:5])
            break

    if context_terms:
        return f"{current_query} {' '.join(context_terms)}"
    return current_query


class HybridRetriever:
    """Query -> Rewrite -> Dense+Sparse -> RRF -> Rerank -> Top-K chunks."""

    def __init__(
        self,
        knowledge_base: KnowledgeBase,
        dense_candidates: int = 20,
        sparse_candidates: int = 20,
        rrf_top: int = 15,
        final_top_k: int = 4,
        use_reranker: bool = True,
    ):
        self.kb = knowledge_base
        self.dense_candidates = dense_candidates
        self.sparse_candidates = sparse_candidates
        self.rrf_top = rrf_top
        self.final_top_k = final_top_k
        self.reranker = CrossEncoderReranker() if use_reranker else None

    def retrieve(
        self,
        query: str,
        conversation_history: Optional[List[dict]] = None,
        category_filter: Optional[str] = None,
    ) -> List[RetrievedChunk]:
        if not self.kb.count():
            return []

        effective_query = rewrite_query_for_retrieval(query, conversation_history)
        dense_hits = self.kb.vector_store.similarity_search(
            effective_query,
            top_k=self.dense_candidates,
            category_filter=category_filter,
        )
        sparse_hits = self.kb.bm25.search(effective_query, top_k=self.sparse_candidates)
        fused = reciprocal_rank_fusion(dense_hits, sparse_hits)
        rrf_candidates = fused[:self.rrf_top]

        if self.reranker and rrf_candidates:
            final_hits = self.reranker.rerank(effective_query, rrf_candidates, top_k=self.final_top_k)
        else:
            final_hits = rrf_candidates[:self.final_top_k]
            for h in final_hits:
                h["rerank_score"] = h.get("rrf_score", 0.0)

        results: List[RetrievedChunk] = []
        for hit in final_hits:
            meta = hit.get("metadata", {})
            results.append(RetrievedChunk(
                chunk_id=hit.get("chunk_id", ""),
                document_code=meta.get("document_code", ""),
                document_title=meta.get("document_title", ""),
                section_title=meta.get("section_title", ""),
                category=meta.get("category", ""),
                citation=meta.get("citation", ""),
                content=hit.get("content", ""),
                dense_score=hit.get("dense_score", 0.0),
                sparse_score=hit.get("sparse_score", 0.0),
                rrf_score=hit.get("rrf_score", 0.0),
                rerank_score=hit.get("rerank_score", 0.0),
            ))
        return results
