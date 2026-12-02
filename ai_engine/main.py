"""FastAPI microservice server for GRC Nexus Hybrid-RAG AI Engine."""

from __future__ import annotations

import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

BACKEND_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BACKEND_DIR))

from agent import AgentResponse, ConversationMessage, ISDAgent, calculate_risk
from chunk import get_framework_meta
from ingest import POLICIES_DIR, KnowledgeBase


class AppState:
    kb: Optional[KnowledgeBase] = None
    agent: Optional[ISDAgent] = None
    init_error: str = ""


app_state = AppState()


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        app_state.kb = KnowledgeBase()
        app_state.kb.load()
        app_state.agent = ISDAgent(app_state.kb)
        print(f"[Startup] GRC Nexus AI Engine ready: {app_state.kb.count()} chunks indexed.")
    except Exception as exc:
        app_state.init_error = str(exc)
        print(f"[Startup Warning] Knowledge base init failed: {exc}")
    yield


app = FastAPI(
    title="GRC Nexus AI Co-Pilot Engine",
    description="Hybrid RAG + Deterministic Risk Quantification API for GRC Nexus",
    version="4.1.0",
    lifespan=lifespan,
)


class ChatHistoryMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=10000)
    history: List[ChatHistoryMessage] = Field(default_factory=list)
    grc_context: Optional[Dict[str, Any]] = Field(default=None)


class CitationModel(BaseModel):
    citation: str
    document_code: str
    document_title: str
    section_title: str
    category: str
    content: str
    rerank_score: float = 0.0
    dense_score: float = 0.0
    sparse_score: float = 0.0


class RiskScoreModel(BaseModel):
    confidentiality: int
    integrity: int
    availability: int
    likelihood: int
    impact_overall: int
    risk_score: int
    risk_band: str
    sla_days: int


class ChatResponse(BaseModel):
    reply: str
    intent: str
    citations: List[CitationModel]
    risk_score: Optional[RiskScoreModel] = None
    risk_register_draft: Optional[Dict[str, Any]] = None
    workspace_action: Optional[Dict[str, Any]] = None
    faithfulness_ok: bool = True
    used_fallback: bool = False
    provider: str = "rag-synthesizer"


class RiskEvaluateRequest(BaseModel):
    confidentiality: int = Field(..., ge=1, le=5)
    integrity: int = Field(..., ge=1, le=5)
    availability: int = Field(..., ge=1, le=5)
    likelihood: int = Field(..., ge=1, le=5)
    is_internet_facing: bool = Field(default=True)
    is_customer_data: bool = Field(default=False)


class RiskEvaluateResponse(BaseModel):
    confidentiality: int
    integrity: int
    availability: int
    likelihood: int
    impact_overall: int
    risk_score: int
    risk_band: str
    sla_days: int
    formula: str


def _format_response(resp: AgentResponse) -> ChatResponse:
    citations = [
        CitationModel(
            citation=c.citation,
            document_code=getattr(c, "document_code", ""),
            document_title=getattr(c, "document_title", ""),
            section_title=getattr(c, "section_title", ""),
            category=getattr(c, "category", ""),
            content=getattr(c, "content", ""),
            rerank_score=round(float(getattr(c, "rerank_score", 0.0)), 4),
            dense_score=round(float(getattr(c, "dense_score", 0.0)), 4),
            sparse_score=round(float(getattr(c, "sparse_score", 0.0)), 4),
        )
        for c in resp.citations
    ]
    rs_model = None
    if resp.risk_score:
        rs = resp.risk_score
        rs_model = RiskScoreModel(
            confidentiality=rs.confidentiality,
            integrity=rs.integrity,
            availability=rs.availability,
            likelihood=rs.likelihood,
            impact_overall=rs.impact_overall,
            risk_score=rs.risk_score,
            risk_band=rs.risk_band,
            sla_days=rs.sla_days,
        )
    return ChatResponse(
        reply=resp.reply,
        intent=resp.intent.value,
        citations=citations,
        risk_score=rs_model,
        risk_register_draft=resp.risk_register_draft,
        workspace_action=resp.workspace_action,
        faithfulness_ok=resp.faithfulness_ok,
        used_fallback=resp.used_fallback,
        provider=resp.provider,
    )


@app.get("/health")
async def health():
    kb_loaded = app_state.kb is not None and app_state.agent is not None
    chunk_count = app_state.kb.count() if app_state.kb is not None else 0
    return {
        "status": "healthy" if kb_loaded else "degraded",
        "service": "GRC Nexus AI Co-Pilot Engine",
        "kb_ready": kb_loaded,
        "chunk_count": chunk_count,
        "embedding_provider": app_state.kb.embedding_model.provider if app_state.kb is not None else "unknown",
        "llm_provider": app_state.agent.llm.provider if app_state.agent is not None else "offline",
        "llm_model": app_state.agent.llm.model_name if app_state.agent is not None else "",
        "error": app_state.init_error,
    }


@app.post("/api/chat", response_model=ChatResponse)
async def chat_endpoint(req: ChatRequest):
    if not app_state.agent:
        raise HTTPException(status_code=503, detail="AI Engine is still initializing.")
    turn_history = [
        ConversationMessage(role=m.role, content=m.content)
        for m in (req.history or [])[-12:]
    ]
    resp = app_state.agent.chat(
        req.message,
        history=turn_history,
        grc_context=req.grc_context,
    )
    return _format_response(resp)


@app.get("/api/policies")
async def list_policies():
    policies = []
    if POLICIES_DIR.exists():
        files = sorted(
            list(POLICIES_DIR.glob("*.xlsx"))
            + list(POLICIES_DIR.glob("*.xls"))
            + list(POLICIES_DIR.glob("*.md"))
        )
        for p in files:
            if p.suffix.lower() in (".xlsx", ".xls"):
                meta = get_framework_meta(p.stem)
                policies.append({
                    "code": meta["code"],
                    "title": meta["title"],
                    "category": meta["category"],
                    "owner_role": meta["owner"],
                    "filename": p.name,
                    "format": "Excel",
                    "size_bytes": p.stat().st_size,
                })
    return {"count": len(policies), "policies": policies}


@app.post("/api/risk/evaluate", response_model=RiskEvaluateResponse)
async def evaluate_risk_endpoint(req: RiskEvaluateRequest):
    rs = calculate_risk(
        confidentiality=req.confidentiality,
        integrity=req.integrity,
        availability=req.availability,
        likelihood=req.likelihood,
        is_internet_facing=req.is_internet_facing,
        is_customer_data=req.is_customer_data,
    )
    return RiskEvaluateResponse(
        confidentiality=rs.confidentiality,
        integrity=rs.integrity,
        availability=rs.availability,
        likelihood=rs.likelihood,
        impact_overall=rs.impact_overall,
        risk_score=rs.risk_score,
        risk_band=rs.risk_band,
        sla_days=rs.sla_days,
        formula="Risk Score = Overall Impact (1-5) x Adjusted Likelihood (1-5)",
    )


@app.post("/api/knowledge-base/reload")
async def reload_knowledge_base():
    if app_state.kb is None:
        app_state.kb = KnowledgeBase()
    try:
        chunks = app_state.kb.ingest(force=True)
        app_state.agent = ISDAgent(app_state.kb)
        return {
            "status": "success",
            "message": f"Re-indexed {len(chunks)} policy chunks cleanly.",
            "chunk_count": len(chunks),
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Re-ingestion failed: {exc}")
