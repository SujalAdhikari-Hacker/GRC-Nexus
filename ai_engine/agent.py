"""Agentic Execution Engine for GRC Nexus AI Co-Pilot.

Pipeline:
  1. Intent Classification   -> route to casual / status / policy / vuln finding
  2. Query Rewrite           -> standalone retrieval query from turn history
  3. Hybrid Retrieval        -> ChromaDB dense + BM25 sparse + RRF + Cross-Encoder
  4. Prompt Assembly         -> system + RAG policy context + live tenant GRC metrics + history
  5. LLM Synthesis           -> OpenAI / Groq / Gemini / Ollama, or grounded RAG synthesizer
  6. Self-RAG Faithfulness   -> internal verification guard
  7. Risk Register Drafting  -> CIA x Likelihood calculation & one-click risk draft
"""

from __future__ import annotations

import math
import os
import random
import re
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

BACKEND_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BACKEND_DIR))

from ingest import KnowledgeBase
from retriever import HybridRetriever, RetrievedChunk


class Intent(Enum):
    CASUAL = "casual"
    STATUS_QUERY = "status_query"
    POLICY_QUERY = "policy_query"
    VULNERABILITY_FINDING = "vuln_finding"
    WORKSPACE_ACTION = "workspace_action"


@dataclass
class ConversationMessage:
    role: str
    content: str


@dataclass
class RiskScore:
    confidentiality: int
    integrity: int
    availability: int
    likelihood: int
    impact_overall: int
    risk_score: int
    risk_band: str
    sla_days: int


@dataclass
class AgentResponse:
    reply: str
    intent: Intent
    citations: List[RetrievedChunk] = field(default_factory=list)
    risk_score: Optional[RiskScore] = None
    risk_register_draft: Optional[Dict[str, Any]] = None
    workspace_action: Optional[Dict[str, Any]] = None
    rewritten_query: Optional[str] = None
    faithfulness_ok: bool = True
    used_fallback: bool = False
    provider: str = "rag-synthesizer"


_TYPO_MAP = {
    "accets": "assets",
    "accet": "asset",
    "asets": "assets",
    "aset": "asset",
    "assests": "assets",
    "assest": "asset",
    "venders": "vendors",
    "vender": "vendor",
    "tikets": "tickets",
    "tiket": "ticket",
    "tickts": "tickets",
    "tickt": "ticket",
    "incedents": "incidents",
    "incedent": "incident",
    "cntrls": "controls",
    "cntrl": "control",
    "policys": "policies",
    "polici": "policy",
}


def _normalize_typos(text: str) -> str:
    def _sub(match):
        word = match.group(0)
        return _TYPO_MAP.get(word.lower(), word)
    return re.sub(r"\b[a-zA-Z]+\b", _sub, text or "")


CASUAL_PATTERNS = [
    r"^(hi|hello|hey|howdy|greetings|sup|yo)\b",
    r"^how are (you|u)\b",
    r"^(good|great|fine|ok|okay|thanks|thank you|thx|ty|cool|awesome|nice|got it|perfect|sounds good)\b",
    r"^(what('s| is) up|what can you do|who are you|what are you)",
    r"^(bye|goodbye|see ya|take care|later)\b",
]

STATUS_PATTERNS = [
    r"(system status|platform status|how('s| is) (my |our |the )?(data|system|platform|organization|org|posture))",
    r"(dashboard|overview|posture summary|security posture|metrics|stats|statistics|readiness)",
    r"(how many (assets|vulns|vulnerabilities|findings|risks|controls|vendors|policies|assessments|tickets|incidents))",
    r"(what('s| is) (in|on) (the|our|my) (system|database|platform|dashboard|register|workspace))",
    r"\b(list|show|view|what are|give me)\b.*\b(assets|risks|findings|tickets|vendors|controls|incidents|policies|posture)\b",
]

VULN_PATTERNS = [
    r"(sql injection|sqli|xss|csrf|rce|ssrf|idor|lfi|rfi|xxe|path traversal|buffer overflow)",
    r"(cve-\d{4}-\d+)",
    r"(found (a |an )?(vulnerability|vuln|bug|flaw|issue|exploit|weakness))",
    r"(penetration test|pentest|vapt|nmap|openvas|nessus|zap|scan) (found|identified|revealed|shows|showed|detected)",
    r"(critical|high|medium|low) (severity|risk|vuln|vulnerability|finding|issue) (in|on|at|found)",
    r"(exposed|unpatched|misconfigured|vulnerable|unauthenticated) (server|api|endpoint|database|service|system|port)",
]

COMPILED_CASUAL = [re.compile(p, re.IGNORECASE) for p in CASUAL_PATTERNS]
COMPILED_STATUS = [re.compile(p, re.IGNORECASE) for p in STATUS_PATTERNS]
COMPILED_VULN = [re.compile(p, re.IGNORECASE) for p in VULN_PATTERNS]

_ACTION_VERB_RE = re.compile(r"\b(add|create|register|log|open|make|insert|record|stage|put|new)\b", re.IGNORECASE)
_LIST_OR_ACTION_RE = re.compile(r"\b(add|create|make|log|open|register|stage|list|show)\b", re.IGNORECASE)
_GRC_DOMAIN_RE = re.compile(
    r"\b(asset|assets|risk|risks|ticket|tickets|vendor|vendors|incident|incidents|control|controls|policy|policies|"
    r"finding|findings|vuln|vulnerability|vulnerabilities|cve|iso|nist|cis|soc|nrb|status|posture|audit)\b",
    re.IGNORECASE,
)
_ACTION_ENTITY_RE = re.compile(
    r"\b(assets?|servers?|devices?|hosts?|laptops?|databases?|risks?|tickets?|tasks?|vendors?|suppliers?|incidents?|breaches|breach|controls?|policies|policy)\b",
    re.IGNORECASE,
)
_INFO_QUESTION_RE = re.compile(
    r"^(how do|how to|what does|what is|why|explain|tell me about)\b",
    re.IGNORECASE,
)


def classify_intent(message: str) -> Intent:
    raw = (message or "").strip()
    norm = _normalize_typos(raw)
    words = norm.split()

    if len(words) <= 6 and any(p.search(norm) for p in COMPILED_CASUAL):
        if not _LIST_OR_ACTION_RE.search(norm) and not _GRC_DOMAIN_RE.search(norm):
            return Intent.CASUAL

    if any(p.search(norm) for p in COMPILED_STATUS):
        return Intent.STATUS_QUERY

    if not _INFO_QUESTION_RE.search(norm) and _ACTION_VERB_RE.search(norm) and _ACTION_ENTITY_RE.search(norm):
        return Intent.WORKSPACE_ACTION

    if any(p.search(norm) for p in COMPILED_VULN):
        return Intent.VULNERABILITY_FINDING

    return Intent.POLICY_QUERY


class LLMClient:
    """Multi-provider LLM wrapper (OpenAI / Groq / Gemini / Ollama) + deterministic RAG synthesizer."""

    def __init__(self):
        self.provider = "rag-synthesizer"
        self._client = None
        self.model_name = os.getenv("LLM_MODEL", "").strip()

        openai_key = os.getenv("OPENAI_API_KEY", "").strip()
        groq_key = os.getenv("GROQ_API_KEY", "").strip()
        gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
        ollama_url = os.getenv("OLLAMA_BASE_URL", "").strip()

        if openai_key:
            try:
                from openai import OpenAI
                self._client = OpenAI(api_key=openai_key)
                self.model_name = self.model_name or "gpt-4o-mini"
                self.provider = "openai"
            except Exception as exc:
                print(f"[LLM] OpenAI init failed: {exc}")

        if not self._client and groq_key:
            try:
                from openai import OpenAI
                self._client = OpenAI(api_key=groq_key, base_url="https://api.groq.com/openai/v1")
                self.model_name = self.model_name or "llama-3.3-70b-versatile"
                self.provider = "groq"
            except Exception as exc:
                print(f"[LLM] Groq init failed: {exc}")

        if not self._client and gemini_key:
            try:
                from openai import OpenAI
                self._client = OpenAI(
                    api_key=gemini_key,
                    base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
                )
                self.model_name = self.model_name or "gemini-2.5-flash"
                self.provider = "gemini"
            except Exception as exc:
                print(f"[LLM] Gemini init failed: {exc}")

        if not self._client and ollama_url:
            try:
                from openai import OpenAI
                base = ollama_url.rstrip("/")
                if not base.endswith("/v1"):
                    base = f"{base}/v1"
                self._client = OpenAI(api_key="ollama", base_url=base, timeout=110.0)
                self.model_name = self.model_name or "qwen2.5:7b"
                self.provider = "ollama"
            except Exception as exc:
                print(f"[LLM] Ollama init failed: {exc}")

    def chat(
        self,
        messages: List[dict],
        temperature: float = 0.2,
        max_tokens: int = 1200,
    ) -> tuple[str, bool]:
        if self._client:
            try:
                response = self._client.chat.completions.create(
                    model=self.model_name,
                    messages=messages,
                    temperature=temperature,
                    max_tokens=max_tokens,
                )
                content = response.choices[0].message.content
                return (content or "").strip(), False
            except Exception as exc:
                print(f"[LLM] {self.provider} API call failed: {exc}. Using grounded RAG synthesizer.")

        return self._fallback_synthesize(messages), True

    def _fallback_synthesize(self, messages: List[dict]) -> str:
        context_text = ""
        extra_risk_text = ""
        user_query = ""

        for msg in messages:
            content = msg.get("content", "")
            if msg.get("role") == "system" and "RETRIEVED POLICY" in content:
                context_text = content
            elif msg.get("role") == "system" and "Risk Calculation Result" in content:
                extra_risk_text = content
            if msg.get("role") == "user":
                user_query = content

        if not context_text:
            return (
                "No matching policy sections were found in the RAG index. "
                "Ask about ISO 27001, ISO 42001, NIST CSF 2.0, CIS Controls v8, SOC 2, COBIT 2019, "
                "CMMC 2.0, NRB Cyber/AI Guidelines, or paste a vulnerability finding for risk scoring."
            )

        ref_blocks = re.findall(
            r"### Reference \[\d+\]: (.+?)\nDocument: (.+?)\nSection: (.+?)\nContent:\n(.*?)(?=\n---|\Z)",
            context_text,
            re.DOTALL,
        )
        if not ref_blocks:
            return "Based on the GRC policy knowledge base, no matching section addressed your query."

        lines = [
            f"### Policy Guidance & Analysis\n",
            f"**Query:** {user_query}\n",
        ]
        if extra_risk_text:
            lines.append(extra_risk_text.strip() + "\n")

        for citation, doc_title, section, content in ref_blocks[:3]:
            sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", content.strip()) if len(s.strip()) > 25]
            excerpt = " ".join(sentences[:4]) if sentences else content.strip()[:350]
            lines.append(f"**{citation}**")
            lines.append(f"*{doc_title} — {section}*")
            lines.append(f"{excerpt}\n")

        lines.append(
            "---\n> *Grounded directly in the GRC Nexus Hybrid RAG Knowledge Base (offline synthesizer mode; "
            "set `OPENAI_API_KEY`, `GROQ_API_KEY`, `GEMINI_API_KEY`, or `OLLAMA_BASE_URL` in `.env` for generative synthesis).*"
        )
        return "\n".join(lines)


def calculate_risk(
    confidentiality: int,
    integrity: int,
    availability: int,
    likelihood: int,
    is_internet_facing: bool = True,
    is_customer_data: bool = False,
) -> RiskScore:
    """Deterministic CIA x Likelihood scoring (aligned with GRC Nexus 1-25 risk scale)."""
    dims = sorted([confidentiality, integrity, availability], reverse=True)
    impact_overall = min(5, dims[0] + math.floor(0.25 * (dims[1] + dims[2])))

    adjusted_likelihood = likelihood
    if is_internet_facing:
        adjusted_likelihood = min(5, adjusted_likelihood + 1)
    if is_customer_data:
        adjusted_likelihood = min(5, adjusted_likelihood + 1)

    risk_score = impact_overall * adjusted_likelihood
    # Match GRC Nexus SLA ladder (core.sla.SLA_DAYS): Critical 7d, High 14d, Medium 30d, Low 90d
    if risk_score >= 20:
        band, sla = "CRITICAL", 7
    elif risk_score >= 12:
        band, sla = "HIGH", 14
    elif risk_score >= 6:
        band, sla = "MEDIUM", 30
    else:
        band, sla = "LOW", 90

    return RiskScore(
        confidentiality=confidentiality,
        integrity=integrity,
        availability=availability,
        likelihood=adjusted_likelihood,
        impact_overall=impact_overall,
        risk_score=risk_score,
        risk_band=band,
        sla_days=sla,
    )


def evaluate_faithfulness(response: str, chunks: List[RetrievedChunk]) -> bool:
    if not chunks:
        return True
    combined_context = " ".join(c.content for c in chunks).lower()
    claim_patterns = [
        r"\b\d+\s*(hours?|days?|weeks?|months?)\b",
        r"\bcve-\d{4}-\d+\b",
    ]
    for pattern in claim_patterns:
        for claim in re.findall(pattern, response, re.IGNORECASE):
            claim_text = claim if isinstance(claim, str) else claim[0]
            if claim_text.lower() not in combined_context:
                return False
    return True


SYSTEM_BASE = """You are the GRC Nexus AI Co-Pilot — an expert cybersecurity governance, risk, and compliance assistant built into GRC Nexus.

Your capabilities:
- Answer compliance and policy questions accurately with citations from the loaded 9 frameworks
- Analyze vulnerability findings, score CIA impact + likelihood, and propose structured Risk Register entries
- Summarize and explain live tenant GRC metrics (Assets, Findings, Risks, Controls, Assessments, Unread Notifications) when provided

Rules:
- If the user asks about notifications, alerts, assets, risks, or current workspace status, answer directly using the LIVE GRC NEXUS TENANT SNAPSHOT before citing any frameworks.
- Only cite policy sections present in the retrieved RAG context. Do not invent clause numbers or SLAs.
- Use clear, concise markdown formatting.
- Reference live GRC Nexus organization data accurately when supplied in context.
"""


def _format_live_grc_context(grc_context: Optional[Dict[str, Any]]) -> str:
    if not grc_context:
        return ""
    org_name = grc_context.get("organization_name") or "Global Workspace"
    user_role = grc_context.get("user_role") or "Authenticated User"
    restricted = set(grc_context.get("restricted_modules") or [])
    lines = [
        f"\n--- LIVE GRC NEXUS TENANT SNAPSHOT ({org_name}) ---",
        f"- Signed-in Role Scope: {user_role}",
        f"- Active Assets: {grc_context.get('assets_count', 0)}",
    ]
    if "vulnerabilities" not in restricted and grc_context.get("findings_open") is not None:
        lines.append(
            f"- Vulnerability Findings: {grc_context.get('findings_open', 0)} open "
            f"(Critical: {grc_context.get('findings_critical', 0)})"
        )
    lines.extend([
        f"- Active Risks: {grc_context.get('risks_active', 0)} (Appetite Breached: {grc_context.get('risks_breached', 0)})",
        f"- Implemented Controls: {grc_context.get('controls_implemented', 0)} / {grc_context.get('controls_total', 0)} (Effective: {grc_context.get('controls_effective', 0)})",
        f"- Compliance Assessments: {grc_context.get('assessments_count', 0)} (Avg Readiness: {grc_context.get('avg_readiness', 0)}%)",
        f"- Open Tickets: {grc_context.get('tickets_open', 0)} | Open Incidents: {grc_context.get('incidents_open', 0)}",
    ])
    if restricted:
        lines.append(
            f"- Restricted Modules For This Role (do not disclose or fabricate): {', '.join(sorted(restricted))}"
        )
    top_risks = grc_context.get("top_risks") or []
    if top_risks:
        lines.append("- Top Risks: " + "; ".join(top_risks[:3]))
    recent_assets = grc_context.get("recent_assets") or []
    if recent_assets:
        lines.append("- Recent Assets: " + "; ".join(recent_assets[:5]))
    recent_tickets = grc_context.get("recent_tickets") or []
    if recent_tickets:
        lines.append("- Recent Open Tickets: " + "; ".join(recent_tickets[:5]))
    if "vendors" not in restricted:
        recent_vendors = grc_context.get("recent_vendors") or []
        if recent_vendors:
            lines.append("- Recent Vendors: " + "; ".join(recent_vendors[:5]))
    unread_notifs = grc_context.get("unread_notifications") or []
    if unread_notifs:
        lines.append(
            f"- Unread Notifications ({grc_context.get('unread_notifications_count', len(unread_notifs))}): "
            + "; ".join(unread_notifs[:8])
        )
    lines.append("--- END LIVE SNAPSHOT ---")
    return "\n".join(lines)


def build_messages(
    user_query: str,
    history: List[ConversationMessage],
    chunks: List[RetrievedChunk],
    intent: Intent,
    extra_context: str = "",
    grc_context: Optional[Dict[str, Any]] = None,
) -> List[dict]:
    messages = [{"role": "system", "content": SYSTEM_BASE}]

    live_ctx = _format_live_grc_context(grc_context)
    if live_ctx:
        messages.append({"role": "system", "content": live_ctx})

    if chunks and intent in (Intent.POLICY_QUERY, Intent.VULNERABILITY_FINDING):
        ctx_lines = ["\n--- RETRIEVED POLICY KNOWLEDGE BASE (RAG) ---"]
        for i, c in enumerate(chunks, 1):
            ctx_lines.append(c.format_for_prompt(i))
            ctx_lines.append("---")
        ctx_lines.append("--- END RETRIEVED CONTEXT ---\n")
        ctx_lines.append(
            "Use the retrieved policy sections above to ground your answer and cite specific frameworks/clauses."
        )
        messages.append({"role": "system", "content": "\n".join(ctx_lines)})

    if extra_risk := extra_context:
        messages.append({"role": "system", "content": extra_risk})

    for msg in history[-12:]:
        if msg.role in ("user", "assistant"):
            messages.append({"role": msg.role, "content": msg.content})

    messages.append({"role": "user", "content": user_query})
    return messages


CASUAL_RESPONSES = {
    "greeting": [
        "Hello! I'm the **GRC Nexus AI Co-Pilot**. Ask me about compliance frameworks (ISO 27001, NIST CSF 2.0, CIS v8, SOC 2, NRB guidelines), paste a security finding for deterministic risk scoring, or ask for your live organization posture.",
        "Hi there! Ready to assist with policy guidance, vulnerability triage, and Risk Register drafting inside GRC Nexus.",
    ],
    "how_are_you": [
        "All RAG & risk-scoring engines are online! What security or compliance question can I help with?",
    ],
    "thanks": [
        "Happy to help! Let me know if you want to evaluate another finding or inspect a framework control.",
    ],
    "default": [
        "Got it! Ask me about compliance controls, vulnerability risk scoring, or your organization's live GRC status.",
    ],
}


def handle_casual(message: str) -> str:
    msg_lower = message.lower().strip()
    if any(w in msg_lower for w in ["hi", "hello", "hey", "howdy", "yo", "sup"]):
        return random.choice(CASUAL_RESPONSES["greeting"])
    if "how are" in msg_lower or "how r u" in msg_lower:
        return random.choice(CASUAL_RESPONSES["how_are_you"])
    if any(w in msg_lower for w in ["thank", "thx", "thanks"]):
        return random.choice(CASUAL_RESPONSES["thanks"])
    return random.choice(CASUAL_RESPONSES["default"])


class ISDAgent:
    """Stateless-friendly per-request orchestrator for GRC Nexus AI Co-Pilot."""

    def __init__(self, knowledge_base: KnowledgeBase):
        self.kb = knowledge_base
        self.retriever = HybridRetriever(knowledge_base, use_reranker=True)
        self.llm = LLMClient()

    def chat(
        self,
        user_message: str,
        history: Optional[List[ConversationMessage]] = None,
        grc_context: Optional[Dict[str, Any]] = None,
    ) -> AgentResponse:
        turn_history = list(history or [])
        intent = classify_intent(user_message)

        if intent == Intent.CASUAL:
            return AgentResponse(
                reply=handle_casual(user_message),
                intent=intent,
                provider=self.llm.provider,
            )

        if intent == Intent.STATUS_QUERY:
            return AgentResponse(
                reply=self._handle_status_query(grc_context),
                intent=intent,
                provider=self.llm.provider,
            )

        if intent == Intent.WORKSPACE_ACTION:
            reply, action = self._build_workspace_action(user_message, grc_context)
            return AgentResponse(
                reply=reply,
                intent=intent,
                workspace_action=action,
                provider=self.llm.provider,
            )

        hist_dicts = [{"role": m.role, "content": m.content} for m in turn_history]
        chunks = self.retriever.retrieve(user_message, conversation_history=hist_dicts)

        risk_score = None
        risk_draft = None
        extra_context = ""
        if intent == Intent.VULNERABILITY_FINDING:
            risk_score, risk_draft, extra_context = self._analyze_vulnerability(user_message, chunks)

        messages = build_messages(
            user_query=user_message,
            history=turn_history,
            chunks=chunks,
            intent=intent,
            extra_context=extra_context,
            grc_context=grc_context,
        )
        reply, used_fallback = self.llm.chat(messages)
        faithful = evaluate_faithfulness(reply, chunks)

        return AgentResponse(
            reply=reply,
            intent=intent,
            citations=chunks,
            risk_score=risk_score,
            risk_register_draft=risk_draft,
            faithfulness_ok=faithful,
            used_fallback=used_fallback,
            provider=self.llm.provider,
        )

    def _handle_status_query(self, grc_context: Optional[Dict[str, Any]] = None) -> str:
        chunk_count = self.kb.count() if hasattr(self.kb, "count") else 0
        llm_label = (
            f"{self.llm.provider.upper()} ({self.llm.model_name})"
            if self.llm._client
            else "Grounded Offline RAG Synthesizer"
        )
        org_name = (grc_context or {}).get("organization_name") or "Platform Workspace"
        lines = [
            f"### GRC Nexus Posture & AI Engine Status — {org_name}\n",
        ]
        if grc_context:
            restricted = set(grc_context.get("restricted_modules") or [])
            user_role = grc_context.get("user_role")
            if user_role:
                lines.append(f"Role scope: **{user_role}**\n")
            lines.extend([
                "| Live GRC Register | Current Scope Metrics |",
                "|:---|:---|",
                f"| **Assets** | {grc_context.get('assets_count', 0)} active |",
            ])
            if "vulnerabilities" not in restricted and grc_context.get("findings_open") is not None:
                lines.append(
                    f"| **Vulnerability Findings** | {grc_context.get('findings_open', 0)} open ({grc_context.get('findings_critical', 0)} Critical) |"
                )
            lines.extend([
                f"| **Risk Register** | {grc_context.get('risks_active', 0)} open ({grc_context.get('risks_breached', 0)} appetite breached) |",
                f"| **Controls** | {grc_context.get('controls_implemented', 0)}/{grc_context.get('controls_total', 0)} implemented ({grc_context.get('controls_effective', 0)} Effective) |",
                f"| **Compliance Assessments** | {grc_context.get('assessments_count', 0)} active (Avg readiness: {grc_context.get('avg_readiness', 0)}%) |",
                f"| **Operations** | {grc_context.get('tickets_open', 0)} open tickets · {grc_context.get('incidents_open', 0)} open incidents |\n",
            ])
            sections = [
                ("**Recent Active Assets:**", grc_context.get("recent_assets") or []),
                ("**Top Open Risks:**", grc_context.get("top_risks") or []),
                ("**Open Tickets:**", grc_context.get("recent_tickets") or []),
            ]
            if "vendors" not in restricted:
                sections.append(("**Registered Vendors:**", grc_context.get("recent_vendors") or []))
            for heading, items in sections:
                if items:
                    lines.append(heading)
                    for item in items:
                        lines.append(f"- {item}")
                    lines.append("")
        lines.extend([
            "| AI Subsystem | Status |",
            "|:---|:---|",
            f"| Policy Knowledge Base | Active — 9 frameworks, {chunk_count} indexed chunks |",
            f"| Hybrid Retrieval | ChromaDB Dense (`all-MiniLM-L6-v2`) + BM25 + RRF + Cross-Encoder |",
            f"| Synthesis Mode | {llm_label} |",
        ])
        return "\n".join(lines)

    def _analyze_vulnerability(
        self,
        message: str,
        chunks: List[RetrievedChunk],
    ) -> tuple[RiskScore, dict, str]:
        msg_lower = message.lower()

        c = 4 if any(w in msg_lower for w in ["data", "pii", "credentials", "password", "key", "leak", "breach", "exposure", "customer"]) else 3
        i = (
            5 if any(w in msg_lower for w in ["rce", "remote code", "sql injection", "sqli", "command injection", "arbitrary"]) else
            4 if any(w in msg_lower for w in ["modify", "tamper", "alter", "write", "update", "delete", "xss"]) else 3
        )
        a = 4 if any(w in msg_lower for w in ["dos", "denial", "crash", "down", "outage", "unavailable", "ransomware"]) else 3
        l = (
            5 if any(w in msg_lower for w in ["actively exploited", "cisa kev", "weaponized", "metasploit"]) else
            4 if any(w in msg_lower for w in ["poc", "proof of concept", "public exploit", "exposed", "unauthenticated"]) else
            3
        )

        internet_facing = any(w in msg_lower for w in ["internet", "public", "external", "web", "api", "cloud", "exposed"])
        customer_data = any(w in msg_lower for w in ["customer", "user", "pii", "personal", "payment", "cardholder", "patient"])

        rs = calculate_risk(c, i, a, l, internet_facing, customer_data)
        summary_title = message.strip().splitlines()[0][:140]
        if len(summary_title) < 8:
            summary_title = f"Security Finding ({rs.risk_band} Risk)"

        draft = {
            "title": summary_title,
            "risk_band": rs.risk_band,
            "risk_score": rs.risk_score,
            "impact_overall": rs.impact_overall,
            "likelihood": rs.likelihood,
            "sla_days": rs.sla_days,
            "cia": {"confidentiality": c, "integrity": i, "availability": a},
            "recommended_treatment": "mitigate" if rs.risk_band in ("CRITICAL", "HIGH", "MEDIUM") else "accept",
            "policy_refs": [ch.citation for ch in chunks[:3]],
            "description": (
                f"AI-triaged security finding.\n"
                f"Summary: {message.strip()[:800]}\n"
                f"CIA Rating: C={c}, I={i}, A={a} -> Overall Impact={rs.impact_overall}/5, "
                f"Adjusted Likelihood={rs.likelihood}/5, Inherent Score={rs.risk_score}/25 ({rs.risk_band}).\n"
                f"Recommended SLA: {rs.sla_days} days.\n"
                f"Citations: {', '.join(ch.citation for ch in chunks[:3]) or 'N/A'}"
            ),
        }
        extra = (
            f"### Risk Calculation Result (CIA x Likelihood)\n"
            f"- CIA Scores: C={c}, I={i}, A={a} (Overall Impact: **{rs.impact_overall}/5**)\n"
            f"- Adjusted Likelihood: **{rs.likelihood}/5** (Internet-facing: {internet_facing}, Sensitive data: {customer_data})\n"
            f"- Inherent Risk Score: **{rs.risk_score}/25 ({rs.risk_band})**\n"
            f"- Recommended Remediation SLA: **{rs.sla_days} days**"
        )
        return rs, draft, extra

    def _build_workspace_action(
        self,
        message: str,
        grc_context: Optional[Dict[str, Any]] = None,
    ) -> tuple[str, dict]:
        norm = _normalize_typos(message or "").strip()
        low = norm.lower()
        org_name = (grc_context or {}).get("organization_name") or "Active Organization"

        # Determine target entity
        if re.search(r"\b(assets?|servers?|devices?|hosts?|laptops?|databases?)\b", low):
            entity_type = "asset"
            entity_label = "Asset"
        elif re.search(r"\b(tickets?|tasks?)\b", low):
            entity_type = "ticket"
            entity_label = "Ticket"
        elif re.search(r"\b(vendors?|suppliers?)\b", low):
            entity_type = "vendor"
            entity_label = "Vendor"
        elif re.search(r"\b(incidents?|breaches|breach)\b", low):
            entity_type = "incident"
            entity_label = "Incident"
        elif re.search(r"\b(controls?)\b", low):
            entity_type = "control"
            entity_label = "Control"
        elif re.search(r"\b(policies|policy)\b", low):
            entity_type = "policy"
            entity_label = "Policy"
        else:
            entity_type = "risk"
            entity_label = "Risk"

        allowed_actions = (grc_context or {}).get("allowed_actions")
        if allowed_actions is not None and entity_type not in allowed_actions:
            role_label = (grc_context or {}).get("user_role") or "your current role"
            return (
                f"Your current account role (**{role_label}**) does not have permission to create "
                f"**{entity_label}** records in **{org_name}**.",
                None,
            )

        # Extract candidate name/title
        quoted = re.search(r'["\']([^"\']{2,140})["\']', norm)
        named = re.search(r"\b(?:named|called|titled|name is|title is)\s+([^,.?!;]{2,140})", norm, re.IGNORECASE)
        if quoted:
            raw_title = quoted.group(1).strip()
        elif named:
            raw_title = re.split(r"\s+(?:in|under|with|to|for)\s+(?:test|prod|production|staging|dev|development|dr)\b", named.group(1), flags=re.IGNORECASE)[0].strip()
        else:
            cleaned = norm
            prefix_re = re.compile(
                r"^(?:hey|hi|hello|yo|ok|okay|so|bro|buddy|ai|copilot|please|pls|can you|could you|would you|"
                r"will you|i want you to|i want to|i need you to|i need to|help me|let's|lets)[,\s]+",
                re.IGNORECASE,
            )
            while True:
                nxt = prefix_re.sub("", cleaned).strip()
                if nxt == cleaned:
                    break
                cleaned = nxt
            cleaned = re.sub(
                r"^(?:add|create|register|log|open|make|insert|record|stage|put)\s+",
                "",
                cleaned,
                flags=re.IGNORECASE,
            )
            cleaned = re.sub(r"^(?:one|an?|the|new)\s+", "", cleaned, flags=re.IGNORECASE)
            cleaned = re.sub(
                r"\s+(?:in here|right here|here|for me|into the system|to the system|in workspace|please)[?.!\s]*$",
                "",
                cleaned,
                flags=re.IGNORECASE,
            ).strip(" .?!,")
            cleaned = re.sub(r"\s+(?:in|with)\s+(?:test|prod|production|staging|dev|development)\s+environment$", "", cleaned, flags=re.IGNORECASE).strip()
            raw_title = cleaned

        raw_low = raw_title.lower().strip()
        if not raw_title or raw_low in ("test", f"test {entity_type}", f"test {entity_type}s"):
            raw_title = f"Test {entity_label}" if "test" in low else f"New {entity_label}"
        elif raw_low in (entity_type, f"{entity_type}s", "server", "device", "host", "database"):
            raw_title = f"Test {raw_title.title()}" if "test" in low else f"New {raw_title.title()}"
        elif raw_title == raw_title.lower():
            raw_title = raw_title.title()

        raw_title = raw_title[:200]
        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", norm)
        host_match = re.search(r"\b([a-zA-Z0-9-]+\.[a-zA-Z0-9.-]+)\b", norm)
        host_val = ""
        if host_match and not re.match(r"^\d+\.\d+\.\d+\.\d+$", host_match.group(1)):
            host_val = host_match.group(1)

        if entity_type == "asset":
            if re.search(r"\b(software|app|application|api|saas|erp)\b", low):
                asset_type = "software"
            elif re.search(r"\b(database|db|data|bucket|storage|s3)\b", low):
                asset_type = "data"
            elif re.search(r"\b(network|firewall|router|switch|vpn|gateway)\b", low):
                asset_type = "network"
            elif re.search(r"\b(service|cloud|microservice|cluster)\b", low):
                asset_type = "service"
            else:
                asset_type = "hardware"

            if "staging" in low:
                environment = "staging"
            elif re.search(r"\b(dev|development)\b", low):
                environment = "development"
            elif re.search(r"\b(dr|disaster recovery)\b", low):
                environment = "dr"
            elif "test" in low:
                environment = "test"
            else:
                environment = "production"

            criticality = 4 if "critical" in low else (3 if "high" in low else (1 if "low" in low else 2))
            fields = {
                "name": raw_title,
                "asset_type": asset_type,
                "environment": environment,
                "criticality": criticality,
                "ip_address": ip_match.group(0) if ip_match else "",
                "hostname": host_val,
                "description": f"Created via GRC Nexus AI Co-Pilot from request: {norm[:300]}",
            }
            summary_lines = [
                f"### Ready to Create Asset in **{org_name}**\n",
                f"- **Name:** `{fields['name']}`",
                f"- **Type:** `{asset_type}` · **Environment:** `{environment}` · **Criticality:** `{criticality}/4`",
            ]
            if fields["ip_address"]:
                summary_lines.append(f"- **IP Address:** `{fields['ip_address']}`")
        elif entity_type == "risk":
            lik = 4 if "high" in low or "critical" in low else (2 if "low" in low else 3)
            imp = 5 if "critical" in low else (4 if "high" in low else (2 if "low" in low else 3))
            fields = {
                "title": raw_title,
                "likelihood": lik,
                "impact": imp,
                "treatment_strategy": "accept" if "accept" in low else ("transfer" if "transfer" in low else ("avoid" if "avoid" in low else "mitigate")),
                "description": f"Logged via GRC Nexus AI Co-Pilot: {norm[:400]}",
            }
            summary_lines = [
                f"### Ready to Add Risk in **{org_name}**\n",
                f"- **Title:** `{fields['title']}`",
                f"- **Likelihood:** `{lik}/5` · **Impact:** `{imp}/5` · **Treatment:** `{fields['treatment_strategy']}`",
            ]
        elif entity_type == "ticket":
            prio = 4 if "critical" in low else (3 if "high" in low else (1 if "low" in low else 2))
            fields = {
                "title": raw_title,
                "priority": prio,
                "description": f"Created via GRC Nexus AI Co-Pilot: {norm[:400]}",
            }
            summary_lines = [
                f"### Ready to Open Ticket in **{org_name}**\n",
                f"- **Title:** `{fields['title']}`",
                f"- **Priority:** `{prio}/4`",
            ]
        elif entity_type == "vendor":
            svc = (
                "cloud" if re.search(r"\b(cloud|aws|azure|gcp|hosting)\b", low) else
                "managed" if "managed" in low else
                "consulting" if "consult" in low else
                "payments" if "payment" in low else
                "hardware" if "hardware" in low else
                "saas"
            )
            tier = 1 if "critical" in low or "tier 1" in low else (2 if "important" in low or "tier 2" in low else 3)
            fields = {
                "name": raw_title,
                "service": svc,
                "tier": tier,
                "description": f"Registered via GRC Nexus AI Co-Pilot: {norm[:400]}",
            }
            summary_lines = [
                f"### Ready to Register Vendor in **{org_name}**\n",
                f"- **Vendor Name:** `{fields['name']}`",
                f"- **Service:** `{svc}` · **Criticality:** `Tier {tier}`",
            ]
        elif entity_type == "incident":
            sev = "critical" if "critical" in low else ("high" if "high" in low else ("low" if "low" in low else "medium"))
            itype = (
                "phishing" if "phish" in low else
                "ransomware" if "ransom" in low else
                "malware" if "malware" in low else
                "data_breach" if "breach" in low or "leak" in low else
                "unauthorized_access" if "unauthor" in low else
                "ddos" if "ddos" in low else
                "other"
            )
            fields = {
                "title": raw_title,
                "severity": sev,
                "incident_type": itype,
                "description": f"Reported via GRC Nexus AI Co-Pilot: {norm[:400]}",
            }
            summary_lines = [
                f"### Ready to Log Security Incident in **{org_name}**\n",
                f"- **Title:** `{fields['title']}`",
                f"- **Severity:** `{sev}` · **Type:** `{itype}`",
            ]
        elif entity_type == "control":
            code_match = re.search(r"\b(CTL-[A-Za-z0-9-]+)\b", norm, re.IGNORECASE)
            ctype = "detective" if "detective" in low else ("corrective" if "corrective" in low else "preventive")
            fields = {
                "name": raw_title,
                "code": code_match.group(1).upper() if code_match else "",
                "control_type": ctype,
                "description": f"Created via GRC Nexus AI Co-Pilot: {norm[:400]}",
            }
            summary_lines = [
                f"### Ready to Create Control in **{org_name}**\n",
                f"- **Name:** `{fields['name']}` · **Type:** `{ctype}`",
            ]
        else:  # policy
            code_match = re.search(r"\b(POL-[A-Za-z0-9-]+)\b", norm, re.IGNORECASE)
            fields = {
                "title": raw_title,
                "code": code_match.group(1).upper() if code_match else "",
                "description": f"Drafted via GRC Nexus AI Co-Pilot: {norm[:400]}",
            }
            summary_lines = [
                f"### Ready to Create Policy Draft in **{org_name}**\n",
                f"- **Title:** `{fields['title']}`",
            ]

        summary_lines.append(f"\nReview or tweak the fields below, then click **Create {entity_label}** to save it straight into **{org_name}**.")
        return "\n".join(summary_lines), {
            "entity_type": entity_type,
            "label": entity_label,
            "organization": org_name,
            "fields": fields,
        }
