"""Multi-format compliance & security policy chunking engine for GRC Nexus AI.

Splits Markdown, Excel (.xlsx/.xls), and CSV compliance & bank security policies.
Extracts structured metadata, creates contextual breadcrumbs, and generates BM25 keyword tags.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import yaml
from langchain_text_splitters import RecursiveCharacterTextSplitter
from pydantic import BaseModel, Field


class PolicyMetadata(BaseModel):
    code: str
    title: str
    version: str = "1.0"
    category: str = "GENERAL_POLICY"
    effective_date: Optional[str] = None
    review_cycle: Optional[str] = None
    owner_role: Optional[str] = None
    summary: Optional[str] = None


class PolicyChunk(BaseModel):
    chunk_id: str
    document_code: str
    document_title: str
    section_title: str
    category: str
    content: str
    full_text_with_context: str
    keywords: List[str] = Field(default_factory=list)
    citation: str
    token_estimate: int
    owner_role: Optional[str] = "Security Governance & Compliance"


STOP_WORDS = {
    "a", "an", "the", "and", "or", "in", "on", "at", "to", "for", "with",
    "by", "from", "of", "about", "into", "through", "during", "before",
    "after", "above", "below", "is", "are", "was", "were", "be", "been",
    "being", "have", "has", "had", "do", "does", "did", "can", "could",
    "will", "would", "shall", "should", "may", "might", "must", "it",
    "its", "they", "them", "their", "we", "our", "you", "your", "this",
    "that", "these", "those", "each", "every", "all", "both", "such",
    "nan", "none", "null", "unnamed", "overview",
}


def extract_keywords(text: str, extra_tags: Optional[List[str]] = None) -> List[str]:
    """Extract distinctive alphanumeric keywords for BM25 and sparse indexing."""
    tokens = re.findall(r"\b[a-zA-Z0-9_.-]{2,}\b", text.lower())
    filtered = [t for t in tokens if t not in STOP_WORDS and not t.isdigit() and len(t) > 1]

    if extra_tags:
        for tag in extra_tags:
            if not tag:
                continue
            for sub in re.split(r"[\s_/\-.:]+", str(tag).lower()):
                if sub and sub not in STOP_WORDS and len(sub) > 1:
                    filtered.append(sub)

    return list(dict.fromkeys(filtered))


def parse_frontmatter(content: str) -> tuple[Dict[str, Any], str]:
    """Extract YAML frontmatter and remaining Markdown body."""
    frontmatter_pattern = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)
    match = frontmatter_pattern.match(content)
    if match:
        raw_yaml = match.group(1)
        body = content[match.end():]
        try:
            meta = yaml.safe_load(raw_yaml) or {}
            return meta, body.strip()
        except Exception:
            return {}, content
    return {}, content


def split_markdown_by_sections(markdown_text: str) -> List[Dict[str, str]]:
    """Split markdown text into sections based on '## ' header markers."""
    lines = markdown_text.split("\n")
    sections: List[Dict[str, str]] = []
    current_title = "Overview"
    current_lines: List[str] = []

    for line in lines:
        if line.startswith("## "):
            if current_lines:
                sections.append({
                    "section_title": current_title,
                    "body": "\n".join(current_lines).strip(),
                })
                current_lines = []
            current_title = line.replace("## ", "").strip()
        else:
            current_lines.append(line)

    if current_lines:
        sections.append({
            "section_title": current_title,
            "body": "\n".join(current_lines).strip(),
        })

    return [s for s in sections if s["body"]]


FRAMEWORK_META_MAP = {
    "cis_controls_v8": {
        "code": "CIS-v8",
        "title": "CIS Critical Security Controls Version 8",
        "category": "TECHNICAL_SECURITY_CONTROLS",
        "owner": "Security Architecture & Operations",
    },
    "cmmc_2.0_controls": {
        "code": "CMMC-2.0",
        "title": "Cybersecurity Maturity Model Certification (CMMC 2.0)",
        "category": "DEFENSE_COMPLIANCE",
        "owner": "GRC & Defense Compliance Lead",
    },
    "cobit_2019_objectives": {
        "code": "COBIT-2019",
        "title": "COBIT 2019 Governance & Management Objectives",
        "category": "IT_GOVERNANCE",
        "owner": "IT Governance & Audit Committee",
    },
    "iso27001_controls": {
        "code": "ISO-27001",
        "title": "ISO/IEC 27001:2022 Information Security Controls (Annex A)",
        "category": "ISMS_STANDARDS",
        "owner": "Chief Information Security Officer (CISO)",
    },
    "iso42001_controls": {
        "code": "ISO-42001",
        "title": "ISO/IEC 42001:2023 Artificial Intelligence Management System",
        "category": "AI_GOVERNANCE",
        "owner": "Head of AI Safety & Governance",
    },
    "nist_csf_2.0": {
        "code": "NIST-CSF-2.0",
        "title": "NIST Cybersecurity Framework (CSF 2.0)",
        "category": "CYBER_RISK_FRAMEWORK",
        "owner": "Enterprise Risk & Resilience Team",
    },
    "nrb_ai_guidelines": {
        "code": "NRB-AI-2025",
        "title": "Nepal Rastra Bank (NRB) Artificial Intelligence Guidelines (2025)",
        "category": "BANK_AI_REGULATION",
        "owner": "Bank Compliance & IT Steering Committee",
    },
    "nrb_artificial_intelligence": {
        "code": "NRB-AI-2025",
        "title": "Nepal Rastra Bank (NRB) Artificial Intelligence Policy (2025)",
        "category": "BANK_AI_REGULATION",
        "owner": "Bank Compliance & IT Steering Committee",
    },
    "nrb_cyber_resilience": {
        "code": "NRB-CRG-2023",
        "title": "Nepal Rastra Bank (NRB) Cyber Resilience Guidelines (August 2023)",
        "category": "BANK_CYBER_REGULATION",
        "owner": "Bank Information Security Officer (CISO) & NRB Liaison",
    },
    "soc2_controls": {
        "code": "SOC-2",
        "title": "SOC 2 Trust Services Criteria (TSC)",
        "category": "AUDIT_ATTESTATION",
        "owner": "Internal Audit & Third-Party Assurance",
    },
}


def get_framework_meta(stem: str) -> Dict[str, str]:
    """Resolve framework code and metadata from the filename."""
    norm = re.sub(r"[^a-zA-Z0-9]+", "_", stem.lower()).strip("_")
    for key, meta in FRAMEWORK_META_MAP.items():
        if key in norm or norm.startswith(key):
            return meta

    code_part = stem.split("_")[0].upper()
    return {
        "code": code_part if len(code_part) > 2 else "GRC-POL",
        "title": stem.replace("_", " ").title(),
        "category": "SECURITY_POLICY",
        "owner": "Information Security & Compliance",
    }


def chunk_excel_file(file_path: Path) -> List[PolicyChunk]:
    """Parse multi-sheet Excel files containing security controls/requirements."""
    import pandas as pd

    meta = get_framework_meta(file_path.stem)
    excel = pd.ExcelFile(file_path)
    chunks: List[PolicyChunk] = []

    for sheet in excel.sheet_names:
        if sheet.lower() in ["cover", "title"] or "overview" in sheet.lower():
            try:
                df_cover = pd.read_excel(file_path, sheet_name=sheet)
                if len(df_cover) < 15 and len(df_cover.columns) <= 3:
                    continue
            except Exception:
                pass

        try:
            df = pd.read_excel(file_path, sheet_name=sheet)
        except Exception:
            continue

        if df.empty or len(df) == 0:
            continue

        cols_map = {str(c): str(c).strip() for c in df.columns}
        df.rename(columns=cols_map, inplace=True)
        cols_lower = {str(c).lower(): str(c) for c in df.columns}

        def find_col(aliases: List[str]) -> Optional[str]:
            for a in aliases:
                for c_low, orig in cols_lower.items():
                    if a == c_low or a in c_low:
                        return orig
            return None

        col_id = find_col(["safeguard", "control id", "practice id", "ref", "req id", "objective id", "subcategory id", "clause", "control #", "id"])
        col_title = find_col(["title", "name", "short name", "objective name", "topic", "criterion", "category", "function"])
        col_desc = find_col(["description", "practice statement", "requirement (summary)", "outcome (description)", "focus (summary)", "control (summary)", "what it means (summary)", "key wording", "statement"])
        col_category = find_col(["domain", "category", "trust services criteria", "section", "area", "security function", "control group"])

        for idx, row in df.iterrows():
            if row.dropna().empty:
                continue

            control_id_val = str(row[col_id]).strip() if col_id and pd.notna(row[col_id]) else f"SEC-{sheet[:4].upper()}-{idx+1:03d}"
            if control_id_val.lower() in ["nan", "none", ""]:
                control_id_val = f"{meta['code']}-{sheet[:4].upper()}-{idx+1:03d}"

            title_val = str(row[col_title]).strip() if col_title and pd.notna(row[col_title]) and str(row[col_title]).lower() != "nan" else f"Control {control_id_val}"
            desc_val = str(row[col_desc]).strip() if col_desc and pd.notna(row[col_desc]) and str(row[col_desc]).lower() != "nan" else ""

            extra_details: List[str] = []
            for c in df.columns:
                if c not in [col_id, col_title, col_desc] and not str(c).startswith("Unnamed") and pd.notna(row[c]):
                    v = str(row[c]).strip()
                    if v and v.lower() != "nan":
                        extra_details.append(f"- **{c}**: {v}")

            category_val = str(row[col_category]).strip() if col_category and pd.notna(row[col_category]) and str(row[col_category]).lower() != "nan" else sheet
            section_title = f"{sheet} - {title_val}" if sheet not in title_val else title_val

            body_parts = []
            if desc_val:
                body_parts.append(desc_val)
            if extra_details:
                body_parts.append("\n" + "\n".join(extra_details))

            content_body = "\n".join(body_parts).strip()
            if not content_body:
                content_body = f"Compliance control {control_id_val}: {title_val} under {sheet}."

            citation = f"[{meta['code']} §{control_id_val} - {title_val[:35]}]"
            full_text = (
                f"# Framework: {meta['title']} ({meta['code']})\n"
                f"## Section: {sheet} | Domain: {category_val}\n"
                f"### Control {control_id_val}: {title_val}\n\n"
                f"{content_body}\n"
            )
            keywords = extract_keywords(
                text=f"{control_id_val} {title_val} {category_val} {content_body}",
                extra_tags=[meta['code'], meta['category'], sheet, control_id_val],
            )
            chunks.append(PolicyChunk(
                chunk_id=f"{meta['code']}_{sheet}_{control_id_val}_{idx}".replace(" ", "_").replace("/", "_"),
                document_code=meta['code'],
                document_title=meta['title'],
                section_title=section_title,
                category=meta['category'],
                content=content_body,
                full_text_with_context=full_text,
                keywords=keywords,
                citation=citation,
                token_estimate=max(1, len(full_text) // 4),
                owner_role=meta['owner'],
            ))

    return chunks


class PolicyChunker:
    """Chunker supporting Markdown, Excel (.xlsx/.xls), and CSV policy files."""

    def __init__(self, chunk_size: int = 500, chunk_overlap: int = 60):
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
        self.text_splitter = RecursiveCharacterTextSplitter(
            chunk_size=chunk_size * 4,
            chunk_overlap=chunk_overlap * 4,
            separators=["\n\n", "\n", ". ", "; ", ", ", " "],
            keep_separator=True,
        )

    def chunk_file(self, file_path: Union[str, Path]) -> List[PolicyChunk]:
        path = Path(file_path)
        suffix = path.suffix.lower()

        if suffix in [".xlsx", ".xls"]:
            return chunk_excel_file(path)

        if suffix == ".csv":
            import pandas as pd
            df = pd.read_csv(path)
            meta = get_framework_meta(path.stem)
            chunks: List[PolicyChunk] = []
            for idx, row in df.iterrows():
                content_str = " | ".join(f"{c}: {row[c]}" for c in df.columns if pd.notna(row[c]))
                citation = f"[{meta['code']} §Row-{idx+1}]"
                full_text = f"# {meta['title']}\n## {path.stem}\n{content_str}"
                chunks.append(PolicyChunk(
                    chunk_id=f"{meta['code']}_{idx}",
                    document_code=meta['code'],
                    document_title=meta['title'],
                    section_title=path.stem,
                    category=meta['category'],
                    content=content_str,
                    full_text_with_context=full_text,
                    keywords=extract_keywords(content_str, [meta['code']]),
                    citation=citation,
                    token_estimate=max(1, len(full_text) // 4),
                    owner_role=meta['owner'],
                ))
            return chunks

        raw_text = path.read_text(encoding="utf-8")
        raw_meta, body = parse_frontmatter(raw_text)
        meta = PolicyMetadata(
            code=raw_meta.get("code", path.stem.upper()),
            title=raw_meta.get("title", path.stem.replace("-", " ").title()),
            version=str(raw_meta.get("version", "1.0")),
            category=raw_meta.get("category", "GENERAL_POLICY"),
            effective_date=raw_meta.get("effectiveDate"),
            review_cycle=raw_meta.get("reviewCycle"),
            owner_role=raw_meta.get("ownerRole", "Security Governance"),
            summary=raw_meta.get("summary"),
        )
        sections = split_markdown_by_sections(body)
        chunks = []
        for sec_idx, sec in enumerate(sections):
            sec_title = sec["section_title"]
            sec_body = sec["body"]
            sub_texts = [sec_body] if len(sec_body) <= self.chunk_size * 4 else self.text_splitter.split_text(sec_body)
            for split_idx, split_text in enumerate(sub_texts):
                chunk_id = f"{meta.code}_{sec_idx:02d}_{split_idx:02d}"
                citation = f"[{meta.code} §{sec_title}]"
                full_text = f"# Document: {meta.title} ({meta.code})\n## Section: {sec_title}\n\n{split_text}"
                keywords = extract_keywords(f"{sec_title} {split_text}", extra_tags=[meta.code, meta.category, sec_title])
                chunks.append(PolicyChunk(
                    chunk_id=chunk_id,
                    document_code=meta.code,
                    document_title=meta.title,
                    section_title=sec_title,
                    category=meta.category,
                    content=split_text,
                    full_text_with_context=full_text,
                    keywords=keywords,
                    citation=citation,
                    token_estimate=max(1, len(full_text) // 4),
                    owner_role=meta.owner_role,
                ))
        return chunks

    def chunk_directory(self, dir_path: Union[str, Path]) -> List[PolicyChunk]:
        directory = Path(dir_path)
        all_chunks: List[PolicyChunk] = []
        if not directory.exists():
            return all_chunks
        files = sorted(
            list(directory.glob("*.md"))
            + list(directory.glob("*.xlsx"))
            + list(directory.glob("*.xls"))
            + list(directory.glob("*.csv"))
        )
        for file_path in files:
            all_chunks.extend(self.chunk_file(file_path))
        return all_chunks
