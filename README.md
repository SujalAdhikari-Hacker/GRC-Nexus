<div align="center">

<img src="docs/branding/grc-nexus-logo.png" alt="GRC Nexus — from assets to assurance" width="420">

# GRC Nexus

### Governance · Risk · Compliance — unified in one correlated, tenant-isolated platform.

*Where is our risk concentrated, what controls mitigate it, and can we prove compliance to an auditor today?*

[![Python](https://img.shields.io/badge/python-3.11-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Django](https://img.shields.io/badge/django-5.2%20LTS-092E20?logo=django&logoColor=white)](https://www.djangoproject.com/)
[![PostgreSQL](https://img.shields.io/badge/postgresql-16%20(FORCE%20RLS)-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/docker--compose-db%20%7C%20ai%20%7C%20web-2496ED?logo=docker&logoColor=white)](docker-compose.yml)
[![AI Engine](https://img.shields.io/badge/AI%20Co--Pilot-Hybrid%20RAG%20(1043%20chunks)-7C3AED)](ai_engine/)
[![Release](https://img.shields.io/badge/release-v4.1.0-00A8E8)](https://github.com/SujalAdhikari-Hacker/GRC-Nexus/releases/tag/v4.1.0)
[![Tests](https://img.shields.io/badge/tests-615%20passing-brightgreen)](#testing)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

<br>

[Overview](#overview) · [Architecture & Diagrams](#architecture--diagrams) · [Capabilities](#platform-capabilities) · [Quick Start](#quick-start) · [Configuration](#configuration) · [Security](#security) · [Testing](#testing) · [Roadmap](#roadmap)

</div>

---

## Overview

**GRC Nexus** is a self-hostable **Multi-Tenant B2B GRC & External Audit Management Platform** engineered for external audit practices, CISOs, and compliance teams. Rather than scattering registers across disconnected spreadsheets, GRC Nexus connects **assets, vendors, scanner findings, risks, controls, policies, frameworks, audits, KRIs, incidents, and remediation tickets** in a single correlated PostgreSQL graph—backed by a **Dockerized Hybrid-RAG AI Co-Pilot**.

### Why GRC Nexus

| Pillar | What It Solves | Implementation |
|---|---|---|
| **True Multi-Tenancy & PostgreSQL RLS** | Hard data separation across client organizations without relying solely on UI filters. | `Organization`, `OrganizationMember`, Python queryset scoping, and PostgreSQL `FORCE ROW LEVEL SECURITY` (`grc_can_access_org(bigint)`). |
| **Two-Layer Workspace & 5-Tier RBAC** | Eliminates module clutter at login and enforces strict separation of duties between auditors, org admins, and compliance officers. | `SUPERADMIN` (`/platform/`), `LEAD_AUDITOR` & `AUDIT_ASSISTANT` (`/portfolio/` -> Client Workspace), single-org `ORG_ADMIN` (`/org-admin/db/`), and `COMPLIANCE_OFFICER` (`/`). |
| **Multi-Scanner Auto-Correlation** | Eliminates manual spreadsheet triage of vulnerability scan exports. | Upload `Nmap`, `OpenVAS`, `Nessus`, or `OWASP ZAP` outputs (`/vulnerabilities/import/`) to auto-sync **Assets, Findings, Derived Risks, Compliance Items, and Tickets**. |
| **Defence-in-Depth Residual Risk Maths** | Prevents weak/untested controls from driving inherent risk scores artificially to zero. | Multiplicative reduction (`residual = inherent × Π(1 - reduction_i)`) weighted by control type and evidence-gated effectiveness testing. |
| **Dockerized Hybrid-RAG AI Co-Pilot** | Instant regulatory & risk guidance without leaking tenant data or requiring external API keys to run. | Dedicated `ai` container (`FastAPI` `:8001`, `1043` chunks across 9 compliance/AI frameworks, cross-encoder reranker, deterministic CIA × Likelihood calculator, 1-click Risk Register staging). |
| **Forensic Accountability & Live Updates** | Audit-ready change traceability and built-in release lifecycle visibility. | Org-Admin-only field-level audit trail (`/history/`, DB + JSONL logs), SHA-256 `EvidenceVersion` digests, and GitHub Releases update detection (`/system/updates/`). |

---

## Architecture & Diagrams

GRC Nexus runs as a coordinated three-service **Docker Compose** stack (`db` PostgreSQL 16 + `ai` FastAPI Hybrid-RAG engine + `web` Django/Gunicorn application) with thin views, dedicated domain services (`*/services.py`), centralized authorization (`core/mixins.py`), and database-enforced tenant isolation (`core/rls.py`).

### End-to-End System & Workflow Flowchart

> Editable Draw.io source: [`docs/diagrams/grc-workflow-flowchart.drawio`](docs/diagrams/grc-workflow-flowchart.drawio)

![GRC Nexus v4.1.0 System Architecture & Workflow Flowchart](docs/diagrams/grc-workflow-flowchart.png)

### Multi-Tenant Entity-Relationship Diagram (ER)

> Editable Draw.io source: [`er-diagram.drawio`](er-diagram.drawio)

![GRC Nexus v4.1.0 Multi-Tenant Entity-Relationship Diagram](er-diagram.drawio.png)

### Tech Stack

| Layer | Technology |
|---|---|
| **Backend** | Python 3.11 · Django 5.2 LTS · Gunicorn · WhiteNoise · `python-decouple` |
| **Database & Isolation** | PostgreSQL 16 (`grc_app` non-superuser role + `FORCE ROW LEVEL SECURITY`) · `django-simple-history` · `django-guardian` |
| **AI Microservice (`ai`)** | FastAPI · PyTorch (CPU) · `all-MiniLM-L6-v2` embeddings · `cross-encoder/ms-marco-MiniLM-L-6-v2` reranker · BM25 + Self-RAG · Optional OpenAI / Groq / Gemini / Ollama |
| **Frontend** | Django Templates · Bootstrap 5.3 · HTMX · Chart.js · `vis-network` |
| **Reporting & Export** | WeasyPrint (watermarked PDFs) · `matplotlib` · `openpyxl` |
| **Threat Intel Feeds** | NIST NVD · FIRST EPSS · CISA KEV · MITRE ATT&CK (STIX) · ThreatCluster · abuse.ch ThreatFox · AlienVault OTX |
| **Infrastructure** | Docker · Docker Compose · GitHub Actions secret scanning |

### Repository Layout

```text
GRC-Nexus/
├── ai_engine/                 # Dockerized FastAPI Hybrid-RAG engine (:8001) + 9 Excel policy frameworks
├── app/
│   ├── ai_assistant/          # Tenant-scoped AI Co-Pilot client, context builder, risk staging (/ai/)
│   ├── assets/                # Asset inventory (AST-XXXX), BIA (RTO/RPO/MTPD), dependency explorer
│   ├── audits/                # Audits, SHA-256 EvidenceVersion, 5-dim scoring, ControlTest, two-stage sign-off
│   ├── config/                # Settings (base/dev/prod), URLs, WSGI
│   ├── controls/              # Control lifecycle board, effectiveness testing, cross-framework mapping
│   ├── core/                  # Multi-tenancy, 4-tier RBAC, RLS, offline QR 2FA, /history/ forensic logs, updates
│   ├── frameworks/            # Frameworks, compliance assessments, SoA, auto-crosswalk propagation
│   ├── incidents/             # Security incidents, triage SLAs, GDPR 72h & NIS2 Art. 23 clocks
│   ├── kris/                  # Key Risk Indicators, RAG thresholds, trend readings
│   ├── policies/              # Policy library, 1-click lifecycle approvals, per-version attestations
│   ├── risks/                 # Risk register, appetite ceilings, multiplicative residual engine, treatments/exceptions
│   ├── threatintel/           # MITRE ATT&CK tactics/techniques matrix, APT actors, IOC feeds
│   ├── tickets/               # Polymorphic remediation tickets + SLA escalation hooks
│   ├── vulnerabilities/       # CVE enrichment + Nmap/OpenVAS/Nessus/ZAP auto-correlator (/vulnerabilities/import/)
│   ├── templates/             # Two-layer shell, module views, print/PDF templates
│   └── static/                # Design system CSS (`brand.css`), CSP-safe JS (`ui.js`), brand assets
├── db/                        # PostgreSQL `grc_app` role bootstrap for FORCE RLS
├── deploy/                    # Reverse-proxy templates (Caddy / nginx)
├── docs/
│   ├── diagrams/              # Editable Draw.io flowchart + high-DPI PNG render
│   ├── branding/              # GRC Nexus logo assets
│   ├── DEPLOYMENT.md          # TLS, reverse-proxy & production deployment runbook
│   ├── EMAIL.md               # UI-configured SMTP, Postfix & Mailpit guide
│   ├── GRC-AUDIT.md           # Control, audit trail & assurance notes
│   └── SECURITY.md            # Security architecture & threat model notes
├── scripts/                   # Repository secret scanner (`scan_secrets.py`)
├── er-diagram.drawio          # Editable Draw.io ER diagram (v4.1.0)
├── er-diagram.drawio.png      # Rendered high-DPI ER diagram
├── docker-compose.yml         # 3-service Compose stack (`db`, `ai`, `web`)
├── .env.example               # Documented 12-factor environment template
└── CHANGELOG.md               # Keep a Changelog history (v1.0.0 -> v4.1.0)
```

---

## Platform Capabilities

### 1. Multi-Tenancy, RBAC & Two-Stage Audit Workflow
- **Five-Tier Role Model:**
  - `SUPERADMIN`: Restricted strictly to Global Django Base (`/admin/`, dedicated `PlatformAdminSite` registering only `Organization`, `OrganizationMember`, `User`, and read-only `ServiceRun`), `/admin-ui/service-runs/`, global framework catalog maintenance, and `/platform/` solely to create/manage `Organization`s and their `ORG_ADMIN` accounts—zero access to tenant GRC data, client workspaces, or `/org-admin/db/`.
  - `LEAD_AUDITOR`: Multi-company portfolio (`/portfolio/`), audit execution and **final sign-off** across audits, evidence, findings, and policies inside assigned client organizations (zero platform/org admin privileges).
  - `AUDIT_ASSISTANT`: Scoped strictly to assigned client organizations; conducts preliminary evidence verification, comments on threads (`ReviewComment`), and submits work for Lead Auditor sign-off.
  - `ORG_ADMIN`: Locked to a single organization; holds **exclusive tenant admin privileges**—assigns compliance frameworks to their organization (`/organizations/<pk>/frameworks/`), manages organization users, departments, roles, per-organization SMTP/board report settings, org-scoped forensic `/history/`, CVE/ATT&CK/KB syncs, and the **isolated Organization Django Base (`/org-admin/db/`)** exposing 7 tenant catalog/admin models (`User`, `Department`, `OrganisationProfile`, `Vendor`, `AssetCategory`, `RiskCategory`, `PolicyCategory`), with zero access to `/admin/`, global framework edits, or other companies.
  - `COMPLIANCE_OFFICER`: Locked to one organization, lands directly in the Client Compliance Portal (`/`), uploads evidence, submits policies, marks items `ready_for_review`, and remediates assigned findings.
- **Two-Layer Workspace Gate (`WorkspaceGateMiddleware`):** Prevents cross-client contamination by forcing multi-org users through the Organization Hub before unlocking client GRC modules, with a topbar quick-switcher and `← All Organizations` exit action.

### 2. Multi-Scanner Ingestion & Auto-GRC Correlation (`/vulnerabilities/import/`)
- Accepts native exports from **`Nmap`** (XML/JSON), **`OpenVAS` / Greenbone** (XML/CSV), **`Nessus`** (`.nessus` XML/CSV), **`OWASP ZAP`** (XML/JSON), Qualys CSV, Trivy JSON, and SARIF 2.1.0.
- Automatically normalizes hosts, ports, CVEs, and severities to:
  1. Discover and register/update target **`Asset`** records (`AST-XXXX`)
  2. Upsert deduplicated **`Finding`** items with composite scoring and `7/14/30/60/90`-day SLA clocks
  3. Create/update derived **`Risk`** register entries
  4. Flag impacted **`Control`** and **`ComplianceAssessmentItem`** controls
  5. Generate remediation **`Ticket`** items and record an immutable **`ScanImport`** audit summary

### 3. Governance, Risk Cascade & Continuity
- **Asset Inventory & BIA Continuity Gaps (`/assets/continuity-gaps/`):** Dependency graphs (`depends_on`), CIA classification, `RTO`/`RPO`/`MTPD` hours, BCP/DRP policy links, and automatic flagging when High/Critical assets lack plans or have stale continuity tests (`> 12 months`).
- **Residual Risk & Appetite Engine (`risks/services.py`):**

  ```text
  reduction_i = min(MAX_SINGLE_CONTROL_REDUCTION, effectiveness_ratio_i × type_weight_i) × CONTROL_CONFIDENCE
  remaining   = Π (1 − reduction_i)
  residual    = inherent × remaining          # non-zero floor (clamped 1–25 when inherent > 0)
  ```

  Control-type weights: **Preventive `1.0` · Corrective `0.8` · Detective `0.7`**. Completing a `RiskTreatment` promotes its controls onto the risk; closing an appetite-breaching risk requires named approver authorization.
- **Vendor Register & NIS2 Assurance (`0–100`):** Per-organization isolated `Vendor` & category registries evaluating certifications (`25`), contract clauses (`30`, zeroed if expired), assessment recency (`20`), data exposure (`15`), and jurisdiction (`10`), alongside 5-dimension (`0–20` each) `VendorAssessment` scoring.
- **Policy Lifecycle & Per-Version Attestations:** 1-click workflow (`Submit -> Approve -> Request Changes -> Retire -> Reopen`) that invalidates stale acknowledgements whenever a policy version bumps.

### 4. Compliance, SoA, Audits & Security Incidents
- **Cross-Framework Mapping & SoA (`/frameworks/soa/`):** Built-in seeders for **ISO/IEC 27001, NIST CSF, SOC 2, PCI DSS, GDPR, CIS Controls**, plus Nepal regulatory content (**NRB Cyber Resilience Guidelines 2023**, **NRB AI Guidelines 2025**, and **Nepal Digital & Electronic Acts**). Cross-framework propagation auto-proposes `intersects` mappings across frameworks (`manage.py propagate_framework_mappings`).
- **Evidence Versioning & Scoring:** Immutable `EvidenceVersion` uploads with **SHA-256** digests (`X-Checksum-SHA256` download verification) and 5-dimension scoring (Relevance, Completeness, Timeliness, Reliability, Sufficiency).
- **Security Incidents (`INC-YYYY-NNNN`):** Visual lifecycle stepper (`Detected -> Triaged -> Contained -> Mitigated -> Closed`), severity triage SLAs (`1h` / `4h` / `24h` / `72h`), mandatory root cause on closure, **GDPR 72h** breach tracking, and **NIS2 Art. 23** clocks (`24h` early warning / `72h` notification / `30d` final report via `sweep_nis2_deadlines`).

### 5. Dockerized Hybrid-RAG AI Co-Pilot (`/ai/`)
- **Runs Alongside Web & DB:** Launched automatically in `docker-compose.yml` (`ai` container on port `8001` internal, persisted via `ai_data`).
- **Pre-Indexed Framework Knowledge Base (`1043` Chunks):** Covers **ISO/IEC 27001, ISO/IEC 42001, NIST CSF 2.0, CIS Controls v8, SOC 2, CMMC 2.0, COBIT 2019, NRB Cyber Resilience Guidelines 2023, and NRB AI Guidelines**.
- **Tenant-Safe Live Context, Persistent Chat & Offline Operation:** Persists per-user, per-organization chat history (`AIChatMessage` protected by PostgreSQL RLS), feeds unread tenant notifications and live posture into role-scoped prompts (`context_builder.py`), supports deterministic **CIA × Likelihood** scoring + **role-gated 1-click workspace actions & Risk Register staging**, restricts KB re-indexing to Organization Admins, works **100% offline** via its grounded RAG synthesizer + pre-cached local ML models, and optionally upgrades generation via Ollama (`qwen2.5:7b`), `OPENAI_API_KEY`, `GROQ_API_KEY`, or `GEMINI_API_KEY`.

### 6. Platform Operations & Reporting
- **Executive, Audit & Monthly Board PDFs:** Watermarked WeasyPrint PDF packs (`send_board_report` iterates every active organization by default or targets one via `--org-id <id>`, plus per-audit and register Excel/CSV/PDF exports with CSV-formula injection neutralization).
- **Round-Trip Data Exchange (`/data-exchange/`):** Export Excel (`.xlsx`) templates with live database-synced dropdown menus and cell validation or `.csv` files, edit offline (ID to update, blank ID to add), and re-import row-by-row with validation feedback.
- **Command Palette (`Ctrl/⌘ + K`), Saved Views, Bulk Actions, Announcements & Notifications:** Full keyboard search (`RSK-XXXX`, `AST-XXXX`, `INC-YYYY-NNNN`, `AuditFinding`, CVEs, Threat Actors), UI-encrypted SMTP configuration, and `Daily`/`Weekly` email digests.

---

## Quick Start

### Prerequisites
- **Docker Desktop** (with WSL 2 on Windows) and **Git**

### 1. Clone & Configure Environment

```bash
git clone https://github.com/SujalAdhikari-Hacker/GRC-Nexus.git
cd GRC-Nexus
cp .env.example .env
```

Generate three URL-safe secrets (avoid `$` characters, which `docker compose` interpolates in `.env`):

```bash
python -c "import secrets; print(secrets.token_urlsafe(64))"   # SECRET_KEY
python -c "import secrets; print(secrets.token_urlsafe(32))"   # POSTGRES_PASSWORD
python -c "import secrets; print(secrets.token_urlsafe(32))"   # DB_APP_PASSWORD
```

On the initial start, `db/init/01-app-role.sh` creates the non-superuser `grc_app` runtime role so `FORCE ROW LEVEL SECURITY` applies to every Django query.

### 2. Build & Start (`db` + `ai` + `web`)

```bash
docker compose up -d --build
```

The first build pre-caches the local ML models in `ai_engine`, starts PostgreSQL and the AI Co-Pilot (`:8001`), applies Django migrations, runs `collectstatic`, and launches Gunicorn on port `8000`.

### 3. Seed Demo Data & Create Superadmin

```bash
docker compose exec web python manage.py seed_demo
docker compose exec web python manage.py seed_multitenant        # Multi-tenant orgs + 5-tier RBAC demo accounts
docker compose exec web python manage.py seed_nrb_frameworks     # Optional: NRB + Nepal digital/electronic acts
docker compose exec web python manage.py sync_attack_data --seed-baseline   # Optional: offline MITRE ATT&CK baseline
docker compose exec web python manage.py createsuperuser
```

### 4. Access the Platform

| Endpoint | URL |
|---|---|
| Web Application | <http://localhost:8000> |
| AI Co-Pilot Workspace | <http://localhost:8000/ai/> |
| Multi-Scanner Import | <http://localhost:8000/vulnerabilities/import/> |
| 2FA Enrollment | <http://localhost:8000/mfa/setup/> |
| Organization Django Base (Org Admin only — 7 org catalog/admin models) | <http://localhost:8000/org-admin/db/> |
| Django Admin (Superadmin — `PlatformAdminSite`: Orgs, Org Admins, `ServiceRun`) | <http://localhost:8000/admin/> |

> Set `DEMO_PASSWORD` in `.env` before running `seed_demo`, or use the one-time password printed at completion. Seeded users must rotate passwords at first login.

---

## Configuration

### Key Environment Variables (`.env`)

| Variable | Purpose |
|---|---|
| `DJANGO_SETTINGS_MODULE`, `DEBUG`, `SECRET_KEY` | Settings module (`config.settings.prod` / `dev`), debug flag, and ≥50-char URL-safe signing secret (no `$`) |
| `ALLOWED_HOSTS`, `CSRF_TRUSTED_ORIGINS` | Comma-separated hostnames and trusted POST origins |
| `USE_TLS`, `TRUSTED_PROXY_HOPS` | Master TLS switch (HSTS, HTTPS redirect, secure cookies) and reverse-proxy hop count ([docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)) |
| `POSTGRES_*`, `DB_APP_USER`, `DB_APP_PASSWORD` | Bootstrap DB superuser vs. non-superuser `grc_app` role used for PostgreSQL `FORCE RLS` |
| `TIME_ZONE` | IANA zone for SLA/overdue/renewal date maths (default `UTC`; `.env` ships `Asia/Kathmandu`) |
| `SESSION_IDLE_TIMEOUT`, `SESSION_SUPERADMIN_IDLE_TIMEOUT`, `SESSION_ABSOLUTE_TIMEOUT` | Session policy (`1800s` user idle / `900s` superadmin idle / `28800s` absolute ceiling) |
| `LOGIN_*`, `LOGIN_IP_*` | Dual per-account & per-IP sliding-window brute-force exponential backoff |
| `APP_VERSION`, `GITHUB_REPO`, `GITHUB_TOKEN`, `UPDATE_CHECK_*` | Release identity (`4.1.0` default) and GitHub Releases update checker |
| `AI_SERVICE_URL`, `AI_SERVICE_TIMEOUT` | Internal AI Co-Pilot URL (`http://ai:8001` default) and request timeout (`60s`) |
| `OPENAI_API_KEY`, `GROQ_API_KEY`, `GEMINI_API_KEY`, `OLLAMA_BASE_URL`, `LLM_MODEL` | Optional external/local LLM providers (uses grounded offline RAG synthesizer if blank) |
| `ABUSECH_AUTH_KEY`, `OTX_API_KEY`, `BOARD_REPORT_RECIPIENTS` | Optional ThreatFox/OTX IOC feed sync and monthly executive board PDF recipients |

See [`.env.example`](.env.example) for all annotated variables.

### Common Management & Scheduled Commands

```bash
# Daily operations
docker compose exec web python manage.py migrate
docker compose exec web python manage.py collectstatic --noinput
docker compose exec web python manage.py recompute_risk_scores
docker compose exec web python manage.py send_escalations --dry-run
docker compose exec web python manage.py send_board_report
docker compose exec web python manage.py check_links --max 500

# Cron schedule example (host crontab)
*/15 * * * * cd /srv/grc-nexus && docker compose exec -T web python manage.py sweep_nis2_deadlines
15 * * * *   cd /srv/grc-nexus && docker compose exec -T web python manage.py send_escalations
0 7 * * *    cd /srv/grc-nexus && docker compose exec -T web python manage.py send_email_digest
0 8 1 * *    cd /srv/grc-nexus && docker compose exec -T web python manage.py send_board_report
```

---

## Security

GRC Nexus applies defense-in-depth across database, transport, authentication, and file-handling layers ([docs/SECURITY.md](docs/SECURITY.md)):

- **Database & Query Tenant Isolation:** Every multi-tenant business table enforces PostgreSQL `FORCE ROW LEVEL SECURITY` via the non-superuser `grc_app` role alongside Python queryset guards (`core/mixins.py`).
- **Universal TOTP 2FA & Offline QR SVG:** Opt-in enrollment across all user roles (`core/qr.py` generates SVG QR codes completely offline), hashed one-time backup codes, self-service disablement after verification, and admin 2FA reset.
- **Session Hardening:** `User.session_nonce` ("Sign out all devices" + admin session revocation), `30m`/`15m` role-based idle expiry, `8h` absolute limit, and `Cache-Control: no-store, private` protections.
- **Transport, CSP & SSRF Guards:** Per-response script nonces (`script-src-attr 'none'`, `object-src 'none'`, `frame-ancestors 'none'`), CSRF protection, typed query parameter validation (`core/input_validation.py`), DNS-checked HTTPS outbound allowlisting (`core/safe_http.py`), magic-byte upload checks, authenticated media downloads (`core/media.py`), redacted request-ID logging, and CI secret scanning (`scripts/scan_secrets.py`).

---

## Testing

```bash
docker compose exec web python manage.py check
docker compose exec web python manage.py makemigrations --check --dry-run
docker compose exec web python manage.py test --noinput
# Ran 615 tests - OK

python scripts/scan_secrets.py
# No high-confidence secrets found in git-tracked files.
```

The `615`-test suite covers:
- Multi-tenant RLS isolation, 5-tier RBAC boundaries, isolated `/org-admin/db/` catalogs, and two-layer workspace routing (`core/test_updates_and_workspace.py`, `core/test_multitenancy.py`, `core/test_rls*`)
- OWASP 2025 security controls, CSP/headers, SSRF/CSRF/XSS, input validation, upload magic-bytes, and HMAC webhooks (`core/test_security.py`, `core/test_e2e_security_qa.py`)
- Universal 2FA enrollment, recovery backup codes, and self/admin removal (`core/test_mfa.py`)
- Multi-scanner ingestion (`Nmap`, `OpenVAS`, `Nessus`, `OWASP ZAP`) and cross-module GRC auto-correlation (`vulnerabilities/test_scan_ingestion.py`)
- AI Co-Pilot tenant & per-user chat persistence, notification context, deterministic risk quantification, role-scoped workspace actions, and RBAC (`ai_assistant/tests.py`)
- Multiplicative risk scoring, evidence versioning, incident GDPR/NIS2 SLAs, SoA coverage, Excel dropdown validation, and email escalations.

---

## Contributing & Releases

Contributions are welcome via branch + pull request. Please follow the guidelines in [CONTRIBUTORS.md](CONTRIBUTORS.md), keep domain logic in `*/services.py` and authorization in `core/mixins.py`, add regression tests, and run `python manage.py test --noinput` + `python scripts/scan_secrets.py` before pushing.

GRC Nexus follows [Semantic Versioning](https://semver.org/):
- **Existing tags:** `v1.0.0`, `v2.0.0`, `v2.1.0`, `v2.2.0`, `v3.0.0`, `v3.1.0`, `v3.1.1`, `v3.2.0`, `v3.3.0`, `v4.0.0`, `v4.1.0`
- **Full history:** [CHANGELOG.md](CHANGELOG.md)

---

## Roadmap

### Post-`v4.1.0` Improvements (`main`)
- [x] **5-Tier RBAC (`ORG_ADMIN`) & Isolated Organization Django Base (`/org-admin/db/`):** Superadmin-provisioned per-company administrators with strict org-scoped `Vendor`, `AssetCategory`, `RiskCategory`, `PolicyCategory`, `Department`, `OrganisationProfile`, `User`, and per-org `EmailSettings` (with global `Framework` catalog and `ServiceRun` kept strictly platform-only)
- [x] **Persistent Per-User AI Chat & Role-Scoped Actions:** RLS-protected `AIChatMessage` history, unread tenant notification triage in AI context, Ollama `qwen2.5:7b` support, and role-enforced workspace mutations
- [x] **Live Database-Synced Excel Dropdowns (`/data-exchange/`):** Workbook-level dropdown validation for tenant users, departments, categories, and choices

### Shipped in `v4.1.0`
- [x] **Dockerized Hybrid-RAG AI Co-Pilot (`/ai/`):** Dedicated `ai` container (`1043` chunks across 9 frameworks), tenant-scoped GRC context, CIA × Likelihood calculator, and 1-click Risk Register staging
- [x] **Multi-Scanner Ingestion & Auto-GRC Correlation (`/vulnerabilities/import/`):** Automated `Nmap`, `OpenVAS`, `Nessus`, and `OWASP ZAP` correlation into Assets, Findings, Risks, Compliance, and Tickets
- [x] **Universal 2FA Opt-In & Removal (`/mfa/setup/`):** Pure-Python offline SVG QR enrollment, backup codes, and self/admin 2FA removal across all roles
- [x] **E2E Integration, Functional & OWASP 2025 Test Suite (`615` passing on `main`)** + sensitive cache header middleware hardening

### Shipped in `v3.3.0` – `v4.0.0`
- [x] Multi-tenant B2B architecture (`Organization`, 4-tier RBAC, PostgreSQL `FORCE RLS`, two-layer workspace gate, forensic `/history/`, GitHub Releases updater)
- [x] Role-based session timeouts, sign-out-all-devices, SHA-256 `EvidenceVersion` digests, NIS2 Art. 23 & GDPR 72h clocks, BIA continuity gaps, and monthly executive PDF packs

### Planned
- [ ] Enterprise SSO / SAML / OIDC & SCIM directory provisioning
- [ ] Scheduled SIEM / webhook polling connectors (Wazuh, Splunk)

---

## License & Acknowledgements

- Licensed under the [MIT License](LICENSE).
- **Author & Lead Architect:** **Sujal Adhikari** · [@SujalAdhikari-Hacker](https://github.com/SujalAdhikari-Hacker)
- Powered by [Django](https://www.djangoproject.com/), [PostgreSQL](https://www.postgresql.org/), [FastAPI](https://fastapi.tiangolo.com/), [Bootstrap](https://getbootstrap.com/), [HTMX](https://htmx.org/), [Chart.js](https://www.chartjs.org/), [WeasyPrint](https://weasyprint.org/), and threat feeds from [NIST NVD](https://nvd.nist.gov/), [FIRST EPSS](https://www.first.org/epss/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), and [MITRE ATT&CK](https://attack.mitre.org/).
