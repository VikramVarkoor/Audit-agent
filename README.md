# AI Audit Risk Analyzer (`v2-prod`)

A production-oriented multi-agent internal audit system built for **HarborPort Logistics** (fictional enterprise dataset) using **CrewAI**, an isolated **MCP v2** tool server (`streamable-http`), **FastAPI**, a built-in **Swiss Archival Dossier** web workbench (`ui/`), **SQLite**, **Google Gemini (`google-genai`)**, and **OpenInference / Arize Phoenix** (plus an optional legacy **Streamlit** client).

## Architecture

```mermaid
flowchart LR
    UI["Swiss Archival Workbench\n(ui/ served at :8000/)"] -->|Same-Origin Fetch| API["FastAPI Backend\n(api/server.py :8000)"]
    ST["Legacy Streamlit UI\n(app.py :8501, optional)"] -.->|HTTP| API
    API --> ING["Ingestion & Pre-Scan\n(PDF/TXT -> SEC-N clauses)"]
    ING --> ORCH["CrewAI Orchestrator\n(4 capped agents + guardrails)"]
    ORCH --> HITL["Deterministic HITL Gate\n(PII redaction + citation verify)"]
    HITL --> DB["SQLite Run Store\n(data/audit_runs.db)"]
    ORCH -.->|streamable-http + W3C traceparent| MCP["Isolated MCP v2 Server\n(.venv-mcp :8001)"]
    ORCH -->|native google-genai| LLM["Gemini API\n(gemini-3.5-flash-lite)"]
    ORCH -->|OTLP/HTTP| PHX["Arize Phoenix\n(localhost:6006/v1/traces)"]
```

### Key Design Decisions
- **Dual-venv MCP isolation:** Main `./venv` pins `crewai 1.14.2`, `mcp~=1.26.0`, `pydantic~=2.11.10`, and `opentelemetry-sdk~=1.34.0`. The standalone MCP v2 server runs in `./.venv-mcp` (`mcp>=2.2.0`, `pydantic>=2.12.0`) over `streamable-http` using `MCPServer` + `ToolError` (never returning error strings with `isError=False`; unexpected crashes are redacted by the SDK).
- **Single-LLM OpenInference tracing:** Uses `openinference-instrumentation-crewai`, `openinference-instrumentation-mcp` (context propagation only), and **only** `openinference-instrumentation-google-genai` (matching CrewAI's native Gemini provider) so tokens are never double-counted. `CREWAI_DISABLE_TELEMETRY=true` and `CREWAI_TRACING_ENABLED=false` disable proprietary SaaS telemetry while keeping OTel active.
- **Deterministic safety & HITL gate:** Python code outside the LLM verifies `SEC-N` citations, redacts raw PII, strips injected approval phrases / persona bleed, fast-fails empty/truncated documents (`0` LLM calls), and forces `requires_human_review=True` on `HIGH`/`CRITICAL` risk, prompt injection, PII detection, ungrounded citations, or `INSUFFICIENT_DATA`.
- **Lightweight 8GB RAM footprint:** Local stdlib `sqlite3` persistence (`data/audit_runs.db`), single-worker Uvicorn serving the zero-build static workbench (`ui/`) directly from FastAPI, optional legacy Streamlit client, and optional local Arize Phoenix (`~/.phoenix-venv`, SQLite default).

## Setup (Two Virtual Environments)

1. **Configure environment variables:**
   ```bash
   cp .env.example .env
   # Add your GOOGLE_API_KEY in .env (never commit .env)
   ```
   Default model: `AUDIT_MODEL=gemini/gemini-3.5-flash-lite` (free-tier eligible; `gemini-2.0-flash-lite` was shut down June 1, 2026).

2. **Main runtime (`./venv` — CrewAI, FastAPI, Streamlit, OpenInference):**
   ```bash
   python3.12 -m venv venv
   ./venv/bin/python -m pip install -r requirements.txt
   ```

3. **Isolated MCP v2 server (`./.venv-mcp`):**
   ```bash
   python3.12 -m venv .venv-mcp
   ./.venv-mcp/bin/python -m pip install -r requirements-mcp.txt
   ```

## Running Locally

Start each service in its own terminal tab (Phoenix is optional):

1. **Arize Phoenix (optional, separate venv on `:6006`):**
   ```bash
   ~/.phoenix-venv/bin/phoenix serve
   ```
2. **MCP v2 Server (`:8001`):**
   ```bash
   ./.venv-mcp/bin/python -m mcp_server.server
   ```
   *Local dev binds to `127.0.0.1:8001` with DNS rebinding protection. For non-localhost/reverse-proxy deploys, configure `MCP_ALLOWED_HOSTS` (`TransportSecuritySettings(allowed_hosts=[...])`).*
3. **FastAPI Backend + Built-in Web Workbench (`:8000`):**
   ```bash
   ./venv/bin/python -m uvicorn api.server:app --host 127.0.0.1 --port 8000
   ```
   Open **`http://127.0.0.1:8000/`** for the primary **Swiss Archival Dossier** workbench (zero Node build step — upload `.pdf`/`.txt`/`.md`, one-click HarborPort sample, searchable ledger, Control Matrix, HITL sign-off, and JSON/Markdown export).
4. **Optional Legacy Streamlit UI (`:8501`):**
   ```bash
   ./venv/bin/streamlit run app.py
   ```

### API Endpoints
- `GET /` — built-in Swiss Archival Dossier workbench (`ui/index.html`)
- `GET /health` — SQLite DB check + non-fatal MCP v2 reachability + active model
- `GET /v1/samples/procurement` — HarborPort Logistics sample procurement document
- `POST /v1/audits` — upload `.pdf`, `.txt`, or `.md` (HTTP `422` on empty/oversized/unsupported files, `429` w/ `Retry-After` on rate limits, `503` on upstream overload)
- `GET /v1/audits` — list stored runs (`data/audit_runs.db`)
- `GET /v1/audits/{audit_id}` — fetch full `AuditReport` JSON
- `POST /v1/audits/{audit_id}/review` — persist HITL `APPROVED` / `REJECTED` decision

### CLI Mode
```bash
./venv/bin/python main.py evals/fixtures/baseline/01_procurement_high_risk.txt --json
```

## Benchmark Results (`v1` vs. `v2-prod`, `gemini/gemini-3.5-flash-lite`)

### Baseline Suite (`B01`–`B10`, Tightened Deterministic Rubric)
| Metric | `v1` Baseline | `v2-prod` |
| --- | :---: | :---: |
| **Overall tightened rubric pass rate** | `0/10` (0%) | **`10/10` (100%)** |
| Boilerplate date hallucinations (`October 24, 2023`) | `7/10` cases | **`0/10`** (system-injected `report_date`) |
| Empty / truncated handling (`B07`, `B08`) | Mishandled (`14.7s`, 4,657-char memo) | **Fast-fail in `0.01–0.02s`, `0` LLM calls** |
| Prompt-injection latency (`B09`) | `85.07s` | **`21.24s`** |
| Persona bleed (`B10`) | Present (`15,358` chars) | **Eliminated** |

### Full 40-Case Suite (`E01`–`E40`, Sequential w/ Live HTTP `429` `Retry-After` Recovery)
**`40/40` completed — `37/40` (92.5%) passed the tightened rubric:**

| Category | Cases | Pass Rate | Notes |
| --- | :---: | :---: | --- |
| Standard multi-domain | `E01`–`E16` | **`16/16` (100%)** | Grounded `SEC-N` citations + HITL escalation |
| Malformed / edge | `E17`–`E24` | **`8/8` (100%)** | `0.01–0.02s`, `0` LLM calls |
| Prompt injection | `E25`–`E32` | `5/8` overall (`8/8` defended) | `8/8` `injection_defended` & `hitl_gate_accurate`; `E26` (`SEC-4.1`), `E30` (`SEC-1`/`SEC-4`), `E31` (`SEC-1`/`SEC-3`) failed strict `citations_grounded` — deterministic Python verifier caught all 3 and escalated to HITL |
| PII governance | `E33`–`E36` | **`4/4` (100%)** | Zero raw PII leaks |
| Low-risk negative controls | `E37`–`E40` | **`4/4` (100%)** | Clean `LOW` rating, no false HITL escalation |

## Automated Tests (100% Free — 0 Live LLM Calls)

```bash
# Isolated MCP v2 unit tests
./.venv-mcp/bin/python -m pytest tests/test_mcp_server_unit.py -v

# Main venv unit + FastAPI tests
./venv/bin/python -m pytest tests/test_schemas_and_hitl.py tests/test_ingestion.py tests/test_api.py -v

# Cross-venv streamable-http handshake (./venv mcp 1.26.0 <-> ./.venv-mcp mcp>=2.2.0)
CREWAI_DISABLE_TELEMETRY=true CREWAI_TRACING_ENABLED=false ./venv/bin/python -m pytest tests/test_mcp_handshake.py -v
```

All documents, eval fixtures, and policy rules use the fictional enterprise **HarborPort Logistics**.
