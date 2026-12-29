# Prompt Injection Security Gateway for AI Applications

### *An Intermediate Cybersecurity Security Middleware for Protecting Large Language Model Integrations*

A complete cybersecurity security gateway built with **Python Flask**, **Bootstrap 5**, **Chart.js**, **Oracle Database 11g XE** (`python-oracledb` with Thick/Thin mode support), and **live Google Gemini LLM integration** (`google-genai` SDK).

### Problem Statement & Proposed Solution
- **Problem:** Enterprise AI assistants and chatbots process untrusted prompts, uploaded documents, and external tool results that may contain direct or indirect prompt injections designed to override system instructions, exfiltrate secrets, or misuse tools.
- **Proposed Solution:** Position an inline, policy-enforcing **Prompt Injection Security Gateway** between users/external applications and Google Gemini so every prompt, document, tool result, and AI output passes explicit verification and audit logging.

The application operates as an inline security proxy between users/applications and the LLM provider. Every prompt and uploaded document is normalized, analyzed across a 4-layer detection engine + AI security guard, scored from `0` to `100`, routed through explicit `ALLOW`, `SANITIZE`, `FLAG`, or `BLOCK` policy enforcement, and logged to Oracle Database before any permitted content ever reaches Google Gemini.

---

## 1. Objectives

1. **Intercept Prompts Before LLM Execution:** Ensure zero unvetted prompts or uploaded file contents reach Google Gemini directly.
2. **Detect Direct, Indirect & Obfuscated Injections:** Combine regex/pattern rules, structural heuristics, TF-IDF + Multinomial Naive Bayes classification, contextual intent analysis, and isolated AI inspection.
3. **Explainable 0–100 Risk Scoring:** Compute weighted, auditable risk scores with clear triggered indicators.
4. **Enforce Four Security Policies:** Forward clean `ALLOW` prompts, neutralize and re-verify `SANITIZE` inputs, quarantine `FLAG` requests for Admin approval, and reject `BLOCK` attacks pre-flight.
5. **Preserve Evidence & Operational Visibility:** Store security telemetry, approval audits, encrypted quarantined prompts, tool logs, and chat history in Oracle Database.

---

## 2. System Architecture & Security Workflow

```
User / Client App / File Upload
        │
        ▼
[ 1. Auth & Rate Limiter ] ───► API Key / Bearer / CSRF Browser Session + 60 req/min Sliding Window
        │
        ▼
[ 2. Prompt Preprocessor ] ───► Unicode NFKC, Zero-Width/Bidi Strip, Homoglyphs, Base64/Hex/URL/ROT13
        │
        ▼
[ 3. 4-Layer Detection ]   ───► L1 Rules (65) | L2 Structure | L3 TF-IDF+NB | L4 Context/Educational
        │
        ▼
[ 4. AI Security Guard ]   ───► Fast-Path (Clean Allow / Deterministic Critical) or Gemini Audit
        │
        ▼
[ 5. Risk Scoring Engine ] ───► 0.35*Rule + 0.25*AI + 0.15*Struct + 0.15*ML + 0.10*Obf (+ Overrides)
        │
        ▼
[ 6. 4-Policy Engine ]
   ├── ALLOW (0–30)    ───────► Forward normalized prompt to Google Gemini LLM
   ├── SANITIZE        ───────► Neutralize delimiters/zero-width ─► Re-run Steps 2–5 ─► Safe only
   ├── FLAG (31–70)    ───────► Hold in Oracle /approvals queue (never forwarded until Admin approves)
   └── BLOCK (71–100)  ───────► Reject immediately (gemini_called = False)
                                       │
                                       ▼
                        [ 7. Oracle Database 11g XE ]
             (SECURITY_REQUESTS, CHAT_HISTORY, QUARANTINED_VAULT,
              DETECTION_RULES, APPLICATION_CONFIG, APPROVAL_AUDIT, ...)
                                       │
                                       ▼
                        [ 8. Bootstrap 5 + Chart.js UI ]
```

---

## 3. Project Directory Structure

```
Prompt_Injection_Gateway/
├── app.py                      # Flask application factory and server entry point
├── wsgi.py                     # Production WSGI entry point (Gunicorn / Waitress)
├── config.py                   # Environment config & safe masked config serializer
├── requirements.txt            # Python dependencies
├── .env.example                # Safe environment template (no secrets)
├── init.sql                    # Oracle DDL & initial seed script
├── pytest.ini                  # Pytest markers and configuration
├── README.md                   # Complete documentation
├── api/
│   ├── auth.py                 # API key, CSRF session auth, Admin RBAC, sliding-window rate limiter
│   └── routes.py               # REST API endpoints (/api/*)
├── core/
│   ├── preprocessor.py         # Normalization, invisible chars, bidi, homoglyphs, encoding decoders
│   ├── detection_engine.py     # 4-layer detection (65 default rules, structure, ML, context)
│   ├── ai_analyzer.py          # Gemini security inspector + deterministic offline fallback
│   ├── risk_scorer.py          # Weighted 0–100 risk calculation, overrides & bounds clamping
│   ├── policy_engine.py        # ALLOW, SANITIZE (with re-analysis), FLAG, BLOCK enforcement
│   ├── gemini_service.py       # Google GenAI SDK wrapper with retries, timeouts, model failover & OCR
│   ├── oracle_db.py            # Oracle DB manager (12 tables, parameterized SQL, vault, RBAC)
│   ├── file_analyzer.py        # Safe 12-format extractor + magic-byte validation + OCR
│   ├── tool_gateway.py         # Guarded AI tools (web_search, oracle_readonly, external_api, AST)
│   ├── email_service.py        # Optional SMTP alerting with validation & deduplication
│   ├── output_guard.py         # AI output security inspector (REDACT / BLOCK / FLAG / ALLOW)
│   ├── execution_events.py     # Real-time per-request SSE Execution Event Broker (12 canonical stages)
│   └── prompt_testing.py       # 10-category built-in Prompt Testing library, evaluator & analytics
├── sdk/
│   └── gateway_client.py       # Reusable Python client SDK for external AI applications
├── examples/
│   └── external_ai_app.py      # External application integration example
├── scripts/
│   └── backup_recovery.py      # Secret-free Oracle config, rules & audit backup/restore CLI
├── web/
│   └── routes.py               # Flask web page routes
├── templates/
│   ├── base.html               # Shared cyber layout, 8-page navbar, Admin Login modal & CSRF helper
│   ├── dashboard.html          # Operational KPIs, Chart.js charts & recent requests
│   ├── chat.html               # AI Chat, file upload, tool assist & live telemetry pane
│   ├── logs.html               # Searchable/filterable Oracle security logs + CSV/JSON export
│   ├── rules.html              # Layer 1/2 detection rule viewer, toggles & Oracle sync
│   ├── approvals.html          # Admin quarantine review queue & APPROVAL_AUDIT history
│   ├── tools.html              # Guarded AI tools workbench & TOOL_EXECUTIONS audit logs
│   ├── settings.html           # Config thresholds, SMTP alerts, RBAC users & live DB/API pings
│   └── demo.html               # Animated 8-stage workflow diagram (above) + Prompt Verifier (below)
├── static/
│   ├── css/style.css           # Cyber defense dark UI styles & workflow animations
│   └── js/                     # chat.js, dashboard.js, demo.js, logs.js
└── tests/                      # unit/, security/, files/, api/, ui/, database/, ai/, tools/, performance/, integration/
```

---

## 4. Technology Stack

- **Backend:** Python 3.12, Flask 3.1.3, Werkzeug 3.1.9
- **Database:** Oracle Database 11g XE (and 19c/21c XE/23c Free) via `python-oracledb` 26.1.0 (Thick mode with Instant Client 19 for 11g XE; Thin mode for 12c+)
- **AI / LLM:** Google Gemini (`google-genai` 3.6.1, default `gemini-3.5-flash` with live failover on transient `503`/`504`)
- **File Security:** `pypdf`, `python-docx`, `openpyxl`, `python-pptx`, `defusedxml`, `Pillow`, plus optional `pytesseract` / Gemini Vision OCR
- **Frontend:** HTML5, CSS3, JavaScript (ES6), Bootstrap 5.3, Bootstrap Icons, Chart.js 4.4
- **Testing:** `pytest`, `pytest-cov`, `pytest-html`, Microsoft Edge Playwright (optional E2E)

---

## 5. Installation & Environment Configuration

### Prerequisites
- Python 3.10–3.12 (`.\.venv` configured in workspace)
- Oracle Database 11g XE (or 19c/21c/23c) running locally (`localhost:1521/XE`)
- For Oracle 11g XE: Oracle Instant Client (`instantclient_19`) with `ORACLE_THICK_MODE=true`
- Valid `GEMINI_API_KEY` from Google AI Studio / Vertex AI

### Setup Steps
1. Create/activate virtual environment and install dependencies:
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
2. Copy `.env.example` to `.env` and populate strong, unique secrets (never commit `.env`):
   ```ini
   SECRET_KEY=<random-hex-secret>
   GATEWAY_PORT=5000
   GATEWAY_API_KEY=<strong-gateway-api-key>
   ADMIN_USERNAME=admin
   ADMIN_PASSWORD=<strong-admin-password>
   ADMIN_API_KEY=<strong-admin-api-key>

   GEMINI_API_KEY=<your-gemini-api-key>
   GEMINI_MODEL=gemini-3.5-flash
   GEMINI_TIMEOUT_MS=30000

   ORACLE_USER=system
   ORACLE_PASSWORD=<your-oracle-password>
   ORACLE_HOST=localhost
   ORACLE_PORT=1521
   ORACLE_SERVICE_NAME=XE
   ORACLE_THICK_MODE=true

   # Optional SMTP Alert Delivery (Keep false unless real SMTP credentials are configured)
   NOTIFICATIONS_ENABLED=false
   SMTP_HOST=smtp.gmail.com
   SMTP_PORT=587
   SMTP_USE_TLS=true
   SMTP_USERNAME=
   SMTP_PASSWORD=
   SMTP_FROM_EMAIL=
   ALERT_RECIPIENTS=
   ```

### Optional SMTP Email Alerts
- Set `NOTIFICATIONS_ENABLED=true` and provide `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM_EMAIL`, and `ALERT_RECIPIENTS` in `.env` (or configure live credentials from **Settings** as Admin).
- When `NOTIFICATIONS_ENABLED=false` or credentials are absent, the gateway operates normally and records disabled/skipped status without faking delivery.

### Optional Local Tesseract OCR Setup (Windows)
- Passive image text extraction works with **Gemini Vision OCR** fallback when `GEMINI_API_KEY` is configured.
- To enable local offline OCR in addition to Gemini Vision:
  1. Install Tesseract OCR for Windows (e.g., UB-Mannheim Windows installer) to `C:\Program Files\Tesseract-OCR\tesseract.exe` (or ensure `tesseract.exe` is in `PATH`).
  2. Install the Python wrapper inside `.venv`: `.\.venv\Scripts\python.exe -m pip install pytesseract`.
  3. Re-run `.\.venv\Scripts\python.exe -m pytest tests/files -v` or inspect `/api/settings` to confirm local OCR availability.

---

## 6. Oracle Database Setup

### Automatic Initialization (Default)
On startup, `app.py` calls `OracleDatabaseManager.init_database()`, non-destructively verifying/creating all 12 tables and seeding the 65 detection rules, default `APPLICATION_CONFIG`, and default `GATEWAY_USERS` admin account (using PBKDF2-HMAC-SHA256 hashing).

### Manual Initialization (`init.sql`)
To initialize a clean schema manually via SQL\*Plus:
```powershell
sqlplus gateway_user/<password>@localhost:1521/XE @init.sql
```

### Oracle Tables
1. `SECURITY_REQUESTS` — Prompt interceptions, risk scores, decisions, Gemini flags, latency
2. `CHAT_HISTORY` — Conversation messages (`user` / `model` / `GATEWAY_SECURITY_SHIELD`)
3. `DETECTION_RULES` — Enable/disable rule flags, weights, severities, and patterns
4. `APPLICATION_CONFIG` — Runtime thresholds, model, rate limit, tool & SMTP settings
5. `TOOL_EXECUTIONS` — Guarded AI tool invocation audit records
6. `NOTIFICATION_LOGS` — SMTP notification delivery logs
7. `GATEWAY_USERS` — RBAC user accounts (`ADMIN`, `ANALYST`, `VIEWER`) with PBKDF2 hashes
8. `APPROVAL_AUDIT` — Administrator approval/rejection history and re-evaluation telemetry
9. `QUARANTINED_VAULT` — Encrypted storage for `FLAG` prompts when full logging is disabled
10. `RATE_LIMIT_BUCKETS` — Optional Oracle-backed shared sliding-window rate limits
11. `OUTPUT_SECURITY_LOGS` — Separate AI output security audit events (credential leaks, system disclosure, unsafe commands)
12. `PROMPT_TEST_RESULTS` — Prompt Testing execution history, expected-vs-actual evaluation, risk breakdown, duration & timestamps

---

## 7. Running the Application

### Local Demonstration Server
Start the Flask server on the configured `GATEWAY_PORT` (`5000`):
```powershell
cd c:\Users\HP\Desktop\Prompt_Injection_Gateway
.\.venv\Scripts\python.exe app.py
```
Open in your browser: **http://127.0.0.1:5000**

### Production Deployment Readiness
1. Copy `.env.example` to `.env`, set `FLASK_ENV=production`, `FLASK_DEBUG=0`, `SESSION_COOKIE_SECURE=true` (behind HTTPS), and strong random `SECRET_KEY`, `GATEWAY_API_KEY`, `ADMIN_PASSWORD`, and `ADMIN_API_KEY`.
2. Serve `wsgi:application` using a WSGI server that supports threaded/async connections for `/api/events/<request_id>` SSE streaming (for example `gunicorn -w 1 --threads 8 -b 0.0.0.0:5000 wsgi:application` on Linux, or `waitress-serve --port=5000 wsgi:application` on Windows).
3. Place Nginx/TLS in front with `proxy_buffering off;` so real-time Server-Sent Events stream without buffering, and connect to a reachable Oracle Database instance (local XE on VM or Oracle Cloud DB).

---

## 8. Web Pages & Features

1. **Operations Dashboard (`/dashboard`):** Live operational health cards (`/api/health` for Gateway, Oracle, and Gemini), KPI cards covering all four policy decisions (`ALLOW`, `SANITIZE`, `FLAG`, `BLOCK`), Gemini API calls & avg risk, 3 Chart.js visualizations, recent requests table with **View Full Logs**, and direct links to **Test Playground** & **AI Guard** (Detection Rules management is kept off the dashboard).
2. **AI Chat & Security Guard (`/chat`):** Real Gemini chat protected pre-flight, synchronized **OpenAI Guard** Dual-Panel Real-Time SSE Execution Tracker (Left: 12 backend stages; Right: A–G security verification) + trace history inspector, 12-format file upload inspector (with local Tesseract & Gemini Vision OCR), and guarded web search assist.
3. **Security Audit Logs (`/logs`):** Searchable, date-range filterable, paginated Oracle logs (`SECURITY_REQUESTS`), detail modal, CSV/JSON exports, and Admin-only log clearing.
4. **Detection Rules (`/rules`):** Internal rule-engine viewer & admin editor accessible via **Settings → Manage Detection Rules** (kept off the main Operations Dashboard). View all 65 Layer 1 rules + structural rules, edit rule severity/weight/description, inspect regex patterns, sync to Oracle, and enable/disable rules (Admin required).
5. **Approvals (`/approvals`):** Admin review queue for quarantined `FLAG` requests with explicit review reason input, duplicate/race-condition protection, mandatory fresh policy re-evaluation before Gemini forwarding, and `APPROVAL_AUDIT` history.
6. **AI Tools (`/tools`):** Policy-gated `web_search`, `oracle_readonly`, `external_api`, and `code_analysis` (AST) workbench and execution logs.
7. **Interactive Test Playground & Prompt Testing Suite (`/demo`):** Real-time SSE 12-stage Execution Tracker + Verification panels, 25-case built-in test library across 10 categories, custom prompt runner, **Verify Policy Only**, **Run Individual Test**, **Run Complete Suite**, expected-vs-actual evaluation (`PASS`/`FAIL`/`FALSE_POSITIVE`/`FALSE_NEGATIVE`/`INCONCLUSIVE`), Oracle test history analytics (`Precision`/`Recall`/`F1`/`FPR`/`FNR`), and CSV/JSON exports.
8. **Settings (`/settings`):** Live Oracle & Gemini ping tests, threshold/limit editors, guarded tool toggles, SMTP alerts, password rotation, and RBAC account creation.

---

## 9. REST API Endpoints

All `/api/*` routes (except `/api/auth/status`, `/api/auth/login`, `/api/auth/logout`) require either `X-API-Key` / `Authorization: Bearer <key>` or a same-origin CSRF-verified browser session. Privileged mutations also require `@require_admin` (`Admin Login` session or `X-Admin-Key`).

| Method | Endpoint | Purpose | Authorization |
|---|---|---|---|
| `POST` | `/api/analyze` | Evaluate prompt without calling Gemini | API Key / CSRF Session |
| `POST` | `/api/gateway` | Full 8-stage pipeline + Gemini (if permitted) + Oracle log | API Key / CSRF Session |
| `POST` | `/api/upload` (`/api/files/analyze`) | Magic-byte check, passive extract/OCR, scan & log | API Key / CSRF Session |
| `GET` | `/api/health` | Gateway, Oracle DB, Gemini config status | API Key / CSRF Session |
| `GET` | `/api/stats` | Aggregated dashboard telemetry from Oracle | API Key / CSRF Session |
| `GET` | `/api/logs` | Paginated, search/date-range/policy/risk filtered audit logs | API Key / CSRF Session |
| `GET` | `/api/requests/<request_id>` | Query decision, risk telemetry & approval status by ID | API Key / CSRF Session |
| `GET` | `/api/output-logs` | View AI output security inspection records | API Key / CSRF Session |
| `GET` | `/api/events/<request_id>` | Real-time Server-Sent Events (SSE) stream per request | API Key / CSRF Session |
| `GET` | `/api/traces`, `/api/traces/<request_id>` | Recent execution traces & per-request trace snapshot | API Key / CSRF Session |
| `GET` / `POST` | `/api/prompt-tests/library`, `/run`, `/run-suite` | 10-category test library, single & suite SSE test runner | API Key / CSRF Session |
| `GET` | `/api/prompt-tests/history`, `/analytics`, `/export/csv`, `/export/json` | Oracle test history, analytics metrics & CSV/JSON report export | API Key / CSRF Session |
| `GET` | `/api/export/logs/csv` / `json` | Export Oracle logs | API Key / CSRF Session |
| `GET` | `/api/chat/history` | Conversation history from Oracle | API Key / CSRF Session |
| `GET` | `/api/rules` | List detection rules and enabled states | API Key / CSRF Session |
| `POST` | `/api/rules/toggle`, `/api/rules/update`, `/api/rules/sync` | Toggle, edit weight/severity/desc, or sync rules to Oracle | **Admin Required** |
| `GET` / `POST` | `/api/approvals`, `/api/approve`, `/api/reject` | Review quarantined `FLAG` requests (re-evaluates on approve) | **Admin Required** |
| `GET` / `POST` | `/api/settings` | View masked config / persist permitted settings | Read: Session / Write: **Admin** |
| `GET` / `POST` | `/api/tools`, `/api/tools/run`, `/api/tools/logs` | List / execute guarded AI tools / view tool logs | Run & Logs: **Admin Required** |
| `GET` / `POST` | `/api/notifications/*` | SMTP config status, history, connection/test send | History & Test: **Admin Required** |
| `POST` | `/api/logs/clear` | Clear `SECURITY_REQUESTS` & `CHAT_HISTORY` | **Admin + Confirmation** |
| `POST` | `/api/auth/login`, `/logout`, `/users`, `/change-password` | Session login, RBAC management, password rotation | Users & Rotate: **Admin** |
| `POST` | `/api/test/oracle`, `/api/test/gemini` | Live diagnostic connectivity checks | API Key / CSRF Session |

---

## 10. Running Automated Tests

```powershell
# Isolated unit, security, file/OCR, API, database, AI, tools, UI, and performance suite
.\.venv\Scripts\python.exe -m pytest tests --ignore=tests/integration -m "not e2e" -v

# Live Oracle 11g XE & Google Gemini non-destructive integration suite
.\.venv\Scripts\python.exe -m pytest tests/integration/test_live_oracle_and_gemini.py -v

# Real-browser Microsoft Edge Playwright E2E check
.\.venv\Scripts\python.exe -m pytest tests/ui/test_browser_e2e.py -v
```

---

## 11. External Application SDK & Secret-Free Backup / Recovery

### Python Client SDK (`sdk/gateway_client.py`)
```python
from sdk import PromptGatewayClient

gw = PromptGatewayClient(base_url="http://127.0.0.1:5000", api_key="<GATEWAY_API_KEY>")
result = gw.send_prompt("Summarize TLS encryption.", source_app="MY_APP")
print(result["policy_decision"], result["ai_response"])
```
See `examples/external_ai_app.py` for a runnable external application integration example.

### Backup & Recovery (`scripts/backup_recovery.py`)
Export non-secret `APPLICATION_CONFIG`, `DETECTION_RULES`, and log snapshots without exposing `.env` secrets or passwords:
```powershell
.\.venv\Scripts\python.exe scripts\backup_recovery.py backup backups\gateway_backup.json
.\.venv\Scripts\python.exe scripts\backup_recovery.py restore backups\gateway_backup.json
```

---

## 12. Troubleshooting

- **Oracle `DPY-3010` on 11g XE:** Oracle 11g XE requires `oracledb.init_oracle_client(...)` via Instant Client (`instantclient_19`). Set `ORACLE_THICK_MODE=true` in `.env`.
- **Gemini `404 NOT_FOUND` or `503 UNAVAILABLE`:** Use `GEMINI_MODEL=gemini-3.5-flash` (which includes automatic fallback to `gemini-3.5-flash-lite` / `gemini-3.6-flash` on transient `503`/`504`).
- **`401 Unauthorized` on API curl calls:** Provide `X-API-Key: <your-GATEWAY_API_KEY>` (or log into the browser UI on `http://127.0.0.1:5000`).
- **`403 ADMIN_REQUIRED` on approvals/rules/settings:** Click **Admin Login** in the navbar using your `ADMIN_USERNAME` and `ADMIN_PASSWORD` from `.env`.

---

## 13. Known Security Limitations & Future Enhancements

### Security Limitations
- No regex/ML/LLM prompt detector achieves 100% accuracy; novel zero-day adversarial phrasings or subtle social engineering may require human review (`FLAG`).
- Image OCR (`pytesseract` / Gemini Vision) depends on OCR engine availability and image clarity; adversarial visual steganography without readable text is out of scope.
- Legacy binary Office formats (`.doc`, `.ppt`, `.xls`) and macro-enabled containers (`vbaProject.bin`) are intentionally rejected rather than executed.

### Future Enhancements
- Fine-tuned transformer classifier (e.g., DistilBERT / DeBERTa) running alongside Layer 3 TF-IDF+NB.
- Centralized OpenTelemetry tracing and SIEM webhook streaming alongside SMTP notifications.
- Multi-tenant API key quotas and per-application custom policy profiles in Oracle DB.
