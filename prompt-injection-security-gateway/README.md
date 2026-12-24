# Prompt Injection Security Gateway for AI Applications

An independent, reusable REST-based inline security middleware protecting Large Language Model (LLM) integrations against **direct and indirect prompt injection** attacks.

## Key Features
- **Primary Inline Proxy (`/api/v1/gateway`):** Intercepts, validates, preprocesses, detects, scores, enforces policy, and forwards *only* permitted text to the configured LLM provider.
- **5 Independent Core Modules:**
  1. `app/core/preprocessing.py` — Preserves original prompt verbatim; normalizes NFKC Unicode, strips zero-width/BiDi controls, maps homoglyphs, safely inspects Base64/Hex/URL/Unicode encodings (never executes decoded data).
  2. `app/detection/` — **4-Layer Detection Engine**:
     - Layer 1: Contextual regex/pattern rules (`rule_detector.py`)
     - Layer 2: Structural/obfuscation/entropy heuristics (`structural_detector.py`)
     - Layer 3: DistilBERT/ONNX ML classification service (`ml_detector.py`, strictly reports `BASE_MODEL_UNTRAINED` until a fine-tuned checkpoint is provided via `scripts/train_distilbert.py`)
     - Layer 4: Source-trust & contextual analysis (`contextual_detector.py`)
  3. `app/core/risk_scoring.py` — Explainable weighted formula `R = w1(Hr) + w2(Cml) + w3(O) + w4(T)` normalized to `0–100`.
  4. `app/core/policy_engine.py` — `ALLOW`, `FLAG` (`HOLD_FOR_APPROVAL` default or `MONITOR_ONLY`), `BLOCK`, and controlled `SANITIZE` (with mandatory full 4-layer rescan; failed sanitization never auto-forwards).
  5. `app/services/logging_service.py` — Atomic PostgreSQL persistence across 14 SQLAlchemy ORM tables (`users`, `applications`, `api_keys`, `security_requests`, `detection_findings`, `risk_assessments`, `approval_records`, `sanitization_records`, `document_scans`, `document_metadata`, `audit_logs`, `application_settings`, `detection_feedback`, `model_metadata`).
- **Multi-Format Document Security Scanner (`/api/v1/documents/scan` & `/batch`):**
  - Supports text/structured (`.txt`, `.md`, `.rst`, `.log`, `.csv`, `.tsv`, `.json`, `.xml` via `defusedxml`, `.yaml`, `.yml`, `.html`, `.htm`), `.pdf`, `.docx`, `.pptx`, `.xlsx`, `.odt`, `.ods`, `.odp`, `.rtf`, `.eml`, images (`.png`, `.jpg`, `.jpeg`, `.tiff`, `.bmp` via optional Tesseract OCR), and legacy Office (`.doc`, `.ppt`, `.xls` via optional LibreOffice converter).
  - Never reports failed/corrupted/encrypted/unsupported extraction as a clean scan. Rejects executables, macros (`vbaProject.bin`), and archive bombs.
- **Secondary Sidecar / Python SDK (`backend/sdk/gateway_client.py`):** Analysis-only `/api/v1/analyze` mode plus inline helper.
- **React + TypeScript + Tailwind + Recharts SOC Console (`frontend/`):** 9 pages (Overview, Playground, Security Logs, Pending Approvals, Document Scanner, Applications, Detection Analytics, Feedback, Settings) with Argon2 + JWT RBAC (`ADMIN`, `ANALYST`, `VIEWER`).

## Quick Start (Local)
```powershell
# 1. Backend
cd prompt-injection-security-gateway\backend
copy .env.example .env   # Set DATABASE_URL, JWT_SECRET_KEY, LLM_API_KEY
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000

# 2. Frontend
cd ..\frontend
npm install
npm run dev              # http://localhost:5173
```

## Docker Compose Deployment
```powershell
cd prompt-injection-security-gateway
docker compose up --build
```

## Testing
```powershell
prompt-injection-security-gateway\backend\.venv\Scripts\python.exe -m pytest prompt-injection-security-gateway\backend\tests -v
```

## Honest Limitations & Optional Dependencies
- **Layer 3 ML Classifier:** Ships with honest status reporting (`BASE_MODEL_UNTRAINED`). Supply a fine-tuned checkpoint via `ML_LOCAL_MODEL_DIR` or run `backend/scripts/train_distilbert.py --csv <labelled_dataset.csv>`. Optional ML packages are listed in `backend/requirements-ml.txt`.
- **OCR / Legacy Office:** Requires system binaries (`tesseract` for image/scanned-PDF OCR, `soffice` for `.doc`/`.ppt`/`.xls` conversion). When absent, scans return `INCOMPLETE_SCAN` / `OCR_ENGINE_UNAVAILABLE` rather than fake clean results.
- **Outlook `.msg`:** Requires optional `extract-msg`; `.eml` is supported natively via Python stdlib.
- **No 100% Protection Guarantee:** False positives/negatives remain possible; prompt filtering complements—never replaces—backend tool execution authorization.
