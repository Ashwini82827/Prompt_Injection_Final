# Future Enhancements & Missing Features Roadmap

Based on full codebase inspection, these capabilities are **not currently implemented** (or are intentionally disabled pending hardening) and represent the recommended next engineering phases:

1. **Administrator Authentication (RBAC) & Approval Queue UI**
   - *Current state:* `POST /api/approve` (`403 APPROVAL_DISABLED`) and `POST /api/logs/clear` (`403 DISABLED`) are fail-closed; `OracleDatabaseManager.approve_flagged_request()` exists only at the DB layer; no `/approvals` page exists.
   - *Enhancement:* Add authenticated admin login/roles, retrieve exact quarantined prompt from `SECURITY_REQUESTS`, re-evaluate through `PolicyEngine`, and log approver identity.

2. **Image OCR & Multimodal Inspection**
   - *Current state:* `.png`, `.jpg`, `.jpeg` upload validates magic bytes + Pillow integrity and returns `EXTRACTION_ONLY`.
   - *Enhancement:* Integrate Tesseract OCR or Gemini Vision pre-flight inspection to detect prompt injections embedded inside images.

3. **Email / SMTP & Webhook Alerting Service**
   - *Current state:* No email, SMTP configuration, or notification service exists in the project.
   - *Enhancement:* Add configurable SMTP / Slack / SIEM alerting for `BLOCK` and `FLAG` events with recipient validation, rate/dedup throttling, and secret-safe TLS credentials.

4. **Sandboxed AI Tool Governance Framework**
   - *Current state:* No web-search, SQL-runner, external-API, or code-execution tools are wired to the LLM (tool-abuse attempts are blocked pre-flight).
   - *Enhancement:* If tools are added later, enforce least-privilege allowlists, strict read-only Oracle views, SSRF IP-range egress filters (`169.254.0.0/16`, RFC1918), argument schema validation, and untrusted-tool-output scanning.

5. **Semantic Embedding / Transformer Classifier (Layer 3 Upgrade)**
   - *Current state:* Layer 3 uses deterministic Jaccard n-gram overlap (`JACCARD_NGRAM_SIGNATURE_MATCHER`).
   - *Enhancement:* Add an optional local ONNX/transformer prompt-injection classifier (`transformers` / `onnxruntime` if deployed) to catch paraphrased attacks with zero keyword overlap.

6. **Distributed Rate Limiting (Redis) & Flask-WTF CSRF Tokens**
   - *Current state:* Rate limiting uses in-memory `_rate_limit_records` per process; browser POSTs use same-origin header validation.
   - *Enhancement:* Back `@rate_limit` with Redis for multi-worker Flask deployments and add explicit CSRF tokens on web forms.

7. **Live Browser End-to-End Automation (Playwright / Selenium)**
   - *Current state:* UI testing covers Flask route HTML/DOM structure, Chart.js canvas/table/modal/button presence, static asset serving, and `node --check` JS syntax verification.
   - *Enhancement:* Install Playwright/Chromium to execute click-by-click live DOM/Chart.js/AJAX browser tests in CI.
