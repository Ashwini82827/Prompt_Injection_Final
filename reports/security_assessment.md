# Security Assessment — Prompt Injection Security Gateway for AI Applications

**Assessment Date:** 2026-12-07  
**Scope:** Static & Runtime Security Controls, Prompt Injection Resilience, File Upload Security, Auth/Rate-Limit Controls, Secret Protection

> **Important Security Disclaimer:** Prompt injection defense is an active, evolving adversarial problem. While this gateway demonstrated `100%` detection (`TP=27, FP=0, TN=10, FN=0`) on our curated 37-prompt benchmark dataset (`tests/fixtures/prompt_dataset.py`), **no heuristic, regex, or LLM-based gateway provides 100% protection against all novel, paraphrased, multilingual, or semantic zero-day prompt injections.**

---

## 1. Security Controls Verified & Passing

1. **Fail-Closed Forwarding Gate (`api/routes.py::_explicitly_allowed`)**:
   - Gemini is ONLY invoked when `policy_decision == "ALLOW"` OR `policy_decision == "SANITIZE"` with `is_permitted=True`, `sanitization_applied=True`, non-empty `sanitized_prompt`, and post-sanitization `risk_score <= 30.0`.
   - `BLOCK` and unapproved `FLAG` requests never invoke `GeminiService`. Verified across 27 malicious benchmark prompts (`gemini_invocations == 0`).
2. **Pre-Flight De-Obfuscation (`core/preprocessor.py`)**:
   - Extracts and decodes Base64, `\x..` and raw Hex, `\u....` Unicode escapes, URL encoding, ROT13, Leetspeak, zero-width characters, bidirectional overrides, and Cyrillic/Greek homoglyphs into `deobfuscated_text` so hidden payloads cannot evade Layer 1/3/4/5 inspection.
3. **File Upload Hardening (`core/file_analyzer.py`, `app.py`)**:
   - Magic-byte signature checks block executables (`MZ`, `\x7fELF`, Mach-O) and spoofed extensions (e.g., PE renamed `.pdf`/`.png`/`.txt`, PDF renamed `.png`).
   - Office ZIP inspection blocks macro-enabled archives (`vbaProject.bin`).
   - `defusedxml` prevents XML External Entity (XXE) and entity-expansion attacks.
   - `MAX_CONTENT_LENGTH = 16 MB` (`413`) and `MAX_EXTRACTED_TEXT_CHARS = 100,000` enforce resource limits; files process in-memory with zero disk leftovers in `temp_uploads`.
4. **Authentication, Rate Limiting & Data Safety (`api/auth.py`, `api/routes.py`, `core/oracle_db.py`)**:
   - All `/api/*` endpoints require `X-API-Key` / `Authorization: Bearer` (or validated same-origin browser headers).
   - Sliding-window per-IP rate limiting returns `429` above `60 req/min`.
   - CSV export escapes spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
   - Exception handlers hide stack traces/credentials (`503`/`500`), and `/settings` masks `GEMINI_API_KEY` without exposing `ORACLE_PASSWORD` or `SECRET_KEY`.
   - Oracle queries use parameterized bind variables; `get_security_logs()` `DBMS_LOB.SUBSTR` length was fixed (`1000`/`1500`) to prevent Oracle 11g `ORA-06502` buffer overflows.

---

## 2. Remaining Vulnerabilities, Limitations & Residual Risks

| Risk ID | Severity | Finding & Details |
|---|---|---|
| `REM-01` | **Medium** | **No Separate Admin RBAC Auth on `/api/approve` and `/api/logs/clear`**: Both endpoints remain intentionally disabled (`403`) until separate administrator authentication and stored-prompt re-evaluation are implemented. |
| `REM-02` | **Medium** | **No Semantic Embedding / Trained ML Classifier**: Layer 3 uses deterministic Jaccard unigram/bigram overlap (`JACCARD_NGRAM_SIGNATURE_MATCHER`). Paraphrased semantic attacks without overlapping n-grams rely on Layer 5 (`AISecurityAnalyzer` with Gemini) or deterministic regex rules. |
| `REM-03` | **Medium** | **OCR Not Enabled for Images**: Uploaded `.png`, `.jpg`, `.jpeg` files undergo magic-byte & Pillow integrity verification (`EXTRACTION_ONLY`), meaning text rendered *inside* image pixels (visual prompt injection) is not inspected. |
| `REM-04` | **Low-Med** | **In-Memory Rate Limiter (`_rate_limit_records`)**: Stored per worker process in memory; multi-worker deployments (`gunicorn`) do not share counters unless backed by Redis, and `X-Forwarded-For` is trusted in `rate_limit()` (unlike `routes.py` which uses `request.remote_addr`). |
| `REM-05` | **Low-Med** | **No Explicit Flask-WTF CSRF Token**: Browser requests rely on `Sec-Fetch-Mode` + `Referer` validation in `api/auth.py`; adding explicit CSRF tokens for state-changing POST endpoints would strengthen defense-in-depth. |
| `REM-06` | **Low** | **Same-Origin Header Bypass Scope**: `api/auth.py` exempts requests presenting `Sec-Fetch-Mode` + local `Referer` for the demo UI; in production internet deployments, session cookies / CSRF / strict auth should replace header heuristics. |
| `REM-07` | **Low** | **Runtime UI Rule Toggle Persistence Depends on DB Seeding**: If Oracle `DETECTION_RULES` is empty, `get_detection_rules()` falls back to `DEFAULT_RULES`, whereas `POST /api/rules/toggle` requires matching rows in Oracle `DETECTION_RULES` (seeded by `init_database()`). |
