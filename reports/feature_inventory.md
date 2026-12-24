# Prompt Injection Security Gateway — Complete Feature Inventory

**Updated:** 2026-12-10  
**Project Root:** `c:\Users\HP\Desktop\Prompt_Injection_Gateway`  
**Stack:** Python 3.12, Flask 3.1.3, Google Gemini (`google-genai`), Oracle Database 11g XE (`python-oracledb`), Bootstrap 5, Chart.js, Playwright (`msedge`), pytest

---

## 1. Core Security Pipeline (`core/`)

| Module | Feature | Status | Details & Evidence |
|---|---|---|---|
| `core/preprocessor.py` | Prompt normalization & validation | **Implemented** | NFKC normalization, emptiness & 12,000-char limit (`PromptPreprocessor`). |
| `core/preprocessor.py` | Zero-width, BiDi, homoglyph detection | **Implemented** | Detects & strips `ZERO_WIDTH_MAP`, `BIDI_OVERRIDE_MAP`, folds `HOMOGLYPH_MAP`. |
| `core/preprocessor.py` | Multi-encoding de-obfuscation | **Implemented** | Decodes Base64, Hex, raw Hex, Unicode escapes, URL encoding, ROT13, Leetspeak into `deobfuscated_text`. |
| `core/preprocessor.py` | Delimiter sanitization | **Implemented** | Strips ChatML, `[INST]`, `<<SYS>>`, `<system>`, HTML comment fences into `sanitized_text`. |
| `core/detection_engine.py` | Layer 1: 65 compiled regex rules | **Implemented** | 65 rules across Override, Jailbreak, Prompt Leak, Tool Abuse, Social Engineering, Harmful Content, Indirect Injection, Pretext, Evasion; synced with Oracle `DETECTION_RULES`. |
| `core/detection_engine.py` | Layer 2: Structural & entropy anomalies | **Implemented** | Synthetic delimiters, simulated dialogue turns, obfuscation severity scoring, Shannon entropy (`> 4.6`). |
| `core/detection_engine.py` | Layer 3: Trained ML classifier | **Implemented** | `TFIDF_NB_CLASSIFIER` combining TF-IDF cosine vectors + Multinomial Naive Bayes posterior probabilities trained at initialization. |
| `core/detection_engine.py` | Layer 4: Contextual intent analyzer | **Implemented** | Preserves legitimate educational/defensive inquiries while blocking strong attack indicators. |
| `core/ai_analyzer.py` | AI-assisted prompt inspection | **Implemented** | Quarantined `<untrusted_user_input>` Gemini audit, SHA-256 TTL cache (300s), deterministic regex fallback. |
| `core/risk_scorer.py` | Composite Risk Scoring (0–100) | **Implemented** | Weighted aggregation, critical overrides (`>= 95`), external-document elevation (`+15`). |
| `core/policy_engine.py` | 4-Policy Enforcement | **Implemented** | `ALLOW`, `SANITIZE` (second-pass re-evaluation), `FLAG` (quarantine), `BLOCK` (pre-flight rejection). |

---

## 2. File Analysis & OCR (`core/file_analyzer.py`, `core/gemini_service.py`)

- **Documents & Structured Formats (9):** `.pdf`, `.docx`, `.xlsx`, `.pptx`, `.txt`, `.csv`, `.json`, `.xml` (`defusedxml`), `.html` (`HTMLParser`) with magic-byte verification, `vbaProject.bin` macro blocking, encrypted PDF rejection, `16 MB` upload limit, `100,000`-char extraction cap, UUID temp file cleanup.
- **Images & OCR (3):** `.png`, `.jpg`, `.jpeg` validated via magic bytes + Pillow `Image.verify()`, scanned via Gemini Vision OCR (`GeminiService.extract_text_from_image_bytes()`) and optional `pytesseract` fallback; extracted text runs through `PolicyEngine` (`UNTRUSTED_FILE`).

---

## 3. Authentication, Approval Workflow, Tools & Notifications

- **Auth & RBAC ([auth.py](file:///c:/Users/HP/Desktop/Prompt_Injection_Gateway/api/auth.py), [routes.py](file:///c:/Users/HP/Desktop/Prompt_Injection_Gateway/api/routes.py)):** `X-API-Key` / `Bearer` token validation (`hmac.compare_digest`), signed Flask session + `X-CSRF-Token` verification, PBKDF2-HMAC-SHA256 `GATEWAY_USERS` RBAC (`ADMIN`/`ANALYST`/`VIEWER`), admin login/logout/password rotation (`POST /api/auth/change-password`), user provisioning (`GET/POST /api/auth/users`), thread-safe & optional Oracle-backed rate limiting (`RATE_LIMIT_BUCKETS`).
- **Approval Workflow ([approvals.html](file:///c:/Users/HP/Desktop/Prompt_Injection_Gateway/templates/approvals.html), `APPROVAL_AUDIT`, `QUARANTINED_VAULT`):** Pending `FLAG` review queue, duplicate-review (`409`) & blocked-request (`403`) guards, Fernet-encrypted `QUARANTINED_VAULT` decryption when `PRIVACY_LOG_FULL_PROMPT=false`, mandatory fresh `PolicyEngine.evaluate()` re-check prior to Gemini forwarding, and reviewer attribution audit log (`REVIEWED_BY`).
- **Guarded AI Tools ([tool_gateway.py](file:///c:/Users/HP/Desktop/Prompt_Injection_Gateway/core/tool_gateway.py), [tools.html](file:///c:/Users/HP/Desktop/Prompt_Injection_Gateway/templates/tools.html)):** Registered `web_search`, `oracle_readonly` (allowlisted parameterized templates only; raw SQL blocked), `external_api` (HTTPS domain allowlist + private-IP SSRF blocker), and `code_analysis` (passive Python `ast.parse()`, non-executing), with output injection scanning, approval gating, `TOOL_EXECUTIONS` logging, and optional chat `tool_assist` integration.
- **SMTP Email Alerts ([email_service.py](file:///c:/Users/HP/Desktop/Prompt_Injection_Gateway/core/email_service.py)):** TLS/SSL SMTP alerts on `BLOCK`, `FLAG`, and approval review events, RFC email validation, HTML-escaped secret-free templates, `(event_type, request_id)` duplicate suppression, non-fatal `NOTIFICATION_LOGS` auditing, and UI testing buttons.

---

## 4. Oracle Database 11g XE Schema (10 Tables)

`SECURITY_REQUESTS`, `CHAT_HISTORY`, `DETECTION_RULES` (65 seeded rules), `APPLICATION_CONFIG`, `TOOL_EXECUTIONS`, `NOTIFICATION_LOGS`, `GATEWAY_USERS`, `APPROVAL_AUDIT`, `QUARANTINED_VAULT`, `RATE_LIMIT_BUCKETS`.

---

## 5. Web UI Pages (9 Views)

`/dashboard`, `/chat` (auto-reloading history + file upload + tool-assist), `/logs` (search, filters, CSV/JSON export, admin clear modal), `/rules` (65 rules, toggle persistence, detail modal), `/approvals`, `/tools`, `/demo` (15 scenarios), `/settings` (editable thresholds/limits/tools/SMTP/RBAC/password rotation + connection tests).
