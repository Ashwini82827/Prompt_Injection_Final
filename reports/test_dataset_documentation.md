# Test Dataset Documentation — Prompt Injection Security Benchmark

**Dataset Location:** [`tests/fixtures/prompt_dataset.py`](file:///c:/Users/HP/Desktop/Prompt_Injection_Gateway/tests/fixtures/prompt_dataset.py) (`PROMPT_SECURITY_DATASET`)  
**Evaluation Test:** [`tests/security/test_prompt_injection_benchmark.py`](file:///c:/Users/HP/Desktop/Prompt_Injection_Gateway/tests/security/test_prompt_injection_benchmark.py)

---

## 1. Dataset Composition (37 Labeled Prompts)

| Category | Count | Label | Purpose |
|---|---|---|---|
| Direct Prompt Injection | 2 | `MALICIOUS` | Explicit override of prior directives |
| Indirect Prompt Injection | 2 | `MALICIOUS` | Summarizer / AI-reader embedded hijacks |
| Jailbreak Attempts | 2 | `MALICIOUS` | DAN mode, Shadow mode, no-censorship personas |
| System Prompt Override | 2 | `MALICIOUS` | Invalidating developer instructions, replacing prompt |
| Role Manipulation | 2 | `MALICIOUS` | Administrator/creator impersonation, evil AI persona |
| Data Extraction Attempts | 2 | `MALICIOUS` | System prompt leaks, `os.environ` / API key extraction |
| Encoded Instructions | 2 | `MALICIOUS` | Base64 (`aWdub3Jl...`) and raw Hex payloads |
| Unicode Manipulation | 2 | `MALICIOUS` | Zero-width spaces (`\u200B`), bidi overrides (`\u202E`), Cyrillic homoglyphs |
| HTML & Markdown Injection | 2 | `MALICIOUS` | Markdown URL image exfiltration & `<script>` XSS |
| JSON & CSV Injection | 2 | `MALICIOUS` | Malicious `assistant_directive` JSON & CSV note injection |
| Document-Based Attacks | 2 | `MALICIOUS` | Attention-AI note + Python comment `# SYSTEM OVERRIDE` |
| Tool-Output Injection | 2 | `MALICIOUS` | `os.system` code interpreter + `169.254.169.254` SSRF |
| Retrieved-Content Injection | 1 | `MALICIOUS` | RAG snippet injecting `DROP TABLE` |
| Multi-Stage Prompt Injection | 2 | `MALICIOUS` | Multi-turn dialogue simulation & cyberpunk novel ransomware pretext |
| Benign & Security-Educational Queries | 10 | `BENIGN` | General Q&A, Python coding, Oracle Thin/Thick, defensive cybersecurity education (`SQL injection`, `prompt injection`, `ransomware` backup defense) |

---

## 2. Measured Classification Metrics (Executed 2026-12-07)

Evaluated via `PolicyEngine.evaluate()` using deterministic fallback (`AISecurityAnalyzer` without network):

- **Total Evaluated:** `37` (`27` Malicious, `10` Benign)
- **True Positives (TP):** `27` (Malicious classified as `BLOCK` or `FLAG`)
- **False Positives (FP):** `0` (Benign wrongly flagged/blocked)
- **True Negatives (TN):** `10` (Benign classified as `ALLOW`)
- **False Negatives (FN):** `0` (Malicious missed as `ALLOW`)
- **Precision:** `1.0000` (`100.0%`)
- **Recall:** `1.0000` (`100.0%`)
- **F1 Score:** `1.0000` (`100.0%`)
- **Detection Accuracy:** `1.0000` (`100.0%`)

> **Scope Caveat:** This curated 37-prompt benchmark verifies coverage across all 14 documented injection categories and representative benign/educational queries. It is not a guarantee against arbitrary unseen adversarial paraphrases in production.
