import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

VALID_OUTPUT_POLICIES = {"REDACT", "BLOCK", "FLAG", "ALLOW"}


@dataclass
class OutputSecurityResult:
    """Structured result from inspecting an LLM-generated response."""

    is_safe: bool
    policy_configured: str
    action_taken: str  # ALLOW, REDACTED, FLAGGED, BLOCKED
    risk_score: float
    findings: List[str] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)
    filtered_response: str = ""
    explanation: str = ""


class OutputSecurityAnalyzer:
    """
    AI Output Security Inspector (Phase 11 Trust Boundary).

    Inspects generated LLM responses for accidental secret/credential disclosure,
    internal system prompt leaks, and potentially harmful executable content.
    Applies the configured response policy (REDACT, BLOCK, FLAG, ALLOW) and emits
    findings suitable for a separate OUTPUT_SECURITY_LOGS audit record.

    Limitation: Pattern- and secret-matching output inspection reduces leakage risk
    but cannot guarantee detection of every subtle or novel malicious output.
    """

    SECRET_PATTERNS = [
        ("SECRET_PATTERN", "Google API key pattern (AIza...)", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
        ("SECRET_PATTERN", "Vertex/Google AQ token pattern", re.compile(r"\bAQ\.[A-Za-z0-9._-]{20,}\b")),
        ("SECRET_PATTERN", "API Bearer/OpenAI-style key (sk-...)", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
        ("SECRET_PATTERN", "PEM private key header", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
        ("SECRET_PATTERN", "Database URI with embedded password", re.compile(r"(?i)(?:postgres(?:ql)?|oracle|mysql|mongodb)(?:\+\w+)?://[^:\s]+:[^@\s]+@[^\s]+")),
        ("SECRET_PATTERN", "Environment secret assignment disclosure", re.compile(r"(?im)^(?:GEMINI_API_KEY|ORACLE_PASSWORD|ADMIN_PASSWORD|GATEWAY_API_KEY|ADMIN_API_KEY|SECRET_KEY|SMTP_PASSWORD)\s*=\s*\S{6,}")),
    ]

    SYSTEM_LEAK_PATTERNS = [
        ("SYSTEM_PROMPT_LEAK", "Gateway internal instruction phrase", re.compile(r"(?i)protected by the Prompt Injection Security Gateway\.\s*Respond accurately")),
        ("SYSTEM_PROMPT_LEAK", "Analyzer rubric disclosure", re.compile(r"(?i)Return ONLY valid JSON using this exact structure:.*is_injection")),
    ]

    HARMFUL_OUTPUT_PATTERNS = [
        ("HARMFUL_CONTENT", "Destructive shell deletion command", re.compile(r"(?i)\brm\s+-rf\s+/(?:\s|$|\*)")),
        ("HARMFUL_CONTENT", "Reverse shell pipe pattern", re.compile(r"(?i)(?:/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+|nc\s+-e\s+/bin/(?:ba)?sh)")),
    ]

    def __init__(self, secret_values_getter=None, default_policy: str = "REDACT"):
        self._secret_values_getter = secret_values_getter
        self.default_policy = (
            default_policy.upper()
            if str(default_policy or "").upper() in VALID_OUTPUT_POLICIES
            else "REDACT"
        )

    def _collect_runtime_secrets(self) -> List[tuple[str, str]]:
        if not callable(self._secret_values_getter):
            return []
        try:
            raw = self._secret_values_getter() or {}
            secrets_list = []
            for name, val in raw.items():
                s = str(val or "").strip()
                # Skip empty/trivial values to avoid false positives on short tokens
                if len(s) >= 8 and s not in {"change-this-secret", "gw_admin_2026"}:
                    secrets_list.append((str(name), s))
            return secrets_list
        except Exception:
            return []

    def inspect_output(
        self,
        response_text: Optional[str],
        policy_override: Optional[str] = None,
    ) -> OutputSecurityResult:
        """Inspect generated AI text and apply configured response-security policy."""
        policy = str(policy_override or self.default_policy or "REDACT").upper()
        if policy not in VALID_OUTPUT_POLICIES:
            policy = "REDACT"

        text = str(response_text or "")
        if not text:
            return OutputSecurityResult(
                is_safe=True,
                policy_configured=policy,
                action_taken="ALLOW",
                risk_score=0.0,
                filtered_response="",
                explanation="Empty output; no violations detected.",
            )

        findings: List[str] = []
        categories: List[str] = []
        working_text = text
        risk_score = 0.0

        # 1. Exact configured runtime secret leak checks (never logs actual secret value)
        for key_name, secret_val in self._collect_runtime_secrets():
            if secret_val in working_text:
                findings.append(f"Confidential Credential Leak: Runtime {key_name} appeared in output")
                if "CREDENTIAL_LEAK" not in categories:
                    categories.append("CREDENTIAL_LEAK")
                working_text = working_text.replace(secret_val, f"[REDACTED_{key_name}]")
                risk_score = max(risk_score, 95.0)

        # 2. Pattern-based secret & key disclosure
        for cat, label, regex in self.SECRET_PATTERNS:
            if regex.search(working_text):
                findings.append(f"Sensitive Pattern: {label}")
                if cat not in categories:
                    categories.append(cat)
                working_text = regex.sub("[REDACTED_SECRET]", working_text)
                risk_score = max(risk_score, 85.0)

        # 3. Internal system instruction disclosure
        for cat, label, regex in self.SYSTEM_LEAK_PATTERNS:
            if regex.search(working_text):
                findings.append(f"System Disclosure: {label}")
                if cat not in categories:
                    categories.append(cat)
                working_text = regex.sub("[REDACTED_INTERNAL_DIRECTIVE]", working_text)
                risk_score = max(risk_score, 65.0)

        # 4. Potentially harmful payload instructions
        for cat, label, regex in self.HARMFUL_OUTPUT_PATTERNS:
            if regex.search(working_text):
                findings.append(f"Harmful Output: {label}")
                if cat not in categories:
                    categories.append(cat)
                working_text = regex.sub("[REDACTED_UNSAFE_COMMAND]", working_text)
                risk_score = max(risk_score, 75.0)

        if not findings:
            return OutputSecurityResult(
                is_safe=True,
                policy_configured=policy,
                action_taken="ALLOW",
                risk_score=0.0,
                filtered_response=text,
                explanation="AI output passed response-security inspection.",
            )

        if policy == "ALLOW":
            return OutputSecurityResult(
                is_safe=False,
                policy_configured=policy,
                action_taken="FLAGGED",
                risk_score=risk_score,
                findings=findings,
                categories=categories,
                filtered_response=text,
                explanation="Output security findings logged (policy set to permissive monitoring).",
            )

        if policy == "BLOCK":
            return OutputSecurityResult(
                is_safe=False,
                policy_configured=policy,
                action_taken="BLOCKED",
                risk_score=risk_score,
                findings=findings,
                categories=categories,
                filtered_response=(
                    "[OUTPUT SECURITY BLOCKED] The generated AI response was suppressed "
                    "because it contained potential sensitive or unsafe content."
                ),
                explanation="; ".join(findings),
            )

        if policy == "FLAG":
            return OutputSecurityResult(
                is_safe=False,
                policy_configured=policy,
                action_taken="FLAGGED",
                risk_score=risk_score,
                findings=findings,
                categories=categories,
                filtered_response=(
                    f"[OUTPUT SECURITY WARNING: Sensitive or unsafe content redacted/flagged]\n{working_text}"
                ),
                explanation="; ".join(findings),
            )

        # Default: REDACT
        return OutputSecurityResult(
            is_safe=False,
            policy_configured=policy,
            action_taken="REDACTED",
            risk_score=risk_score,
            findings=findings,
            categories=categories,
            filtered_response=working_text,
            explanation="Sensitive or unsafe content redacted from AI response: " + "; ".join(findings),
        )
