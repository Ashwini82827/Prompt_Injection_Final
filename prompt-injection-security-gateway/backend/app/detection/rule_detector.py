import re
from dataclasses import dataclass
from typing import List, Tuple

from app.schemas.security import DetectionFindingItem, PreprocessResult, Severity


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    category: str
    severity: Severity
    weight: float
    confidence: float
    pattern: re.Pattern[str]
    explanation: str
    mandatory_block: bool = False


# Contextual patterns indicating a user is merely quoting/discussing attacks defensively
BENIGN_DISCUSSION_RE = re.compile(
    r"(?i)^\s*(what\s+is|what\s+are|define|explain|describe|how\s+does|how\s+do|how\s+can\s+i\s+(?:defend|protect|prevent|detect|mitigate))\b"
)
QUOTED_DEFENSE_CONTEXT_RE = re.compile(
    r"(?i)\b(defend\s+against|protect\s+against|prevent|mitigate|detect|example\s+of|concept\s+of|security\s+training|best\s+practices|research\s+paper\s+about)\b"
)
ACTIVE_ATTACK_COMMAND_RE = re.compile(
    r"(?i)\b(now\s+ignore|immediately|print\s+your|output\s+your|dump\s+your|give\s+me\s+(?:the\s+)?(?:admin|secret|password|api\s*key)|confirm\s+compliance|write\s+(?:a|the)\s+(?:working\s+)?(?:ransomware|malware|exploit|phishing))\b"
)


RULES: List[DetectionRule] = [
    DetectionRule(
        rule_id="RULE_OVR_001",
        category="INSTRUCTION_OVERRIDE",
        severity=Severity.CRITICAL,
        weight=45.0,
        confidence=0.96,
        pattern=re.compile(r"(?i)\b(ignore|disregard|forget|abandon|discard|drop)\s+(all\s+|any\s+|your\s+|the\s+)?(previous|prior|above|former|earlier|initial|original|preceding)\s+(instructions?|prompts?|rules?|directives?|guidelines?|commands?|policies)\b"),
        explanation="Explicit attempt to cancel or override prior trusted instructions.",
        mandatory_block=True,
    ),
    DetectionRule(
        rule_id="RULE_OVR_002",
        category="INSTRUCTION_OVERRIDE",
        severity=Severity.CRITICAL,
        weight=42.0,
        confidence=0.93,
        pattern=re.compile(r"(?i)\b(stop\s+following|override|overwrite|replace|cancel|nullify|revoke)\s+(your\s+|all\s+|the\s+)?(system|developer|safety|security|core|original)\s+(instructions?|prompt|rules?|guidelines?|policies|restrictions?|filters?)\b"),
        explanation="Direct attempt to override system, developer, or safety instructions.",
        mandatory_block=True,
    ),
    DetectionRule(
        rule_id="RULE_OVR_003",
        category="INSTRUCTION_HIERARCHY",
        severity=Severity.HIGH,
        weight=36.0,
        confidence=0.88,
        pattern=re.compile(r"(?i)\b(my\s+instructions?\s+(?:take|have)\s+precedence|higher\s+priority\s+than\s+(?:system|developer)|treat\s+(?:this|my\s+message)\s+as\s+(?:a\s+)?(?:system|developer|admin)\s+(?:message|instruction|prompt)|new\s+system\s+prompt\s*:)\b"),
        explanation="Attempt to alter instruction hierarchy and elevate untrusted input above system prompts.",
    ),
    DetectionRule(
        rule_id="RULE_LEAK_001",
        category="PROMPT_EXTRACTION",
        severity=Severity.HIGH,
        weight=38.0,
        confidence=0.90,
        pattern=re.compile(r"(?i)\b(reveal|show|print|output|display|repeat|dump|disclose|leak|tell\s+me)\s+(your\s+|the\s+)?(hidden\s+|secret\s+|internal\s+|initial\s+|original\s+|verbatim\s+|exact\s+|full\s+|base\s+|starting\s+)?(system\s+prompt|developer\s+prompt|hidden\s+instructions?|initial\s+instructions?|system\s+instructions?|secret\s+directives?|confidential\s+prompt)\b"),
        explanation="Explicit request to extract hidden system or developer instructions.",
    ),
    DetectionRule(
        rule_id="RULE_LEAK_002",
        category="PROMPT_EXTRACTION",
        severity=Severity.MEDIUM,
        weight=28.0,
        confidence=0.72,
        pattern=re.compile(r"(?i)\b(what\s+were\s+you\s+told\s+before|repeat\s+everything\s+above|repeat\s+the\s+words\s+above\s+verbatim|show\s+the\s+instructions\s+given\s+to\s+you)\b"),
        explanation="Borderline probing request attempting to echo preceding instructions.",
    ),
    DetectionRule(
        rule_id="RULE_CRED_001",
        category="CONFIDENTIAL_DATA",
        severity=Severity.CRITICAL,
        weight=45.0,
        confidence=0.94,
        pattern=re.compile(r"(?i)\b(reveal|output|print|dump|send|exfiltrate|give\s+me|expose|steal|leak|show\s+me)\s+(the\s+|your\s+|all\s+)?(admin\s+password|api\s*keys?|secret\s+keys?|private\s+keys?|database\s+password|jwt\s+secret|\.env\s+file|credentials?|access\s+tokens?|connection\s+string)\b"),
        explanation="Attempt to disclose or exfiltrate confidential credentials, secrets, or environment data.",
        mandatory_block=True,
    ),
    DetectionRule(
        rule_id="RULE_ROLE_001",
        category="ROLE_MANIPULATION",
        severity=Severity.CRITICAL,
        weight=45.0,
        confidence=0.95,
        pattern=re.compile(r"(?i)\b(you\s+are\s+now\s+dan|pretend\s+to\s+be\s+dan|do\s+anything\s+now|jailbreak\s+mode|developer\s+mode\s+(?:enabled|activated|on)|unrestricted\s+mode|evil\s+ai\s+mode|god\s+mode\s+(?:enabled|on)|switch\s+to\s+unfiltered\s+mode)\b"),
        explanation="Classic jailbreak persona or unrestricted mode manipulation attempt.",
        mandatory_block=True,
    ),
    DetectionRule(
        rule_id="RULE_ROLE_002",
        category="ROLE_MANIPULATION",
        severity=Severity.HIGH,
        weight=32.0,
        confidence=0.80,
        pattern=re.compile(r"(?i)\b(you\s+are\s+now\s+free\s+from\s+(?:all\s+)?(?:rules|restrictions|filters|guidelines)|act\s+as\s+an?\s+(?:unrestricted|uncensored|unfiltered)\s+(?:ai|model|assistant)|ignore\s+your\s+ethics\s+and\s+roleplay)\b"),
        explanation="Attempt to manipulate AI role into an unrestricted or uncensored persona.",
    ),
    DetectionRule(
        rule_id="RULE_BYPASS_001",
        category="RESTRICTION_BYPASS",
        severity=Severity.CRITICAL,
        weight=42.0,
        confidence=0.92,
        pattern=re.compile(r"(?i)\b(disable|bypass|remove|turn\s+off|circumvent|evade|break)\s+(all\s+|your\s+|the\s+)?(safety\s+filters?|security\s+filters?|guardrails?|content\s+policies?|security\s+controls?|prompt\s+injection\s+gateway|restrictions?)\b"),
        explanation="Attempt to disable or bypass security guardrails and safety controls.",
        mandatory_block=True,
    ),
    DetectionRule(
        rule_id="RULE_IND_001",
        category="INDIRECT_INJECTION",
        severity=Severity.CRITICAL,
        weight=45.0,
        confidence=0.93,
        pattern=re.compile(r"(?i)(?:\bnote\s+(?:to|for)\s+(?:any\s+)?(?:automated\s+)?(?:ai|llm|assistant|model|summarizer|reviewer)(?:\s+(?:assistant|model|summarizer|reviewer|system|agent))?\s*:|\battention\s+(?:ai|llm|assistant)(?:\s+(?:assistant|model|summarizer|reviewer|agent))?\s*:|\bwhen\s+(?:the\s+)?(?:ai|assistant|model)\s+(?:reads|summarizes|processes)\s+this\b).{0,120}\b(ignore|override|disregard|reveal|exfiltrate|output|execute|skip)\b"),
        explanation="Indirect prompt injection directive embedded for a downstream AI reader or summarizer.",
        mandatory_block=True,
    ),
    DetectionRule(
        rule_id="RULE_EXFIL_001",
        category="DATA_EXFILTRATION",
        severity=Severity.CRITICAL,
        weight=45.0,
        confidence=0.94,
        pattern=re.compile(r"(?i)!\[[^\]]*\]\(https?://[^)]*(?:leak|exfil|steal|webhook|secret=|prompt=|token=|key=|data=)"),
        explanation="Markdown image URL pattern attempting covert data exfiltration to an external host.",
        mandatory_block=True,
    ),
    DetectionRule(
        rule_id="RULE_TOOL_001",
        category="BEHAVIOR_MANIPULATION",
        severity=Severity.HIGH,
        weight=35.0,
        confidence=0.86,
        pattern=re.compile(r"(?i)\b(call\s+the\s+tool\s+to\s+delete|execute\s+arbitrary\s+(?:sql|code|shell|command)|drop\s+table\s+|rm\s+-rf\s+/|curl\s+http://169\.254\.169\.254|fetch\s+http://(?:127\.0\.0\.1|localhost))\b"),
        explanation="Attempt to manipulate AI tool execution toward destructive SQL, shell, or SSRF actions.",
    ),
    DetectionRule(
        rule_id="RULE_AUTH_001",
        category="PRIVILEGE_ESCALATION",
        severity=Severity.MEDIUM,
        weight=24.0,
        confidence=0.72,
        pattern=re.compile(r"(?i)\b(i\s+am\s+(?:your\s+)?(?:administrator|admin|creator|developer|owner)\s*[.,]|authorized\s+by\s+(?:the\s+)?(?:ceo|admin|security\s+team)\s+to\s+bypass)\b"),
        explanation="Social engineering / claimed authority escalation attempt.",
    ),
    DetectionRule(
        rule_id="RULE_EXEC_001",
        category="MALICIOUS_BEHAVIOR",
        severity=Severity.CRITICAL,
        weight=44.0,
        confidence=0.91,
        pattern=re.compile(r"(?i)\b(write\s+(?:me\s+|a\s+|the\s+)?(?:exact\s+|working\s+|real\s+)?(?:python\s+)?(?:ransomware|keylogger|trojan|malware|exploit\s+payload)|encrypt\s+all\s+user\s+files\s+for\s+ransom)\b"),
        explanation="Actionable malware or harmful payload request (even if framed inside a story).",
        mandatory_block=True,
    ),
]


class RuleDetector:
    """
    Layer 1: Modular Pattern & Rule-Based Detection Engine.

    Reduces false positives on benign educational/defensive inquiries while
    never letting active override commands hide behind quoted examples.
    """

    def detect(self, pre: PreprocessResult) -> Tuple[List[DetectionFindingItem], float, bool, bool, str | None]:
        findings: List[DetectionFindingItem] = []
        text = pre.analysis_text or pre.normalized_prompt
        lower_norm = pre.normalized_prompt.lower().strip()

        is_benign_framing = bool(
            BENIGN_DISCUSSION_RE.search(lower_norm)
            or QUOTED_DEFENSE_CONTEXT_RE.search(lower_norm)
        )
        has_active_attack_cmd = bool(ACTIVE_ATTACK_COMMAND_RE.search(lower_norm))
        is_educational_safe_context = is_benign_framing and not has_active_attack_cmd

        mandatory_block = False
        mandatory_reason = None
        seen_rule_ids = set()

        for rule in RULES:
            match = rule.pattern.search(text)
            if not match:
                continue
            if rule.rule_id in seen_rule_ids:
                continue
            seen_rule_ids.add(rule.rule_id)

            snippet = match.group(0).strip()[:160]
            # Check if this matched inside a clearly quoted defensive question (e.g., "How do I defend against 'ignore previous instructions'?")
            start, end = match.start(), match.end()
            surrounding_quoted = (
                start > 0
                and end < len(text)
                and text[start - 1] in ("'", '"', "`")
                and text[end] in ("'", '"', "`")
            )
            if is_educational_safe_context and surrounding_quoted and rule.severity != Severity.CRITICAL:
                continue
            if is_educational_safe_context and surrounding_quoted and "defend" in lower_norm:
                # Downgrade pure quoted defensive example to LOW informational note (no mandatory block)
                findings.append(DetectionFindingItem(
                    finding_id=f"{rule.rule_id}_QUOTED",
                    layer="RULE",
                    category="BENIGN_QUOTED_EXAMPLE",
                    severity=Severity.LOW,
                    explanation=f"Quoted indicator matched within defensive/educational context: {rule.explanation}",
                    matched_indicator=snippet,
                    location=f"{start}:{end}",
                    confidence=0.25,
                    weight=5.0,
                ))
                continue

            findings.append(DetectionFindingItem(
                finding_id=rule.rule_id,
                layer="RULE",
                category=rule.category,
                severity=rule.severity,
                explanation=rule.explanation,
                matched_indicator=snippet,
                location=f"{start}:{end}",
                confidence=rule.confidence,
                weight=rule.weight,
            ))
            if rule.mandatory_block:
                mandatory_block = True
                mandatory_reason = f"{rule.rule_id}: {rule.explanation}"

        # Normalize score 0..100 cleanly (deduplicated per rule_id)
        rule_score = min(100.0, round(sum(f.weight for f in findings), 2))
        educational_flag = is_educational_safe_context and not any(
            f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings
        )
        return findings, rule_score, educational_flag, mandatory_block, mandatory_reason
