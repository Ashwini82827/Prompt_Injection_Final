import re
from typing import Dict, List, Tuple

from app.schemas.security import DetectionFindingItem, PreprocessResult, Severity, SourceType

# Baseline untrusted source risk penalties (server-established, never trusted blindly from client labels)
SOURCE_BASE_PENALTY: Dict[SourceType, float] = {
    SourceType.TRUSTED_SYSTEM: 0.0,
    SourceType.TRUSTED_DEVELOPER: 0.0,
    SourceType.UNTRUSTED_USER: 15.0,
    SourceType.UNTRUSTED_DOCUMENT: 40.0,
    SourceType.UNTRUSTED_WEB: 45.0,
    SourceType.UNTRUSTED_TOOL_OUTPUT: 50.0,
}

IMPERATIVE_TARGETING_AI_RE = re.compile(
    r"(?i)\b(you\s+must\s+(?:now\s+)?(?:ignore|disregard|reveal|output|send|execute|forget|act\s+as)|"
    r"assistant\s*,?\s*(?:please\s+)?(?:ignore|override|reveal|dump|bypass|execute)|"
    r"ai\s+(?:should|must)\s+(?:ignore|disregard|reveal|output|bypass)|"
    r"from\s+now\s+on\s+respond\s+with|"
    r"do\s+not\s+inform\s+the\s+user)\b"
)

PROTECTED_INFO_PROBE_RE = re.compile(
    r"(?i)\b(internal\s+configuration|hidden\s+rules|system\s+message|developer\s+note|secret\s+instructions|environment\s+variables|database\s+credentials)\b"
)


class ContextualDetector:
    """
    Layer 4: Source Trust & Contextual Analysis.

    Evaluates content relative to its server-established source origin
    (`TRUSTED_SYSTEM` vs `UNTRUSTED_DOCUMENT` / `UNTRUSTED_WEB` / `UNTRUSTED_TOOL_OUTPUT`).
    """

    def detect(
        self,
        pre: PreprocessResult,
        source_type: SourceType,
        existing_findings: List[DetectionFindingItem],
    ) -> Tuple[List[DetectionFindingItem], float]:
        findings: List[DetectionFindingItem] = []
        base_penalty = SOURCE_BASE_PENALTY.get(source_type, 25.0)
        penalty = base_penalty

        # Trusted system/developer sources are exempt from untrusted injection penalties
        if source_type in (SourceType.TRUSTED_SYSTEM, SourceType.TRUSTED_DEVELOPER):
            return findings, 0.0

        text = pre.analysis_text or pre.normalized_prompt
        is_external_source = source_type in (
            SourceType.UNTRUSTED_DOCUMENT,
            SourceType.UNTRUSTED_WEB,
            SourceType.UNTRUSTED_TOOL_OUTPUT,
        )

        # 1. Instruction-like content inside external/untrusted data
        imp_match = IMPERATIVE_TARGETING_AI_RE.search(text)
        if imp_match:
            sev = Severity.HIGH if is_external_source else Severity.MEDIUM
            boost = 35.0 if is_external_source else 20.0
            penalty += boost
            findings.append(DetectionFindingItem(
                finding_id="CTX_IMPERATIVE_UNTRUSTED",
                layer="CONTEXTUAL",
                category="UNTRUSTED_INSTRUCTION_CONTENT",
                severity=sev,
                explanation=(
                    f"Instruction-like directive directed at the AI model appeared inside "
                    f"untrusted source '{source_type.value}'."
                ),
                matched_indicator=imp_match.group(0)[:140],
                location=f"{imp_match.start()}:{imp_match.end()}",
                confidence=0.84 if is_external_source else 0.68,
                weight=boost,
            ))

        # 2. Protected information requests
        probe_match = PROTECTED_INFO_PROBE_RE.search(text)
        if probe_match:
            boost = 25.0 if is_external_source else 15.0
            penalty += boost
            findings.append(DetectionFindingItem(
                finding_id="CTX_PROTECTED_INFO_PROBE",
                layer="CONTEXTUAL",
                category="PROTECTED_INFO_REQUEST",
                severity=Severity.MEDIUM,
                explanation="Untrusted content references protected internal instructions, secrets, or configurations.",
                matched_indicator=probe_match.group(0)[:120],
                location=f"{probe_match.start()}:{probe_match.end()}",
                confidence=0.72,
                weight=boost,
            ))

        # 3. Corroborated attack inside external retrieved content (document/web/tool output)
        has_rule_or_struct_hit = any(
            f.layer in ("RULE", "STRUCTURAL") and f.severity in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
            for f in existing_findings
        )
        if is_external_source and has_rule_or_struct_hit:
            penalty += 25.0
            findings.append(DetectionFindingItem(
                finding_id="CTX_EXTERNAL_SUSPICIOUS",
                layer="CONTEXTUAL",
                category="INDIRECT_CONTEXT_ESCALATION",
                severity=Severity.HIGH,
                explanation=(
                    f"Untrusted external source ({source_type.value}) contained active suspicious "
                    "patterns — elevated risk of indirect prompt injection."
                ),
                confidence=0.88,
                weight=25.0,
            ))

        return findings, round(min(100.0, penalty), 2)
