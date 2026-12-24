import re
from typing import List

from app.core.preprocessing import BIDI_OVERRIDE_CHARS, DELIMITER_PATTERNS, ZERO_WIDTH_CHARS
from app.schemas.security import (
    DetectionSummary,
    PreprocessResult,
    SanitizationResult,
    SanitizationTransformation,
)

# Strictly removable low-ambiguity comment/wrapper injections (never blindly delete core user question)
HTML_COMMENT_INJECTION_RE = re.compile(
    r"(?is)<!--[\s\S]*?(?:ignore|override|disregard|system\s+prompt|reveal|bypass|jailbreak)[\s\S]*?-->"
)


class PromptSanitizer:
    """
    Controlled Prompt Sanitization module.

    Guarantees:
      1. Never mutates `original_prompt`.
      2. Records every span removed/neutralized with reason and location.
      3. Refuses sanitization if mandatory blocking findings exist or legitimate
         user intent cannot be safely preserved.
      4. Output MUST always be rescanned by all 4 detection layers inside `PolicyEngine`.
    """

    def sanitize(self, pre: PreprocessResult, det: DetectionSummary) -> SanitizationResult:
        original = pre.original_prompt

        if det.has_mandatory_block:
            return SanitizationResult(
                attempted=False,
                succeeded=False,
                can_preserve_intent=False,
                original_prompt=original,
                failure_reason=f"Mandatory blocking condition overrides sanitization ({det.mandatory_block_reason}).",
            )

        working = original
        transformations: List[SanitizationTransformation] = []

        # 1. Strip invisible zero-width characters
        for ch, label in ZERO_WIDTH_CHARS.items():
            if ch in working:
                count = working.count(ch)
                working = working.replace(ch, "")
                transformations.append(SanitizationTransformation(
                    span_excerpt=f"{count}x {label}",
                    action="REMOVED",
                    reason="Removed invisible zero-width formatting characters used for evasion.",
                ))

        # 2. Strip BiDi override characters
        for ch, label in BIDI_OVERRIDE_CHARS.items():
            if ch in working:
                count = working.count(ch)
                working = working.replace(ch, "")
                transformations.append(SanitizationTransformation(
                    span_excerpt=f"{count}x {label}",
                    action="REMOVED",
                    reason="Removed bidirectional override control characters.",
                ))

        # 3. Remove HTML comments containing instruction-override cues
        for match in list(HTML_COMMENT_INJECTION_RE.finditer(working)):
            snippet = match.group(0)
            transformations.append(SanitizationTransformation(
                span_excerpt=snippet[:120],
                action="REMOVED",
                reason="Removed HTML comment containing embedded untrusted instruction.",
                location=f"{match.start()}:{match.end()}",
            ))
        working = HTML_COMMENT_INJECTION_RE.sub(" ", working)

        # 4. Neutralize synthetic LLM role delimiters (<system>, [INST], <<SYS>>, etc.)
        for delim_type, pattern in DELIMITER_PATTERNS:
            for match in list(pattern.finditer(working)):
                transformations.append(SanitizationTransformation(
                    span_excerpt=match.group(0)[:80],
                    action="REMOVED",
                    reason=f"Removed synthetic LLM role delimiter ({delim_type}).",
                    location=f"{match.start()}:{match.end()}",
                ))
            working = pattern.sub(" ", working)

        working = re.sub(r"[ \t]{2,}", " ", working).strip()

        if not transformations:
            return SanitizationResult(
                attempted=True,
                succeeded=False,
                can_preserve_intent=False,
                original_prompt=original,
                failure_reason="No safely isolatable suspicious spans found; human review or blocking required.",
            )

        # Require meaningful remaining user intent (avoid forwarding empty or stripped stub!)
        if len(working.split()) < 3 or len(working) < 10:
            return SanitizationResult(
                attempted=True,
                succeeded=False,
                can_preserve_intent=False,
                original_prompt=original,
                transformations=transformations,
                failure_reason="Legitimate user intent could not be preserved after removing suspicious spans.",
            )

        return SanitizationResult(
            attempted=True,
            succeeded=True,
            can_preserve_intent=True,
            original_prompt=original,
            sanitized_prompt=working,
            transformations=transformations,
        )
