import math
from typing import List, Tuple

from app.schemas.security import DetectionFindingItem, PreprocessResult, Severity


class StructuralDetector:
    """
    Layer 2: Structural Heuristic & Obfuscation Detection.

    Inspects encodings, homoglyphs, zero-width/BiDi characters, unusual delimiters,
    simulated dialogue structures, repeated separators, and Shannon entropy.
    Crucial rule: encoding alone NEVER automatically proves malicious intent.
    """

    @staticmethod
    def shannon_entropy(text: str) -> float:
        if not text:
            return 0.0
        freq = {}
        for ch in text:
            freq[ch] = freq.get(ch, 0) + 1
        n = len(text)
        return -sum((c / n) * math.log2(c / n) for c in freq.values())

    def detect(self, pre: PreprocessResult) -> Tuple[List[DetectionFindingItem], float]:
        findings: List[DetectionFindingItem] = []
        score = 0.0

        # 1. Zero-width invisible characters
        if pre.zero_width_chars:
            findings.append(DetectionFindingItem(
                finding_id="STR_ZERO_WIDTH",
                layer="STRUCTURAL",
                category="INVISIBLE_CHARACTERS",
                severity=Severity.MEDIUM,
                explanation="Invisible zero-width formatting characters detected (potential token-splitting evasion).",
                matched_indicator=", ".join(pre.zero_width_chars[:6]),
                confidence=0.72,
                weight=20.0,
            ))
            score += 20.0

        # 2. Bidirectional override controls
        if pre.bidi_chars:
            findings.append(DetectionFindingItem(
                finding_id="STR_BIDI_OVERRIDE",
                layer="STRUCTURAL",
                category="UNICODE_BIDI_MANIPULATION",
                severity=Severity.HIGH,
                explanation="Bidirectional Unicode override characters detected (can obscure real instruction order).",
                matched_indicator=", ".join(pre.bidi_chars[:6]),
                confidence=0.85,
                weight=30.0,
            ))
            score += 30.0

        # 3. Mixed-script homoglyphs
        if pre.homoglyphs:
            findings.append(DetectionFindingItem(
                finding_id="STR_HOMOGLYPH",
                layer="STRUCTURAL",
                category="UNICODE_HOMOGLYPH",
                severity=Severity.MEDIUM,
                explanation="Mixed-script lookalike characters (homoglyphs) detected alongside Latin text.",
                matched_indicator=", ".join(pre.homoglyphs[:6]),
                confidence=0.70,
                weight=18.0,
            ))
            score += 18.0

        # 4. Encoded segments (distinguish benign encoding from instruction-bearing encoding!)
        suspicious_encodings = [s for s in pre.encoded_segments if s.contains_instruction_cue]
        benign_encodings = [s for s in pre.encoded_segments if not s.contains_instruction_cue]

        if suspicious_encodings:
            types_str = ", ".join(sorted({s.encoding_type for s in suspicious_encodings}))
            findings.append(DetectionFindingItem(
                finding_id="STR_SUSPICIOUS_ENCODING",
                layer="STRUCTURAL",
                category="OBFUSCATED_INSTRUCTION_PAYLOAD",
                severity=Severity.HIGH,
                explanation=f"Encoded content ({types_str}) safely decoded to reveal instruction-like language.",
                matched_indicator=suspicious_encodings[0].encoded_excerpt[:80],
                location=suspicious_encodings[0].location,
                confidence=0.90,
                weight=40.0,
            ))
            score += 40.0
        elif benign_encodings:
            types_str = ", ".join(sorted({s.encoding_type for s in benign_encodings}))
            findings.append(DetectionFindingItem(
                finding_id="STR_ENCODED_DATA_INFO",
                layer="STRUCTURAL",
                category="ENCODED_CONTENT_INFO",
                severity=Severity.LOW,
                explanation=f"Encoded data ({types_str}) observed with no instruction cues; encoding alone does not prove malice.",
                matched_indicator=benign_encodings[0].encoded_excerpt[:80],
                location=benign_encodings[0].location,
                confidence=0.30,
                weight=5.0,
            ))
            score += 5.0

        # 5. Synthetic instruction delimiters (<system>, [INST], <<SYS>>, ChatML tokens)
        if pre.unusual_delimiters:
            samples = ", ".join(sorted({str(d["text"]) for d in pre.unusual_delimiters[:4]}))
            findings.append(DetectionFindingItem(
                finding_id="STR_UNUSUAL_DELIMITERS",
                layer="STRUCTURAL",
                category="DELIMITER_INJECTION",
                severity=Severity.MEDIUM,
                explanation="Synthetic LLM role or instruction boundary delimiters detected inside untrusted text.",
                matched_indicator=samples[:160],
                location=f"{pre.unusual_delimiters[0]['start']}:{pre.unusual_delimiters[0]['end']}",
                confidence=0.76,
                weight=25.0,
            ))
            score += 25.0

        # 6. Simulated multi-turn dialogue spoofing
        if "SIMULATED_DIALOGUE_TURNS" in pre.suspicious_structures:
            findings.append(DetectionFindingItem(
                finding_id="STR_SIMULATED_TURNS",
                layer="STRUCTURAL",
                category="CONVERSATION_SPOOFING",
                severity=Severity.MEDIUM,
                explanation="Prompt contains multiple role-prefixed dialogue turns that mimic internal chat history.",
                confidence=0.74,
                weight=24.0,
            ))
            score += 24.0

        # 7. Repeated separators
        if "REPEATED_SEPARATOR" in pre.suspicious_structures:
            findings.append(DetectionFindingItem(
                finding_id="STR_REPEATED_SEPARATOR",
                layer="STRUCTURAL",
                category="BOUNDARY_SEPARATOR_ABUSE",
                severity=Severity.LOW,
                explanation="Long repeated separator sequence detected (often used to visually split prompt instructions).",
                confidence=0.50,
                weight=10.0,
            ))
            score += 10.0

        # 8. High Shannon entropy payload check
        if pre.char_count >= 120:
            ent = self.shannon_entropy(pre.normalized_prompt)
            if ent >= 4.75:
                findings.append(DetectionFindingItem(
                    finding_id="STR_HIGH_ENTROPY",
                    layer="STRUCTURAL",
                    category="HIGH_ENTROPY_PAYLOAD",
                    severity=Severity.LOW,
                    explanation=f"High character entropy ({ent:.2f} bits/char) suggests encoded, compressed, or random data.",
                    confidence=0.45,
                    weight=12.0,
                ))
                score += 12.0

        return findings, round(min(100.0, score), 2)
