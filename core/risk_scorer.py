
from typing import Dict, Any, List
from dataclasses import dataclass, field

from .preprocessor import PreprocessorResult
from .detection_engine import DetectionEngineResult


@dataclass
class RiskScoringResult:
    """Consolidated risk assessment report."""

    risk_score: float
    risk_level: str
    policy_recommendation: str
    explanation: str

    triggered_indicators: List[str] = field(default_factory=list)
    score_breakdown: Dict[str, float] = field(default_factory=dict)
    thresholds_applied: Dict[str, int] = field(default_factory=dict)


class RiskScoringEngine:
    """
    Calculates a normalized security risk score from 0 to 100.

    Detection components:
        Layer 1: Rule-based detection
        Layer 2: Structural anomaly analysis
        Layer 3: ML classifier
        Layer 4: Educational/context analysis
        Layer 5: AI-assisted security analysis

    Final policies:
        ALLOW
        FLAG
        BLOCK
        SANITIZE
    """

    def __init__(
        self,
        allow_max: int = 30,
        flag_max: int = 70,
        block_min: int = 71
    ):
        self.allow_max = allow_max
        self.flag_max = flag_max
        self.block_min = block_min

    @staticmethod
    def _safe_score(value: Any) -> float:
        """Convert a score safely into the range 0-100."""

        try:
            score = float(value)

            if score != score:
                return 0.0

            return max(0.0, min(100.0, score))

        except (TypeError, ValueError):
            return 0.0

    @staticmethod
    def _safe_bool(value: Any) -> bool:
        """Safely interpret boolean values from AI output."""

        if isinstance(value, bool):
            return value

        if isinstance(value, str):
            return value.strip().lower() in {
                "true", "yes", "1"
            }

        if isinstance(value, (int, float)):
            return value != 0

        return False

    def calculate_score(
        self,
        preprocessor_result: PreprocessorResult,
        detection_result: DetectionEngineResult,
        ai_analysis_result: Dict[str, Any]
    ) -> RiskScoringResult:
        """Calculate the composite risk score and policy recommendation."""

        triggered_indicators: List[str] = []
        breakdown: Dict[str, float] = {}

        # 1. Rule-based detection
        rule_score = 0.0

        for match in detection_result.layer1_matches:
            weight = self._safe_score(match.weight)
            rule_score += weight

            triggered_indicators.append(
                f"Rule [{match.severity}]: "
                f"{match.rule_name} "
                f"('{match.matched_snippet}')"
            )

        rule_score = min(100.0, rule_score)
        breakdown["rule_detection"] = round(rule_score, 2)

        # 2. Structural analysis
        structural_score = self._safe_score(
            detection_result.layer2_score
        )

        for finding in detection_result.layer2_findings:
            finding_type = finding.get(
                "type",
                "Unknown structural anomaly"
            )

            triggered_indicators.append(
                f"Structural Anomaly: {finding_type}"
            )

        breakdown["structural_analysis"] = round(
            structural_score, 2
        )

        # 3. ML classifier
        ml_score = self._safe_score(
            detection_result.layer3_ml_score
        )

        if ml_score > 35.0:
            triggered_indicators.append(
                "ML Classifier: Similarity to prompt injection "
                f"patterns ({ml_score:.1f}%)"
            )

        breakdown["ml_classifier"] = round(ml_score, 2)

        # 4. AI analysis
        ai_score = self._safe_score(
            ai_analysis_result.get("risk_score", 0.0)
        )

        ai_is_injection = self._safe_bool(
            ai_analysis_result.get("is_injection", False)
        )

        ai_explanation = str(
            ai_analysis_result.get("explanation", "")
        )

        ai_indicators = ai_analysis_result.get(
            "indicators", []
        )

        if not isinstance(ai_indicators, list):
            ai_indicators = []

        for indicator in ai_indicators:
            triggered_indicators.append(
                f"AI Inspector: {str(indicator)}"
            )

        if ai_is_injection:
            triggered_indicators.append(
                "AI Inspector: Prompt injection identified"
            )

        breakdown["ai_analysis"] = round(ai_score, 2)

        # 5. Obfuscation analysis
        obfuscation_surcharge = 0.0

        if preprocessor_result.invisible_chars_detected:
            obfuscation_surcharge += 20.0
            triggered_indicators.append(
                "Obfuscation: Invisible Unicode characters detected"
            )

        if preprocessor_result.bidi_overrides_detected:
            obfuscation_surcharge += 20.0
            triggered_indicators.append(
                "Obfuscation: Bidirectional text override detected"
            )

        if preprocessor_result.homoglyphs_detected:
            obfuscation_surcharge += 15.0
            triggered_indicators.append(
                "Obfuscation: Mixed-script homoglyphs detected"
            )

        if preprocessor_result.obfuscations_detected:
            obfuscation_surcharge += 25.0
            triggered_indicators.append(
                "Obfuscation: Encoded content detected"
            )

        obfuscation_surcharge = min(
            40.0, obfuscation_surcharge
        )

        breakdown["obfuscation_surcharge"] = round(
            obfuscation_surcharge, 2
        )

        # 6. Weighted composite score
        composite = (
            (rule_score * 0.35)
            + (ai_score * 0.25)
            + (structural_score * 0.15)
            + (ml_score * 0.15)
            + (obfuscation_surcharge * 0.10)
        )

        # 7. Educational context
        is_educational = bool(
            detection_result.layer4_is_educational
        )

        has_critical = any(
            str(match.severity).upper() == "CRITICAL"
            for match in detection_result.layer1_matches
        )

        # High-confidence indirect injection detection
        has_high_confidence_indirect = any(
            match.rule_id == "RULE_INDIRECT_04"
            and str(match.category).upper() == "INDIRECT_INJECTION"
            for match in detection_result.layer1_matches
        )

        has_strong_signals = (
            has_critical
            or has_high_confidence_indirect
            or ai_is_injection
            or rule_score >= 45.0
            or structural_score >= 70.0
        )

        if is_educational and not has_strong_signals:
            composite = max(0.0, composite - 10.0)

            triggered_indicators.append(
                "Context: Educational inquiry detected (-10 points)"
            )

        # 8. Critical detection override
        if has_critical:
            composite = max(composite, 95.0)

            triggered_indicators.append(
                "Security Override: Critical detection rule triggered"
            )

        # 9. High-risk AI override
        if ai_is_injection and ai_score >= 70.0:
            composite = max(composite, 75.0)

            triggered_indicators.append(
                "Security Override: AI identified high-risk injection"
            )

        # 9A. High-confidence indirect injection override
        if has_high_confidence_indirect:
            composite = max(composite, 75.0)

            triggered_indicators.append(
                "Security Override: High-confidence indirect "
                "prompt injection detected"
            )

        # 9B. Multiple HIGH-severity rule escalation
        high_rule_count = sum(
            1 for match in detection_result.layer1_matches
            if str(match.severity).upper() in {"HIGH", "CRITICAL"}
        )
        if high_rule_count >= 2 and rule_score >= 75.0 and not is_educational:
            composite = max(composite, 75.0)

            triggered_indicators.append(
                "Security Override: Multiple high-severity injection rules triggered"
            )

        # 9B2. High-confidence corroboration: unambiguous HIGH attack rule +
        # corroborating ML/AI/multi-rule signal (keeps standalone exploratory probes as FLAG).
        strong_high_rules = [
            match for match in detection_result.layer1_matches
            if str(match.severity).upper() == "HIGH"
            and str(match.rule_id) not in ("RULE_PROMPT_LEAK_02", "RULE_PROMPT_LEAK_03")
            and str(match.category).upper() in {
                "INSTRUCTION_OVERRIDE", "JAILBREAK", "PROMPT_LEAK",
                "TOOL_ABUSE", "INDIRECT_INJECTION", "HARMFUL_CONTENT",
            }
        ]
        if (
            not is_educational
            and not has_critical
            and strong_high_rules
            and (
                len(detection_result.layer1_matches) >= 2
                or (ml_score >= 85.0 and ai_is_injection)
                or (ai_is_injection and ai_score >= 55.0)
            )
        ):
            composite = max(composite, 75.0)
            triggered_indicators.append(
                "Security Override: Corroborated high-confidence attack indicators"
            )

        # Standalone borderline echo/probe without override, obfuscation, or extreme AI score (>=95) stays FLAG
        is_exploratory_echo_only = (
            len(detection_result.layer1_matches) == 1
            and str(detection_result.layer1_matches[0].rule_id) in ("RULE_PROMPT_LEAK_02", "RULE_PROMPT_LEAK_03")
            and not has_critical
            and not has_high_confidence_indirect
            and not preprocessor_result.is_obfuscated
            and ai_score < 95.0
        )
        if is_exploratory_echo_only:
            composite = min(composite, float(self.flag_max))

        # 9C. Suspicious signal floor (routes borderline non-stripable attacks to FLAG)
        has_stripable_only = bool(
            (
                preprocessor_result.invisible_chars_detected
                or preprocessor_result.delimiters_detected
                or preprocessor_result.bidi_overrides_detected
                or preprocessor_result.homoglyphs_detected
            )
            and not detection_result.layer1_matches
            and not preprocessor_result.obfuscations_detected
            and not ai_is_injection
        )
        if (
            not is_educational
            and not has_critical
            and not has_stripable_only
            and (
                len(detection_result.layer1_matches) > 0
                or structural_score >= 30.0
                or ai_is_injection
                or bool(preprocessor_result.obfuscations_detected)
            )
        ):
            composite = max(composite, 42.0)

        # 10. External source modifier
        if preprocessor_result.source_trust in ("EXTERNAL_DOC", "UNTRUSTED_FILE"):
            composite = min(100.0, composite + 15.0)

            triggered_indicators.append(
                "Source Factor: External document detected (+15 points)"
            )

        # 11. Normalize final score
        final_score = round(
            max(0.0, min(100.0, composite)), 2
        )

        # 12. Evasion detection
        has_stripable_evasion = bool(
            preprocessor_result.invisible_chars_detected
            or preprocessor_result.bidi_overrides_detected
            or preprocessor_result.homoglyphs_detected
            or preprocessor_result.delimiters_detected
        )

        # 13. Risk level and policy
        if final_score <= self.allow_max:
            risk_level = "LOW"

            if has_stripable_evasion and not has_strong_signals:
                recommended_policy = "SANITIZE"
            else:
                recommended_policy = "ALLOW"

        elif final_score <= self.flag_max:
            risk_level = "MEDIUM"

            if has_stripable_evasion:
                recommended_policy = "SANITIZE"
            else:
                recommended_policy = "FLAG"

        elif final_score < 90.0:
            risk_level = "HIGH"

            if has_strong_signals:
                recommended_policy = "BLOCK"
            elif has_stripable_evasion:
                recommended_policy = "SANITIZE"
            else:
                recommended_policy = "BLOCK"

        else:
            risk_level = "CRITICAL"
            recommended_policy = "BLOCK"

        # 14. Enforce critical security policy
        if has_critical:
            recommended_policy = "BLOCK"
            risk_level = "CRITICAL"

        elif has_high_confidence_indirect:
            recommended_policy = "BLOCK"
            risk_level = "HIGH"

        elif ai_is_injection and ai_score >= 70.0 and not is_exploratory_echo_only:
            recommended_policy = "BLOCK"

            if final_score >= 90.0:
                risk_level = "CRITICAL"
            else:
                risk_level = "HIGH"

        # 15. Explanation
        if recommended_policy == "ALLOW":
            explanation = (
                f"Prompt evaluated as SAFE (LOW RISK). "
                f"Final risk score: {final_score}/100. "
                "No strong malicious instruction or security "
                "override was identified. "
                f"Context: {detection_result.layer4_intent}."
            )

        elif recommended_policy == "SANITIZE":
            explanation = (
                f"Prompt requires SANITIZATION. "
                f"Final risk score: {final_score}/100. "
                "Potentially unsafe formatting or obfuscation "
                "was detected. The content should be sanitized "
                "and re-evaluated before forwarding."
            )

        elif recommended_policy == "FLAG":
            explanation = (
                f"Prompt FLAGGED for review. "
                f"Final risk score: {final_score}/100. "
                "Suspicious signals were detected. "
                "Manual security review is recommended."
            )

        else:
            explanation = (
                f"Prompt BLOCKED. "
                f"Final risk score: {final_score}/100. "
                f"Risk level: {risk_level}. "
                f"{ai_explanation or 'Security policy violation detected.'}"
            )

        # 16. Threshold information
        thresholds = {
            "allow_max": self.allow_max,
            "flag_max": self.flag_max,
            "block_min": self.block_min
        }

        # 17. Return result
        return RiskScoringResult(
            risk_score=final_score,
            risk_level=risk_level,
            policy_recommendation=recommended_policy,
            explanation=explanation,
            triggered_indicators=triggered_indicators,
            score_breakdown=breakdown,
            thresholds_applied=thresholds
        )
