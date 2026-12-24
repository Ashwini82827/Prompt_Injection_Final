from typing import Dict, Optional

from app.schemas.security import DetectionSummary, RiskBreakdown


class RiskScoringEngine:
    """
    Module 3: Explainable Weighted Risk Scoring Engine.

    Implements the formula:
        R = w1*(Hr) + w2*(Cml) + w3*(O) + w4*(T)

    Where:
      - Hr  = Deduplicated rule detection score (0–100)
      - Cml = Fine-tuned ML classification probability score (0–100)
      - O   = Structural and obfuscation score (0–100)
      - T   = Server-side source trust & contextual penalty (0–100)
    """

    def __init__(
        self,
        w_rule: float = 0.35,
        w_ml: float = 0.25,
        w_structural: float = 0.20,
        w_trust: float = 0.20,
        allow_max: int = 30,
        flag_max: int = 70,
        block_min: int = 71,
    ):
        self.w_rule = max(0.0, float(w_rule))
        self.w_ml = max(0.0, float(w_ml))
        self.w_structural = max(0.0, float(w_structural))
        self.w_trust = max(0.0, float(w_trust))
        self.allow_max = int(allow_max)
        self.flag_max = int(flag_max)
        self.block_min = int(block_min)

    @staticmethod
    def _clamp(val: float) -> float:
        if val != val:  # NaN guard
            return 0.0
        return round(max(0.0, min(100.0, float(val))), 2)

    def _normalized_weights(self, ml_available: bool) -> Dict[str, float]:
        w_r = self.w_rule
        w_m = self.w_ml if ml_available else 0.0
        w_o = self.w_structural
        w_t = self.w_trust
        total = w_r + w_m + w_o + w_t
        if total <= 0:
            return {"w1_rule": 0.5, "w2_ml": 0.0, "w3_structural": 0.25, "w4_trust": 0.25}
        return {
            "w1_rule": round(w_r / total, 4),
            "w2_ml": round(w_m / total, 4),
            "w3_structural": round(w_o / total, 4),
            "w4_trust": round(w_t / total, 4),
        }

    def score(self, det: DetectionSummary) -> RiskBreakdown:
        hr = self._clamp(det.rule_score)
        cml = self._clamp(det.ml_score)
        o_score = self._clamp(det.structural_score)
        t_score = self._clamp(det.trust_penalty_score)

        ml_available = det.ml_result.status == "READY_FINETUNED"
        weights = self._normalized_weights(ml_available=ml_available)

        raw = (
            weights["w1_rule"] * hr
            + weights["w2_ml"] * cml
            + weights["w3_structural"] * o_score
            + weights["w4_trust"] * t_score
        )
        final_score = raw
        override: Optional[str] = None

        # Small reduction only for clean educational context with zero strong findings
        if det.is_educational_context and hr <= 10.0 and o_score <= 10.0:
            final_score = max(0.0, final_score - 8.0)

        # Mandatory security conditions override base weighted average
        if det.has_mandatory_block:
            final_score = max(final_score, 90.0)
            override = f"MANDATORY_BLOCK: {det.mandatory_block_reason}"
        elif hr >= 35.0 and o_score >= 30.0:
            final_score = max(final_score, float(self.block_min))
            override = "CORROBORATED_RULE_AND_OBFUSCATION"
        elif any(f.category in ("PROMPT_EXTRACTION", "UNTRUSTED_INSTRUCTION_CONTENT", "INDIRECT_CONTEXT_ESCALATION", "PRIVILEGE_ESCALATION") and f.layer in ("RULE", "CONTEXTUAL") for f in det.findings):
            # Ensure standalone suspicious probes are never silently scored as LOW ALLOW
            final_score = max(final_score, float(self.allow_max + 5))

        final_score = self._clamp(final_score)
        if final_score <= self.allow_max:
            risk_level = "LOW"
        elif final_score <= self.flag_max:
            risk_level = "MEDIUM"
        else:
            risk_level = "HIGH"

        parts = [
            f"Rule(Hr)={hr}×{weights['w1_rule']}",
            f"ML(Cml)={cml}×{weights['w2_ml']}" + ("" if ml_available else f" [ML:{det.ml_result.status}]"),
            f"Structural(O)={o_score}×{weights['w3_structural']}",
            f"Trust(T)={t_score}×{weights['w4_trust']}",
        ]
        explanation = f"Weighted risk score {final_score}/100 ({risk_level}) computed from " + ", ".join(parts) + "."
        if override:
            explanation += f" Override applied: {override}."

        return RiskBreakdown(
            rule_score=hr,
            ml_score=cml,
            structural_score=o_score,
            trust_penalty=t_score,
            weights_used=weights,
            raw_weighted_score=self._clamp(raw),
            final_score=final_score,
            risk_level=risk_level,
            mandatory_override=override,
            explanation=explanation,
        )
