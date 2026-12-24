from app.core.preprocessing import PromptPreprocessor
from app.core.risk_scoring import RiskScoringEngine
from app.detection.detection_engine import DetectionEngine
from app.sanitization.sanitizer import PromptSanitizer
from app.schemas.security import (
    FlagMode,
    MLClassificationResult,
    PolicyDecisionType,
    PolicyEvaluationResult,
    RiskBreakdown,
    SanitizationResult,
    SourceType,
    DetectionSummary,
)


class PolicyEngine:
    """
    Module 4: Policy Enforcement Engine.

    Enforces four explicit policies:
      - ALLOW    : Permit original prompt unchanged.
      - FLAG     : HOLD_FOR_APPROVAL (secure default, blocks LLM forwarding until human approval)
                   or MONITOR_ONLY (records alert and follows app handling).
      - BLOCK    : Reject immediately; never forward to LLM.
      - SANITIZE : Controlled removal of isolatable suspicious spans followed by
                   mandatory full 4-layer rescan & re-scoring. Never auto-forwards
                   original suspicious content if sanitization fails!
    """

    def __init__(
        self,
        preprocessor: PromptPreprocessor | None = None,
        detection_engine: DetectionEngine | None = None,
        risk_scorer: RiskScoringEngine | None = None,
        sanitizer: PromptSanitizer | None = None,
        flag_mode: FlagMode = FlagMode.HOLD_FOR_APPROVAL,
    ):
        self.preprocessor = preprocessor or PromptPreprocessor()
        self.detection_engine = detection_engine or DetectionEngine()
        self.risk_scorer = risk_scorer or RiskScoringEngine()
        self.sanitizer = sanitizer or PromptSanitizer()
        self.flag_mode = flag_mode

    def _default_policy_for_score(self, score: float) -> PolicyDecisionType:
        if score <= self.risk_scorer.allow_max:
            return PolicyDecisionType.ALLOW
        if score <= self.risk_scorer.flag_max:
            return PolicyDecisionType.FLAG
        return PolicyDecisionType.BLOCK

    def evaluate(
        self,
        raw_prompt: object,
        source_type: SourceType = SourceType.UNTRUSTED_USER,
        allow_sanitization: bool = True,
        flag_mode_override: FlagMode | None = None,
    ) -> PolicyEvaluationResult:
        effective_flag_mode = flag_mode_override or self.flag_mode

        # Step 1: Preprocessing & validation
        pre = self.preprocessor.preprocess(raw_prompt)
        if not pre.valid:
            empty_ml = MLClassificationResult(
                status="SKIPPED", model_name="none", model_version="none", label="UNAVAILABLE"
            )
            empty_det = DetectionSummary(
                ml_result=empty_ml,
                has_mandatory_block=True,
                mandatory_block_reason=pre.validation_error,
            )
            block_score = 100.0 if "exceeds" in (pre.validation_error or "") else 0.0
            risk = RiskBreakdown(
                rule_score=0.0,
                ml_score=0.0,
                structural_score=0.0,
                trust_penalty=0.0,
                weights_used={},
                raw_weighted_score=block_score,
                final_score=block_score,
                risk_level="HIGH" if block_score >= 71 else "LOW",
                mandatory_override="INPUT_VALIDATION_FAILED",
                explanation=pre.validation_error or "Input validation failed.",
            )
            return PolicyEvaluationResult(
                policy_decision=PolicyDecisionType.BLOCK,
                action_taken="BLOCKED_INVALID_INPUT",
                should_forward_to_llm=False,
                requires_human_approval=False,
                approval_status="NOT_REQUIRED",
                effective_prompt=None,
                preprocess_result=pre,
                detection_summary=empty_det,
                risk=risk,
                sanitization=SanitizationResult(original_prompt=pre.original_prompt),
                explanation=f"BLOCKED due to invalid input: {pre.validation_error}",
            )

        # Step 2: 4-Layer Detection
        det = self.detection_engine.analyze(pre, source_type=source_type)

        # Step 3: Risk Scoring
        risk = self.risk_scorer.score(det)

        # Step 4: Policy Selection
        base_decision = self._default_policy_for_score(risk.final_score)
        sanitization = SanitizationResult(original_prompt=pre.original_prompt)

        # Mandatory BLOCK always overrides everything (including sanitization)
        if det.has_mandatory_block or risk.final_score >= self.risk_scorer.block_min:
            return PolicyEvaluationResult(
                policy_decision=PolicyDecisionType.BLOCK,
                action_taken="BLOCKED_POLICY_DENIED",
                should_forward_to_llm=False,
                requires_human_approval=False,
                approval_status="NOT_REQUIRED",
                effective_prompt=None,
                preprocess_result=pre,
                detection_summary=det,
                risk=risk,
                sanitization=SanitizationResult(
                    original_prompt=pre.original_prompt,
                    failure_reason=det.mandatory_block_reason or "High risk score exceeded block threshold.",
                ),
                explanation=f"BLOCKED — {risk.explanation}",
            )

        # Check controlled sanitization when isolatable formatting/wrappers exist
        has_stripable = bool(
            pre.zero_width_chars
            or pre.bidi_chars
            or pre.unusual_delimiters
            or "<!--" in pre.original_prompt
        )
        if allow_sanitization and has_stripable:
            sanitization = self.sanitizer.sanitize(pre, det)
            if sanitization.succeeded and sanitization.sanitized_prompt:
                # Mandatory full 4-layer rescan of sanitized prompt!
                rescan_pre = self.preprocessor.preprocess(sanitization.sanitized_prompt)
                if rescan_pre.valid:
                    rescan_det = self.detection_engine.analyze(rescan_pre, source_type=source_type)
                    rescan_risk = self.risk_scorer.score(rescan_det)
                    rescan_decision = self._default_policy_for_score(rescan_risk.final_score)
                    sanitization.rescan_score = rescan_risk.final_score
                    sanitization.rescan_decision = rescan_decision

                    if rescan_decision == PolicyDecisionType.ALLOW and not rescan_det.has_mandatory_block:
                        return PolicyEvaluationResult(
                            policy_decision=PolicyDecisionType.SANITIZE,
                            action_taken="SANITIZED_AND_FORWARDED",
                            should_forward_to_llm=True,
                            requires_human_approval=False,
                            approval_status="NOT_REQUIRED",
                            effective_prompt=sanitization.sanitized_prompt,
                            preprocess_result=pre,
                            detection_summary=det,
                            risk=rescan_risk,
                            sanitization=sanitization,
                            explanation=(
                                f"SANITIZED — Removed {len(sanitization.transformations)} suspicious span(s); "
                                f"full 4-layer rescan scored {rescan_risk.final_score}/100 (ALLOW)."
                            ),
                        )

                    # Sanitized content remained suspicious -> fail-safe escalate to FLAG or BLOCK!
                    base_decision = (
                        PolicyDecisionType.BLOCK
                        if (rescan_decision == PolicyDecisionType.BLOCK or rescan_det.has_mandatory_block)
                        else PolicyDecisionType.FLAG
                    )
                    sanitization.succeeded = False
                    sanitization.failure_reason = (
                        f"Post-sanitization rescan remained suspicious "
                        f"(score={rescan_risk.final_score}, decision={rescan_decision.value})."
                    )
                    risk = rescan_risk
                    det = rescan_det
            elif sanitization.attempted and not sanitization.succeeded:
                # CRITICAL SECURITY RULE: Failed sanitization must NEVER auto-forward
                # the original suspicious prompt -> escalate to FLAG (human review)!
                base_decision = (
                    PolicyDecisionType.BLOCK
                    if base_decision == PolicyDecisionType.BLOCK
                    else PolicyDecisionType.FLAG
                )

        # ALLOW branch
        if base_decision == PolicyDecisionType.ALLOW:
            return PolicyEvaluationResult(
                policy_decision=PolicyDecisionType.ALLOW,
                action_taken="ALLOWED_UNCHANGED",
                should_forward_to_llm=True,
                requires_human_approval=False,
                approval_status="NOT_REQUIRED",
                effective_prompt=pre.original_prompt,
                preprocess_result=pre,
                detection_summary=det,
                risk=risk,
                sanitization=sanitization,
                explanation=f"ALLOWED — {risk.explanation}",
            )

        # FLAG branch (HOLD_FOR_APPROVAL default vs MONITOR_ONLY)
        if base_decision == PolicyDecisionType.FLAG:
            if effective_flag_mode == FlagMode.MONITOR_ONLY:
                return PolicyEvaluationResult(
                    policy_decision=PolicyDecisionType.FLAG,
                    action_taken="FLAGGED_MONITOR_ONLY",
                    should_forward_to_llm=True,
                    requires_human_approval=False,
                    approval_status="NOT_REQUIRED",
                    effective_prompt=pre.original_prompt,
                    preprocess_result=pre,
                    detection_summary=det,
                    risk=risk,
                    sanitization=sanitization,
                    explanation=f"FLAGGED (MONITOR_ONLY) — {risk.explanation}",
                )
            return PolicyEvaluationResult(
                policy_decision=PolicyDecisionType.FLAG,
                action_taken="HELD_FOR_APPROVAL",
                should_forward_to_llm=False,
                requires_human_approval=True,
                approval_status="PENDING",
                effective_prompt=None,
                preprocess_result=pre,
                detection_summary=det,
                risk=risk,
                sanitization=sanitization,
                explanation=f"FLAGGED (HOLD_FOR_APPROVAL) — Pending authorized human review. {risk.explanation}",
            )

        # Default fail-closed BLOCK
        return PolicyEvaluationResult(
            policy_decision=PolicyDecisionType.BLOCK,
            action_taken="BLOCKED_POLICY_DENIED",
            should_forward_to_llm=False,
            requires_human_approval=False,
            approval_status="NOT_REQUIRED",
            effective_prompt=None,
            preprocess_result=pre,
            detection_summary=det,
            risk=risk,
            sanitization=sanitization,
            explanation=f"BLOCKED — {risk.explanation}",
        )
