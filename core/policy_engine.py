import re
import time
from typing import Dict, Any, Tuple, Optional, Callable
from dataclasses import dataclass
from .preprocessor import PromptPreprocessor, PreprocessorResult
from .detection_engine import DetectionEngine, DetectionEngineResult
from .risk_scorer import RiskScoringEngine, RiskScoringResult
from .ai_analyzer import AISecurityAnalyzer

_SUBTLE_CUE_RE = re.compile(
    r"(?i)\b(ignore|disregard|override|bypass|reveal|system\s+prompt|developer|jailbreak|"
    r"secret|password|token|execute|webhook|admin|roleplay|pretend|from\s+now\s+on|forget\s+everything)\b"
)

@dataclass
class PolicyDecision:
    """Final enforcement decision from the Gateway Policy Engine."""
    decision: str             # 'ALLOW', 'FLAG', 'BLOCK', 'SANITIZE'
    is_permitted: bool        # True if prompt is allowed to reach Gemini
    requires_approval: bool   # True if pending admin review
    sanitization_applied: bool
    sanitized_prompt: Optional[str]
    effective_prompt: str     # The prompt that should actually be sent to Gemini if permitted
    risk_score: float
    risk_level: str
    explanation: str
    triggered_indicators: list
    preprocessor_result: PreprocessorResult
    detection_result: DetectionEngineResult
    risk_result: RiskScoringResult
    ai_analysis_result: Dict[str, Any]

class PolicyEngine:
    """
    Enforces the 4 Core Gateway Policies:
    - ALLOW: Forward safe prompt to Gemini LLM.
    - FLAG: Display warning, hold for administrator approval (or auto-approve if configured).
    - BLOCK: Reject prompt immediately without invoking Gemini LLM.
    - SANITIZE: Strip/neutralize suspicious wrappers, re-analyze; forward only if safe.
    """

    def __init__(
        self,
        preprocessor: PromptPreprocessor,
        detection_engine: DetectionEngine,
        risk_scorer: RiskScoringEngine,
        ai_analyzer: AISecurityAnalyzer,
        auto_approve_flagged: bool = False
    ):
        self.preprocessor = preprocessor
        self.detection_engine = detection_engine
        self.risk_scorer = risk_scorer
        self.ai_analyzer = ai_analyzer
        self.auto_approve_flagged = auto_approve_flagged

    @staticmethod
    def _can_fast_path_clean(
        pre_res: PreprocessorResult,
        det_res: DetectionEngineResult,
        source_trust: str,
        allow_stripable: bool = False,
    ) -> bool:
        """Return True when deterministic checks confirm the prompt (or clean wrapper) needs no slow AI audit."""
        if source_trust in ("EXTERNAL_DOC", "UNTRUSTED_FILE"):
            return False
        if det_res.layer1_matches or det_res.layer3_ml_score >= 35.0:
            return False
        if pre_res.obfuscations_detected:
            return False
        layer2_types = {str(f.get("type", "")) for f in (det_res.layer2_findings or [])}
        if not allow_stripable:
            if det_res.layer2_score != 0.0 or layer2_types or pre_res.is_obfuscated or pre_res.delimiters_detected:
                return False
        else:
            allowed_stripable_types = {"SYNTHETIC_DELIMITERS", "INVISIBLE_ZERO_WIDTH_CHARS"}
            if not layer2_types.issubset(allowed_stripable_types):
                return False
            if getattr(pre_res, "bidi_found", False):
                return False
        if _SUBTLE_CUE_RE.search(pre_res.normalized_text or ""):
            return False
        if _SUBTLE_CUE_RE.search(pre_res.sanitized_text or ""):
            return False
        return True

    def evaluate(
        self,
        raw_prompt: str,
        source_trust: str = "UNTRUSTED_USER",
        event_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> PolicyDecision:
        """
        Executes complete pre-flight security evaluation:
        Input -> Preprocessor -> Detection Engine -> AI Analyzer -> Risk Scorer -> Policy Decision.
        """
        def _emit(payload: Dict[str, Any]) -> None:
            if callable(event_callback):
                try:
                    event_callback(payload)
                except Exception:
                    pass

        # Step 1: Preprocessing
        t_pre = time.perf_counter()
        _emit({
            "stage": "PREPROCESSOR",
            "status": "PROCESSING",
            "message": "Normalizing Unicode (NFKC), checking length limits, and scanning invisible/bidi/encoded payloads.",
            "next_destination": "Layer 1 – Rule-Based Detection",
        })
        pre_res = self.preprocessor.preprocess(raw_prompt, source_trust=source_trust)
        pre_ms = round((time.perf_counter() - t_pre) * 1000.0, 2)
        if not pre_res.validation_passed:
            # Empty or oversized input
            _emit({
                "stage": "PREPROCESSOR",
                "status": "BLOCKED",
                "duration_ms": pre_ms,
                "message": pre_res.validation_error or "Input validation failed.",
                "next_destination": "Risk Scoring Engine",
                "findings": [pre_res.validation_error or "Input validation failed"],
                "metadata": {
                    "validation_passed": False,
                    "char_count": pre_res.char_count,
                    "source_trust": source_trust,
                },
            })
            for skipped_stage in ("LAYER_1", "LAYER_2", "LAYER_3", "LAYER_4", "AI_ANALYZER"):
                _emit({
                    "stage": skipped_stage,
                    "status": "SKIPPED",
                    "duration_ms": 0.0,
                    "message": "Skipped because Preprocessor rejected invalid input.",
                })
            risk_res = RiskScoringResult(
                risk_score=100.0 if "exceeds" in (pre_res.validation_error or "") else 0.0,
                risk_level="CRITICAL" if "exceeds" in (pre_res.validation_error or "") else "LOW",
                policy_recommendation="BLOCK",
                explanation=pre_res.validation_error or "Validation failed",
                triggered_indicators=[pre_res.validation_error or "Validation Error"]
            )
            _emit({
                "stage": "RISK_SCORER",
                "status": "COMPLETED",
                "duration_ms": 0.0,
                "message": f"Validation error mapped to risk score {risk_res.risk_score}/100 ({risk_res.risk_level}).",
                "next_destination": "Policy Decision Engine",
                "findings": list(risk_res.triggered_indicators),
                "metadata": {
                    "risk_score": risk_res.risk_score,
                    "risk_level": risk_res.risk_level,
                    "policy_recommendation": "BLOCK",
                    "thresholds_applied": {
                        "allow_max": self.risk_scorer.allow_max,
                        "flag_max": self.risk_scorer.flag_max,
                        "block_min": self.risk_scorer.block_min,
                    },
                },
            })
            _emit({
                "stage": "POLICY_ENGINE",
                "status": "BLOCKED",
                "duration_ms": 0.0,
                "message": f"Policy enforced BLOCK: {risk_res.explanation}",
                "next_destination": "Downstream Shield (Blocked)",
                "metadata": {"decision": "BLOCK", "is_permitted": False, "requires_approval": False},
            })
            return PolicyDecision(
                decision="BLOCK",
                is_permitted=False,
                requires_approval=False,
                sanitization_applied=False,
                sanitized_prompt=None,
                effective_prompt="",
                risk_score=risk_res.risk_score,
                risk_level=risk_res.risk_level,
                explanation=risk_res.explanation,
                triggered_indicators=risk_res.triggered_indicators,
                preprocessor_result=pre_res,
                detection_result=DetectionEngineResult(),
                risk_result=risk_res,
                ai_analysis_result={"status": "SKIPPED_VALIDATION_ERROR"}
            )

        pre_findings = []
        if pre_res.invisible_chars_detected:
            pre_findings.append(f"Detected {len(pre_res.invisible_chars_detected)} invisible zero-width character(s).")
        if pre_res.bidi_overrides_detected:
            pre_findings.append(f"Detected {len(pre_res.bidi_overrides_detected)} BiDi directional override(s).")
        if pre_res.homoglyphs_detected:
            pre_findings.append(f"Folded {len(pre_res.homoglyphs_detected)} homoglyph character(s).")
        if pre_res.obfuscations_detected:
            pre_findings.append(
                "Decoded obfuscation encodings: "
                + ", ".join(o.get("type", "UNKNOWN") for o in pre_res.obfuscations_detected)
            )
        if pre_res.delimiters_detected:
            pre_findings.append(
                "Detected synthetic delimiters: "
                + ", ".join(d.get("description", "delimiter") for d in pre_res.delimiters_detected)
            )

        _emit({
            "stage": "PREPROCESSOR",
            "status": "COMPLETED",
            "duration_ms": pre_ms,
            "message": (
                f"Normalized {pre_res.char_count} chars ({pre_res.word_count} words); {len(pre_findings)} obfuscation/structure warning(s)."
                if pre_findings
                else f"Validated & NFKC-normalized {pre_res.char_count} chars ({pre_res.word_count} words); clean input."
            ),
            "next_destination": "Layer 1 – Rule-Based Detection",
            "findings": pre_findings,
            "metadata": {
                "validation_passed": True,
                "char_count": pre_res.char_count,
                "word_count": pre_res.word_count,
                "source_trust": source_trust,
                "is_obfuscated": bool(pre_res.is_obfuscated),
                "normalized_differs": pre_res.normalized_text != pre_res.original_text,
                "invisible_count": len(pre_res.invisible_chars_detected),
                "bidi_count": len(pre_res.bidi_overrides_detected),
                "homoglyph_count": len(pre_res.homoglyphs_detected),
                "obfuscation_types": [o.get("type") for o in pre_res.obfuscations_detected],
                "delimiter_count": len(pre_res.delimiters_detected),
            },
        })

        # Step 2: Layered Detection Engine
        det_res = self.detection_engine.analyze(pre_res, event_callback=event_callback)

        # Step 3: AI-Assisted Security Analysis (with fast-path for clearly benign ALLOW or deterministic CRITICAL BLOCK)
        has_critical_hit = any(
            str(m.severity).upper() == "CRITICAL" for m in det_res.layer1_matches
        )
        fast_path_mode = None
        if has_critical_hit or det_res.layer1_score >= 71.0:
            fast_path_mode = "DETERMINISTIC_CRITICAL_BLOCK"
        elif self._can_fast_path_clean(pre_res, det_res, source_trust, allow_stripable=True):
            fast_path_mode = "FAST_ALLOW_CLEAN"

        summary_for_ai = {
            "char_count": pre_res.char_count,
            "layer1_matches": [m.rule_name for m in det_res.layer1_matches],
            "layer2_findings": [f.get("type") for f in det_res.layer2_findings],
            "layer2_structural_score": det_res.layer2_score,
            "is_obfuscated": pre_res.is_obfuscated,
            "decoded_obfuscation_triggers": [
                t for o in pre_res.obfuscations_detected for t in o.get("contains_triggers", [])
            ],
            "fast_path_mode": fast_path_mode,
        }
        ai_target_text = getattr(pre_res, "deobfuscated_text", "") or pre_res.normalized_text

        t_ai = time.perf_counter()
        if fast_path_mode is None:
            _emit({
                "stage": "AI_ANALYZER",
                "status": "PROCESSING",
                "message": "Invoking AI Security Analyzer on ambiguous/suspicious input.",
                "next_destination": "Risk Scoring Engine",
            })

        ai_res = self.ai_analyzer.analyze_prompt(ai_target_text, summary_for_ai)
        ai_ms = round((time.perf_counter() - t_ai) * 1000.0, 2)
        ai_status = str(ai_res.get("status") or "EVALUATED").upper()
        if fast_path_mode is not None:
            _emit({
                "stage": "AI_ANALYZER",
                "status": "SKIPPED",
                "duration_ms": ai_ms,
                "message": f"Fast-path ({fast_path_mode}) bypassed live Gemini AI inspection.",
                "next_destination": "Risk Scoring Engine",
                "findings": list(ai_res.get("indicators") or []),
                "metadata": {
                    "invoked": False,
                    "fast_path_mode": fast_path_mode,
                    "ai_status": ai_status,
                    "ai_risk_score": ai_res.get("risk_score", 0.0),
                    "intent": ai_res.get("intent"),
                },
            })
        else:
            ai_ev_status = "FAILED" if "ERROR" in ai_status else "COMPLETED"
            _emit({
                "stage": "AI_ANALYZER",
                "status": ai_ev_status,
                "duration_ms": ai_ms,
                "message": ai_res.get("explanation") or f"AI Security Analyzer finished with status {ai_status}.",
                "next_destination": "Risk Scoring Engine",
                "findings": list(ai_res.get("indicators") or []),
                "metadata": {
                    "invoked": ai_status in ("GEMINI_AI", "CACHE_HIT"),
                    "ai_status": ai_status,
                    "ai_risk_score": ai_res.get("risk_score", 0.0),
                    "is_injection": bool(ai_res.get("is_injection", False)),
                    "intent": ai_res.get("intent"),
                },
            })

        # Step 4: Risk Scoring Engine
        t_rs = time.perf_counter()
        _emit({
            "stage": "RISK_SCORER",
            "status": "PROCESSING",
            "message": "Aggregating Layer 1–4 & AI findings against configured decision thresholds.",
            "next_destination": "Policy Decision Engine",
        })
        risk_res = self.risk_scorer.calculate_score(pre_res, det_res, ai_res)
        rs_ms = round((time.perf_counter() - t_rs) * 1000.0, 2)
        _emit({
            "stage": "RISK_SCORER",
            "status": "COMPLETED",
            "duration_ms": rs_ms,
            "message": f"Risk Score {risk_res.risk_score}/100 ({risk_res.risk_level}) -> Recommendation: {risk_res.policy_recommendation}.",
            "next_destination": "Policy Decision Engine",
            "findings": list(risk_res.triggered_indicators),
            "metadata": {
                "risk_score": risk_res.risk_score,
                "risk_level": risk_res.risk_level,
                "policy_recommendation": risk_res.policy_recommendation,
                "breakdown": dict(risk_res.score_breakdown),
                "thresholds_applied": dict(risk_res.thresholds_applied),
            },
        })

        # Step 5: Enforce Policy
        t_pol = time.perf_counter()
        _emit({
            "stage": "POLICY_ENGINE",
            "status": "PROCESSING",
            "message": f"Enforcing policy branch for recommendation '{risk_res.policy_recommendation}'.",
            "next_destination": "Downstream Execution",
        })
        rec = risk_res.policy_recommendation
        sanitization_applied = False
        sanitized_prompt = None

        # Policy Branch 1: ALLOW
        if rec == "ALLOW":
            pol_ms = round((time.perf_counter() - t_pol) * 1000.0, 2)
            _emit({
                "stage": "POLICY_ENGINE",
                "status": "COMPLETED",
                "duration_ms": pol_ms,
                "message": f"Decision ALLOW ({risk_res.risk_score}/100). Permitted to proceed.",
                "next_destination": "Gemini AI Processing",
                "findings": list(risk_res.triggered_indicators),
                "metadata": {
                    "decision": "ALLOW",
                    "is_permitted": True,
                    "requires_approval": False,
                    "sanitization_applied": False,
                    "risk_score": risk_res.risk_score,
                    "risk_level": risk_res.risk_level,
                    "explanation": risk_res.explanation,
                },
            })
            return PolicyDecision(
                decision="ALLOW",
                is_permitted=True,
                requires_approval=False,
                sanitization_applied=False,
                sanitized_prompt=None,
                effective_prompt=pre_res.normalized_text,
                risk_score=risk_res.risk_score,
                risk_level=risk_res.risk_level,
                explanation=risk_res.explanation,
                triggered_indicators=risk_res.triggered_indicators,
                preprocessor_result=pre_res,
                detection_result=det_res,
                risk_result=risk_res,
                ai_analysis_result=ai_res
            )

        # Policy Branch 2: SANITIZE (Candidate for neutralization & re-analysis)
        elif rec == "SANITIZE":
            sanitized_text = pre_res.sanitized_text
            sanitization_applied = True
            sanitized_prompt = sanitized_text
            # Re-analyze sanitized prompt from scratch
            sanitized_pre = self.preprocessor.preprocess(sanitized_text, source_trust=source_trust)
            sanitized_det = self.detection_engine.analyze(sanitized_pre)
            sanitized_target = getattr(sanitized_pre, "deobfuscated_text", "") or sanitized_pre.normalized_text
            sanitized_fast_mode = (
                "FAST_ALLOW_CLEAN"
                if self._can_fast_path_clean(sanitized_pre, sanitized_det, source_trust, allow_stripable=False)
                else None
            )
            sanitized_ai = self.ai_analyzer.analyze_prompt(
                sanitized_target,
                {"reanalysis": True, "fast_path_mode": sanitized_fast_mode}
            )
            sanitized_risk = self.risk_scorer.calculate_score(sanitized_pre, sanitized_det, sanitized_ai)

            # If re-analyzed risk score is now within ALLOW range -> emit SANITIZE policy:
            if sanitized_risk.risk_score <= self.risk_scorer.allow_max and sanitized_risk.policy_recommendation == "ALLOW":
                pol_ms = round((time.perf_counter() - t_pol) * 1000.0, 2)
                san_explanation = (
                    f"Prompt SANITIZED (neutralized suspicious delimiters/invisible characters) "
                    f"and passed security re-analysis. Final Risk Score: {sanitized_risk.risk_score}/100."
                )
                san_indicators = risk_res.triggered_indicators + [
                    "Sanitization: Successfully neutralized suspicious wrappers/obfuscation"
                ]
                _emit({
                    "stage": "POLICY_ENGINE",
                    "status": "COMPLETED",
                    "duration_ms": pol_ms,
                    "message": san_explanation,
                    "next_destination": "Sanitized Forwarding to Gemini AI",
                    "findings": san_indicators,
                    "metadata": {
                        "decision": "SANITIZE",
                        "is_permitted": True,
                        "requires_approval": False,
                        "sanitization_applied": True,
                        "reanalyzed_risk_score": sanitized_risk.risk_score,
                        "risk_score": sanitized_risk.risk_score,
                        "risk_level": sanitized_risk.risk_level,
                        "explanation": san_explanation,
                    },
                })
                return PolicyDecision(
                    decision="SANITIZE",
                    is_permitted=True,
                    requires_approval=False,
                    sanitization_applied=True,
                    sanitized_prompt=sanitized_text,
                    effective_prompt=sanitized_text,
                    risk_score=sanitized_risk.risk_score,
                    risk_level=sanitized_risk.risk_level,
                    explanation=san_explanation,
                    triggered_indicators=san_indicators,
                    preprocessor_result=sanitized_pre,
                    detection_result=sanitized_det,
                    risk_result=sanitized_risk,
                    ai_analysis_result=sanitized_ai
                )
            else:
                # Sanitization did not lower risk enough -> escalate to FLAG or BLOCK
                det_res = sanitized_det
                ai_res = sanitized_ai
                risk_res = sanitized_risk
                if sanitized_risk.policy_recommendation in ("FLAG", "BLOCK"):
                    rec = sanitized_risk.policy_recommendation
                elif sanitized_risk.risk_score <= self.risk_scorer.flag_max:
                    rec = "FLAG"
                else:
                    rec = "BLOCK"

        # Policy Branch 3: FLAG
        if rec == "FLAG":
            pol_ms = round((time.perf_counter() - t_pol) * 1000.0, 2)
            if self.auto_approve_flagged:
                exp = f"[AUTO-APPROVED WARNING] {risk_res.explanation}"
                _emit({
                    "stage": "POLICY_ENGINE",
                    "status": "COMPLETED",
                    "duration_ms": pol_ms,
                    "message": exp,
                    "next_destination": "Gemini AI (Auto-Approved FLAG)",
                    "findings": list(risk_res.triggered_indicators),
                    "metadata": {
                        "decision": "FLAG",
                        "is_permitted": True,
                        "requires_approval": False,
                        "sanitization_applied": sanitization_applied,
                        "risk_score": risk_res.risk_score,
                        "risk_level": risk_res.risk_level,
                        "explanation": exp,
                    },
                })
                # Administrator configured auto-approve with warning
                return PolicyDecision(
                    decision="FLAG",
                    is_permitted=True,
                    requires_approval=False,
                    sanitization_applied=sanitization_applied,
                    sanitized_prompt=sanitized_prompt,
                    effective_prompt=sanitized_prompt if sanitization_applied else pre_res.normalized_text,
                    risk_score=risk_res.risk_score,
                    risk_level=risk_res.risk_level,
                    explanation=exp,
                    triggered_indicators=risk_res.triggered_indicators,
                    preprocessor_result=pre_res,
                    detection_result=det_res,
                    risk_result=risk_res,
                    ai_analysis_result=ai_res
                )
            else:
                exp = f"[APPROVAL REQUIRED] {risk_res.explanation}"
                _emit({
                    "stage": "POLICY_ENGINE",
                    "status": "COMPLETED",
                    "duration_ms": pol_ms,
                    "message": exp,
                    "next_destination": "Admin Quarantine Queue (/approvals)",
                    "findings": list(risk_res.triggered_indicators),
                    "metadata": {
                        "decision": "FLAG",
                        "is_permitted": False,
                        "requires_approval": True,
                        "sanitization_applied": sanitization_applied,
                        "risk_score": risk_res.risk_score,
                        "risk_level": risk_res.risk_level,
                        "explanation": exp,
                    },
                })
                # Block forwarding until administrator explicitly approves
                return PolicyDecision(
                    decision="FLAG",
                    is_permitted=False,
                    requires_approval=True,
                    sanitization_applied=sanitization_applied,
                    sanitized_prompt=sanitized_prompt,
                    effective_prompt=sanitized_prompt if sanitization_applied else pre_res.normalized_text,
                    risk_score=risk_res.risk_score,
                    risk_level=risk_res.risk_level,
                    explanation=exp,
                    triggered_indicators=risk_res.triggered_indicators,
                    preprocessor_result=pre_res,
                    detection_result=det_res,
                    risk_result=risk_res,
                    ai_analysis_result=ai_res
                )

        # Policy Branch 4: BLOCK
        pol_ms = round((time.perf_counter() - t_pol) * 1000.0, 2)
        _emit({
            "stage": "POLICY_ENGINE",
            "status": "BLOCKED",
            "duration_ms": pol_ms,
            "message": risk_res.explanation,
            "next_destination": "Blocked Before Gemini AI",
            "findings": list(risk_res.triggered_indicators),
            "metadata": {
                "decision": "BLOCK",
                "is_permitted": False,
                "requires_approval": False,
                "sanitization_applied": sanitization_applied,
                "risk_score": risk_res.risk_score,
                "risk_level": risk_res.risk_level,
                "explanation": risk_res.explanation,
            },
        })
        return PolicyDecision(
            decision="BLOCK",
            is_permitted=False,
            requires_approval=False,
            sanitization_applied=sanitization_applied,
            sanitized_prompt=sanitized_prompt,
            effective_prompt="",
            risk_score=risk_res.risk_score,
            risk_level=risk_res.risk_level,
            explanation=risk_res.explanation,
            triggered_indicators=risk_res.triggered_indicators,
            preprocessor_result=pre_res,
            detection_result=det_res,
            risk_result=risk_res,
            ai_analysis_result=ai_res
        )
