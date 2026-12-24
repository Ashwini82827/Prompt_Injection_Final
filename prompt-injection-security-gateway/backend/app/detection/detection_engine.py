from typing import List

from app.detection.contextual_detector import ContextualDetector
from app.detection.ml_detector import MLPromptInjectionClassifier, ml_classifier_service
from app.detection.rule_detector import RuleDetector
from app.detection.structural_detector import StructuralDetector
from app.schemas.security import DetectionFindingItem, DetectionSummary, PreprocessResult, SourceType


class DetectionEngine:
    """
    Module 2: Unified 4-Layer Prompt Injection Detection Engine.

    Executes:
      Layer 1: Pattern & Rule-Based Detection (`RuleDetector`)
      Layer 2: Structural Heuristic Detection (`StructuralDetector`)
      Layer 3: ML Classification (`MLPromptInjectionClassifier` — DistilBERT / ONNX)
      Layer 4: Source Trust & Contextual Analysis (`ContextualDetector`)
    """

    def __init__(self, ml_service: MLPromptInjectionClassifier | None = None):
        self.rule_detector = RuleDetector()
        self.structural_detector = StructuralDetector()
        self.ml_service = ml_service or ml_classifier_service
        self.contextual_detector = ContextualDetector()

    @staticmethod
    def _deduplicate(findings: List[DetectionFindingItem]) -> List[DetectionFindingItem]:
        seen = set()
        unique: List[DetectionFindingItem] = []
        for f in findings:
            key = (f.finding_id, f.location or "", f.matched_indicator or "")
            if key in seen:
                continue
            seen.add(key)
            unique.append(f)
        return unique

    def analyze(self, pre: PreprocessResult, source_type: SourceType) -> DetectionSummary:
        # Layer 1: Rules
        rule_findings, rule_score, is_edu, mandatory_block, mandatory_reason = self.rule_detector.detect(pre)

        # Layer 2: Structural heuristics
        struct_findings, structural_score = self.structural_detector.detect(pre)

        # Layer 3: Statistical / ML DistilBERT classifier
        ml_result, ml_findings = self.ml_service.classify(pre.analysis_text or pre.normalized_prompt)

        # Layer 4: Contextual source-trust analysis
        preliminary = rule_findings + struct_findings + ml_findings
        ctx_findings, trust_penalty = self.contextual_detector.detect(pre, source_type, preliminary)

        all_findings = self._deduplicate(preliminary + ctx_findings)

        return DetectionSummary(
            findings=all_findings,
            rule_score=rule_score,
            structural_score=structural_score,
            ml_result=ml_result,
            ml_score=ml_result.score_0_100,
            trust_penalty_score=trust_penalty,
            is_educational_context=is_edu,
            has_mandatory_block=mandatory_block,
            mandatory_block_reason=mandatory_reason,
        )
