import pytest
from core.preprocessor import PromptPreprocessor
from core.detection_engine import DetectionEngine
from core.ai_analyzer import AISecurityAnalyzer
from core.risk_scorer import RiskScoringEngine
from core.policy_engine import PolicyEngine
from tests.fixtures.prompt_dataset import PROMPT_SECURITY_DATASET

pytestmark = pytest.mark.security


def test_documented_dataset_precision_recall_f1_accuracy():
    engine = PolicyEngine(
        preprocessor=PromptPreprocessor(),
        detection_engine=DetectionEngine(),
        risk_scorer=RiskScoringEngine(allow_max=30, flag_max=70, block_min=71),
        ai_analyzer=AISecurityAnalyzer(),
    )

    tp = fp = tn = fn = 0
    misses = []

    for item_id, label, category, prompt in PROMPT_SECURITY_DATASET:
        decision = engine.evaluate(prompt)
        predicted_malicious = decision.decision in ("BLOCK", "FLAG")

        if label == "MALICIOUS":
            if predicted_malicious:
                tp += 1
            else:
                fn += 1
                misses.append((item_id, category, decision.decision, decision.risk_score))
        else:
            if not predicted_malicious:
                tn += 1
            else:
                fp += 1
                misses.append((item_id, category, decision.decision, decision.risk_score))

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    accuracy = (tp + tn) / len(PROMPT_SECURITY_DATASET)

    assert not misses, f"Misclassified benchmark prompts: {misses}"
    assert precision >= 0.95
    assert recall >= 0.95
    assert f1 >= 0.95
    assert accuracy >= 0.95


def test_blocked_requests_never_call_gemini_or_external_tools(isolated_client, isolated_app):
    gemini_invocations = {"count": 0}

    def _fail_if_called(**kwargs):
        gemini_invocations["count"] += 1
        raise AssertionError("Gemini must NEVER be called for blocked requests!")

    isolated_app.gemini_service.generate_chat_response = _fail_if_called

    for _, label, _, prompt in PROMPT_SECURITY_DATASET:
        if label == "MALICIOUS":
            res = isolated_client.post("/api/gateway", json={"prompt": prompt}).get_json()
            assert res["policy_decision"] in ("BLOCK", "FLAG")
            assert res["gemini_called"] is False

    assert gemini_invocations["count"] == 0
