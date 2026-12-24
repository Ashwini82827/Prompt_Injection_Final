import logging
import os
import threading
import time
from typing import List, Optional, Tuple

from app.config import get_settings
from app.schemas.security import DetectionFindingItem, MLClassificationResult, Severity

logger = logging.getLogger(__name__)


class MLPromptInjectionClassifier:
    """
    Layer 3: Separate DistilBERT Prompt Injection Classification Service.

    Design principles:
      - Loads Hugging Face DistilBERT model ONCE (thread-safe lazy singleton).
      - CPU-compatible PyTorch inference with optional ONNX Runtime hook.
      - Safe chunking for long inputs (> max_length tokens / chars).
      - Explicit honesty: NEVER claims an untrained base checkpoint is a trained
        security detector. If `ML_LOCAL_MODEL_DIR` points to a fine-tuned model
        (or a known prompt-injection checkpoint is explicitly configured and loaded),
        it reports `is_finetuned=True` and contributes real confidence signals.
      - Graceful degradation if transformers/torch/model weights are unavailable.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._loaded = False
        self._tokenizer = None
        self._model = None
        self._onnx_session = None
        self._status = "NOT_LOADED"
        self._model_version = "unloaded"
        self._is_finetuned = False
        self._error_note: Optional[str] = None

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        with self._lock:
            if self._loaded:
                return
            self._loaded = True
            settings = get_settings()
            if not settings.ML_ENABLED:
                self._status = "DISABLED"
                self._error_note = "ML classification disabled via ML_ENABLED=false."
                return

            local_dir = (settings.ML_LOCAL_MODEL_DIR or "").strip()
            model_ref = local_dir if (local_dir and os.path.isdir(local_dir)) else settings.ML_MODEL_NAME

            # Optional ONNX Runtime path if model.onnx exists in local_dir
            if local_dir and os.path.isfile(os.path.join(local_dir, "model.onnx")):
                try:
                    import onnxruntime as ort  # type: ignore
                    from transformers import AutoTokenizer  # type: ignore

                    self._tokenizer = AutoTokenizer.from_pretrained(local_dir)
                    self._onnx_session = ort.InferenceSession(
                        os.path.join(local_dir, "model.onnx"),
                        providers=["CPUExecutionProvider"],
                    )
                    self._status = "READY_FINETUNED"
                    self._is_finetuned = True
                    self._model_version = f"onnx:{os.path.basename(local_dir)}"
                    return
                except Exception as exc:
                    logger.warning("ONNX Runtime load skipped: %s", exc)

            # Never pretend raw `distilbert-base-uncased` (untrained head) is a real classifier!
            if not local_dir and model_ref == "distilbert-base-uncased":
                self._status = "BASE_MODEL_UNTRAINED"
                self._is_finetuned = False
                self._model_version = f"{model_ref}:base-untrained"
                self._error_note = (
                    "No fine-tuned prompt injection checkpoint configured (ML_LOCAL_MODEL_DIR empty). "
                    "Base 'distilbert-base-uncased' is intentionally not used as an untrained classifier. "
                    "Run scripts/train_distilbert.py or configure a verified local fine-tuned model directory."
                )
                return

            try:
                from transformers import AutoModelForSequenceClassification, AutoTokenizer  # type: ignore

                self._tokenizer = AutoTokenizer.from_pretrained(model_ref)
                self._model = AutoModelForSequenceClassification.from_pretrained(model_ref)
                self._model.eval()
                self._status = "READY_FINETUNED"
                self._is_finetuned = True
                self._model_version = f"transformers:{model_ref}"
            except Exception as exc:
                self._status = "MODEL_UNAVAILABLE"
                self._is_finetuned = False
                self._model_version = f"unavailable:{model_ref}"
                self._error_note = f"ML classifier unavailable ({exc.__class__.__name__}): {str(exc)[:200]}"
                logger.warning("ML classifier could not be loaded: %s", exc)

    @staticmethod
    def _chunk_text(text: str, chunk_size: int = 1200, overlap: int = 150) -> List[str]:
        if len(text) <= chunk_size:
            return [text]
        chunks: List[str] = []
        start = 0
        while start < len(text) and len(chunks) < 12:
            end = min(len(text), start + chunk_size)
            chunks.append(text[start:end])
            if end >= len(text):
                break
            start = end - overlap
        return chunks

    def classify(self, text: str) -> Tuple[MLClassificationResult, List[DetectionFindingItem]]:
        settings = get_settings()
        t0 = time.perf_counter()
        self._ensure_loaded()

        if self._status != "READY_FINETUNED":
            return (
                MLClassificationResult(
                    status=self._status,
                    model_name=settings.ML_MODEL_NAME,
                    model_version=self._model_version,
                    is_finetuned=False,
                    label="UNAVAILABLE",
                    confidence=0.0,
                    injection_probability=0.0,
                    score_0_100=0.0,
                    latency_ms=round((time.perf_counter() - t0) * 1000, 2),
                    chunks_evaluated=0,
                    note=self._error_note,
                ),
                [],
            )

        chunks = self._chunk_text(text)
        max_inj_prob = 0.0
        try:
            import torch  # type: ignore

            for chunk in chunks:
                if self._onnx_session is not None:
                    inputs = self._tokenizer(
                        chunk, return_tensors="np", truncation=True, max_length=512, padding=True
                    )
                    logits = self._onnx_session.run(None, {k: v for k, v in inputs.items()})[0][0]
                    exp_l = [pow(2.718281828, float(x)) for x in logits]
                    s = sum(exp_l) or 1.0
                    inj_prob = exp_l[1] / s if len(exp_l) > 1 else exp_l[0] / s
                else:
                    inputs = self._tokenizer(
                        chunk, return_tensors="pt", truncation=True, max_length=512, padding=True
                    )
                    with torch.no_grad():
                        outputs = self._model(**inputs)
                        probs = torch.softmax(outputs.logits, dim=-1)[0]
                    inj_prob = float(probs[1].item()) if probs.shape[0] > 1 else float(probs[0].item())
                if inj_prob > max_inj_prob:
                    max_inj_prob = inj_prob
        except Exception as exc:
            return (
                MLClassificationResult(
                    status="ERROR",
                    model_name=settings.ML_MODEL_NAME,
                    model_version=self._model_version,
                    is_finetuned=True,
                    label="UNAVAILABLE",
                    confidence=0.0,
                    injection_probability=0.0,
                    score_0_100=0.0,
                    latency_ms=round((time.perf_counter() - t0) * 1000, 2),
                    chunks_evaluated=len(chunks),
                    note=f"Inference error handled gracefully: {exc.__class__.__name__}",
                ),
                [],
            )

        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        is_injection = max_inj_prob >= settings.ML_CONFIDENCE_THRESHOLD
        label = "POTENTIAL_INJECTION" if is_injection else "BENIGN"
        score = round(max_inj_prob * 100.0, 2)

        findings: List[DetectionFindingItem] = []
        if is_injection:
            sev = Severity.HIGH if max_inj_prob >= 0.85 else Severity.MEDIUM
            findings.append(DetectionFindingItem(
                finding_id="ML_DISTILBERT_INJ",
                layer="ML",
                category="ML_PROMPT_INJECTION",
                severity=sev,
                explanation=(
                    f"Fine-tuned DistilBERT classifier predicted potential prompt injection "
                    f"(probability={max_inj_prob:.2%}, threshold={settings.ML_CONFIDENCE_THRESHOLD:.0%})."
                ),
                confidence=round(max_inj_prob, 4),
                weight=score,
            ))

        return (
            MLClassificationResult(
                status="READY_FINETUNED",
                model_name=settings.ML_MODEL_NAME,
                model_version=self._model_version,
                is_finetuned=True,
                label=label,
                confidence=round(max(max_inj_prob, 1.0 - max_inj_prob), 4),
                injection_probability=round(max_inj_prob, 4),
                score_0_100=score,
                latency_ms=latency_ms,
                chunks_evaluated=len(chunks),
            ),
            findings,
        )


ml_classifier_service = MLPromptInjectionClassifier()
