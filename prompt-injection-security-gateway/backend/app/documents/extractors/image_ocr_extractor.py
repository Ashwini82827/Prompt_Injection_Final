import io
import shutil
from typing import Any, Dict, Tuple
from PIL import Image


def extract_image_ocr(data: bytes, ocr_enabled: bool = True, max_chars: int = 100000) -> Tuple[str, str, str, str, Dict[str, Any]]:
    """
    Validates image via Pillow and runs Tesseract OCR when installed.
    Never claims complete image prompt injection detection; reports OCR status honestly.
    """
    try:
        img = Image.open(io.BytesIO(data))
        img.verify()
        img = Image.open(io.BytesIO(data))
        meta: Dict[str, Any] = {"width": img.width, "height": img.height, "format": img.format}
    except Exception as exc:
        return "", "CORRUPTED", "PILLOW_VERIFY", "FAILED", {"error": f"Invalid or corrupted image: {exc}"}

    if not ocr_enabled:
        return "", "UNSUPPORTED", "PILLOW_VERIFY", "DISABLED", {
            **meta,
            "note": "OCR disabled via OCR_ENABLED=false.",
        }

    if shutil.which("tesseract") is None:
        return "", "PARTIAL", "PILLOW_VERIFY", "OCR_ENGINE_UNAVAILABLE", {
            **meta,
            "note": "Image validated safely, but Tesseract OCR binary is not installed on this host. Install Tesseract to enable image text extraction.",
        }

    try:
        import pytesseract  # type: ignore

        text = pytesseract.image_to_string(img).strip()
        if len(text) > max_chars:
            text = text[:max_chars]
        return text, "OCR_EXTRACTED", "TESSERACT_OCR", "OCR_COMPLETED", meta
    except Exception as exc:
        return "", "EXTRACTION_FAILED", "TESSERACT_OCR", "OCR_FAILED", {**meta, "error": str(exc)}
