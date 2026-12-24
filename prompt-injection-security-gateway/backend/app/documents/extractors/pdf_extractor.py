import io
from typing import Any, Dict, Tuple
from pypdf import PdfReader


def extract_pdf(data: bytes, max_chars: int = 100000, max_pages: int = 100) -> Tuple[str, str, str, str, Dict[str, Any]]:
    """
    Safely extract text from PDF documents via pypdf.
    Returns (text, extraction_status, method, ocr_status, metadata).
    """
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            return "", "PASSWORD_PROTECTED", "PYPDF", "NOT_APPLICABLE", {"error": "PDF is password-protected or encrypted."}

        total_pages = len(reader.pages)
        pages_to_read = min(total_pages, max_pages)
        chunks = []
        for idx in range(pages_to_read):
            page_txt = reader.pages[idx].extract_text() or ""
            if page_txt.strip():
                chunks.append(page_txt)

        text = "\n\n".join(chunks).strip()
        meta: Dict[str, Any] = {"page_count": total_pages, "pages_scanned": pages_to_read}
        if not text:
            return "", "PARTIAL", "PYPDF", "OCR_RECOMMENDED_NO_TEXT_LAYER", {
                **meta,
                "note": "No selectable text found (may be a scanned/image-only PDF). Enable Tesseract OCR for scanned PDFs.",
            }

        status = "SUCCESS"
        if total_pages > max_pages or len(text) > max_chars:
            text = text[:max_chars]
            status = "PARTIAL"
            meta["truncated"] = True
        return text, status, "PYPDF", "NOT_REQUIRED", meta
    except Exception as exc:
        return "", "CORRUPTED", "PYPDF", "NOT_APPLICABLE", {"error": f"Failed to parse PDF: {exc}"}
