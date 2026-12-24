from typing import Any, Dict, Tuple
from striprtf.striprtf import rtf_to_text


def extract_rtf(data: bytes, max_chars: int = 100000) -> Tuple[str, str, str, Dict[str, Any]]:
    try:
        raw = data.decode("utf-8", errors="replace")
        text = rtf_to_text(raw).strip()
        status = "SUCCESS"
        meta: Dict[str, Any] = {}
        if len(text) > max_chars:
            text = text[:max_chars]
            status = "PARTIAL"
            meta["truncated"] = True
        return text, status, "STRIPRTF", meta
    except Exception as exc:
        return "", "CORRUPTED", "STRIPRTF", {"error": f"Failed to parse RTF: {exc}"}
