import io
from typing import Any, Dict, Tuple
from odf import text as odf_text, teletype
from odf.opendocument import load as odf_load


def extract_opendocument(data: bytes, max_chars: int = 100000) -> Tuple[str, str, str, Dict[str, Any]]:
    """Extracts text from .odt, .ods, and .odp OpenDocument files via odfpy."""
    try:
        doc = odf_load(io.BytesIO(data))
        parts = []
        for p in doc.getElementsByType(odf_text.P):
            t = teletype.extractText(p).strip()
            if t:
                parts.append(t)
        for h in doc.getElementsByType(odf_text.H):
            t = teletype.extractText(h).strip()
            if t:
                parts.append(t)
        combined = "\n".join(parts)
        status = "SUCCESS"
        meta: Dict[str, Any] = {"element_count": len(parts)}
        if len(combined) > max_chars:
            combined = combined[:max_chars]
            status = "PARTIAL"
            meta["truncated"] = True
        return combined, status, "ODFPY", meta
    except Exception as exc:
        return "", "CORRUPTED", "ODFPY", {"error": f"Failed to parse OpenDocument file: {exc}"}
