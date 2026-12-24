import io
from typing import Any, Dict, Tuple
from docx import Document


def extract_docx(data: bytes, max_chars: int = 100000) -> Tuple[str, str, str, Dict[str, Any]]:
    try:
        doc = Document(io.BytesIO(data))
        parts = [p.text.strip() for p in doc.paragraphs if p.text and p.text.strip()]
        for table in doc.tables:
            for row in table.rows:
                row_txt = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())
                if row_txt:
                    parts.append(row_txt)
        for section in doc.sections:
            for hf in (section.header, section.footer):
                for p in hf.paragraphs:
                    if p.text and p.text.strip():
                        parts.append(p.text.strip())
        combined = "\n".join(parts)
        status = "SUCCESS"
        meta: Dict[str, Any] = {"paragraph_count": len(doc.paragraphs), "table_count": len(doc.tables)}
        if len(combined) > max_chars:
            combined = combined[:max_chars]
            status = "PARTIAL"
            meta["truncated"] = True
        return combined, status, "PYTHON_DOCX", meta
    except Exception as exc:
        return "", "CORRUPTED", "PYTHON_DOCX", {"error": f"Failed to parse DOCX: {exc}"}
