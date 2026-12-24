import io
from typing import Any, Dict, Tuple
from pptx import Presentation


def extract_pptx(data: bytes, max_chars: int = 100000, max_slides: int = 100) -> Tuple[str, str, str, Dict[str, Any]]:
    try:
        prs = Presentation(io.BytesIO(data))
        total_slides = len(prs.slides)
        parts = []
        for idx, slide in enumerate(prs.slides):
            if idx >= max_slides:
                break
            slide_bits = [f"--- Slide {idx + 1} ---"]
            for shape in slide.shapes:
                if shape.has_text_frame and shape.text_frame.text.strip():
                    slide_bits.append(shape.text_frame.text.strip())
                if shape.has_table:
                    for row in shape.table.rows:
                        r = " | ".join(c.text.strip() for c in row.cells if c.text.strip())
                        if r:
                            slide_bits.append(r)
            if slide.has_notes_slide and slide.notes_slide.notes_text_frame:
                note_txt = slide.notes_slide.notes_text_frame.text.strip()
                if note_txt:
                    slide_bits.append(f"[Speaker Notes]: {note_txt}")
            parts.append("\n".join(slide_bits))

        combined = "\n\n".join(parts)
        status = "SUCCESS"
        meta: Dict[str, Any] = {"slide_count": total_slides}
        if total_slides > max_slides or len(combined) > max_chars:
            combined = combined[:max_chars]
            status = "PARTIAL"
            meta["truncated"] = True
        return combined, status, "PYTHON_PPTX", meta
    except Exception as exc:
        return "", "CORRUPTED", "PYTHON_PPTX", {"error": f"Failed to parse PPTX: {exc}"}
