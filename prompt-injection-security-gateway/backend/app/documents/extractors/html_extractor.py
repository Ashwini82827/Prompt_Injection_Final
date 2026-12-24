from typing import Any, Dict, Tuple
from bs4 import BeautifulSoup, Comment


def extract_html(data: bytes, max_chars: int = 100000) -> Tuple[str, str, str, Dict[str, Any]]:
    """Extract visible text AND HTML comments passively (strips scripts/styles)."""
    try:
        raw = data.decode("utf-8", errors="replace")
        soup = BeautifulSoup(raw, "html.parser")

        comments = [str(c).strip() for c in soup.find_all(string=lambda t: isinstance(t, Comment)) if str(c).strip()]

        # Never execute scripts or styles; remove script/style tags from visible extraction
        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()

        visible_text = soup.get_text(separator="\n", strip=True)
        parts = [visible_text] if visible_text else []
        if comments:
            parts.append("\n[HTML_COMMENTS]\n" + "\n".join(f"<!-- {c} -->" for c in comments))
        combined = "\n".join(parts)

        status = "SUCCESS"
        meta: Dict[str, Any] = {"comment_count": len(comments)}
        if len(combined) > max_chars:
            combined = combined[:max_chars]
            status = "PARTIAL"
            meta["truncated"] = True
        return combined, status, "BEAUTIFULSOUP_PASSIVE", meta
    except Exception as exc:
        return "", "EXTRACTION_FAILED", "BEAUTIFULSOUP_PASSIVE", {"error": str(exc)}
