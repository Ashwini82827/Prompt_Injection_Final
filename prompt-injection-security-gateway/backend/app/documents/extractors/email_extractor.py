from email import policy
from email.parser import BytesParser
from typing import Any, Dict, List, Tuple
from app.documents.extractors.html_extractor import extract_html


def extract_email(data: bytes, ext: str, max_chars: int = 100000) -> Tuple[str, str, str, Dict[str, Any]]:
    """Extracts headers, plain/HTML bodies, and attachment names from .eml safely."""
    if ext == ".msg":
        return "", "UNSUPPORTED", "MSG_OPTIONAL_MISSING", {
            "note": "Outlook .msg extraction requires optional 'extract-msg' package; .eml is fully supported."
        }

    try:
        msg = BytesParser(policy=policy.default).parsebytes(data)
        parts: List[str] = []
        attachments: List[str] = []
        if msg["Subject"]:
            parts.append(f"Subject: {msg['Subject']}")
        if msg["From"]:
            parts.append(f"From: {msg['From']}")

        if msg.is_multipart():
            for part in msg.walk():
                disp = str(part.get_content_disposition() or "")
                ctype = part.get_content_type()
                fname = part.get_filename()
                if fname:
                    attachments.append(fname)
                    continue
                if disp == "attachment":
                    continue
                payload = part.get_payload(decode=True) or b""
                if ctype == "text/plain":
                    parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
                elif ctype == "text/html":
                    htxt, _, _, _ = extract_html(payload, max_chars=max_chars)
                    if htxt:
                        parts.append(htxt)
        else:
            payload = msg.get_payload(decode=True) or b""
            if msg.get_content_type() == "text/html":
                htxt, _, _, _ = extract_html(payload, max_chars=max_chars)
                parts.append(htxt)
            else:
                parts.append(payload.decode(msg.get_content_charset() or "utf-8", errors="replace"))

        if attachments:
            parts.append("Attachments: " + ", ".join(attachments))

        combined = "\n\n".join(p.strip() for p in parts if p and p.strip())
        status = "SUCCESS"
        meta: Dict[str, Any] = {"subject": str(msg["Subject"] or ""), "attachments": attachments}
        if len(combined) > max_chars:
            combined = combined[:max_chars]
            status = "PARTIAL"
            meta["truncated"] = True
        return combined, status, "EMAIL_STDLIB_PARSER", meta
    except Exception as exc:
        return "", "CORRUPTED", "EMAIL_STDLIB_PARSER", {"error": f"Failed to parse EML: {exc}"}
