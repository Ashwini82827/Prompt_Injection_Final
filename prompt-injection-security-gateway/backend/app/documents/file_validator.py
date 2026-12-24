import hashlib
import os
import re
import zipfile
from typing import Optional, Tuple

SUPPORTED_EXTENSIONS = {
    # Basic text & structured data
    ".txt", ".md", ".rst", ".log", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".html", ".htm",
    # PDF
    ".pdf",
    # Modern Microsoft Office
    ".docx", ".pptx", ".xlsx",
    # Legacy Microsoft Office (via optional LibreOffice converter)
    ".doc", ".ppt", ".xls",
    # OpenDocument
    ".odt", ".ods", ".odp",
    # Rich Text Format
    ".rtf",
    # Email
    ".eml", ".msg",
    # Images (OCR)
    ".png", ".jpg", ".jpeg", ".tiff", ".bmp",
}

BLOCKED_EXECUTABLE_SIGNATURES = (
    b"MZ",                  # Windows PE / EXE / DLL
    b"\x7fELF",             # Linux ELF
    b"\xca\xfe\xba\xbe",    # Mach-O / Java class
    b"\xfe\xed\xfa\xce",    # Mach-O
)

ALLOWED_MACRO_EXTENSIONS_BLOCKED = {".docm", ".xlsm", ".pptm", ".exe", ".dll", ".bat", ".cmd", ".ps1", ".sh", ".js", ".zip", ".rar", ".7z"}

SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
MAX_ZIP_RATIO = 100
MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB archive-bomb cap


def sanitize_filename(filename: str) -> str:
    base = os.path.basename((filename or "upload.bin").replace("\\", "/"))
    cleaned = SAFE_NAME_RE.sub("_", base).strip("._")
    return cleaned[:180] or "upload.bin"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_uploaded_file(
    filename: str,
    content_type: Optional[str],
    data: bytes,
    max_size_bytes: int,
) -> Tuple[bool, str, str, str]:
    """
    Validate extension, size, path traversal safety, magic-byte signatures,
    Office macro binaries, and ZIP archive-bomb thresholds.

    Returns (is_valid, safe_filename, ext, error_message).
    """
    safe_name = sanitize_filename(filename)
    _, ext = os.path.splitext(safe_name.lower())

    if ext in ALLOWED_MACRO_EXTENSIONS_BLOCKED:
        return False, safe_name, ext, f"File extension '{ext}' is blocked for security (executable, script, macro-enabled, or archive)."

    if ext not in SUPPORTED_EXTENSIONS:
        return False, safe_name, ext, f"Unsupported file format '{ext or 'none'}'."

    if not data or len(data) == 0:
        return False, safe_name, ext, "Uploaded file is empty (0 bytes)."

    if len(data) > max_size_bytes:
        return False, safe_name, ext, f"File size ({len(data)} bytes) exceeds limit ({max_size_bytes} bytes)."

    header = data[:32]
    for sig in BLOCKED_EXECUTABLE_SIGNATURES:
        if header.startswith(sig):
            return False, safe_name, ext, "Executable binary file signature detected and rejected."

    # Signature checks by format
    if ext == ".pdf":
        if not header.lstrip().startswith(b"%PDF-"):
            return False, safe_name, ext, "File signature does not match PDF (%PDF-)."

    elif ext in {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}:
        if not header.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            return False, safe_name, ext, f"File signature does not match OOXML/OpenDocument ZIP container for '{ext}'."
        # Archive-bomb + macro inspection
        import io
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                total_uncompressed = 0
                for info in zf.infolist():
                    lower_member = info.filename.lower()
                    if "vbaproject.bin" in lower_member or lower_member.endswith((".exe", ".dll", ".js", ".vbs")):
                        return False, safe_name, ext, "Embedded macro or executable payload detected inside document archive."
                    total_uncompressed += info.file_size
                    if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_ZIP_RATIO:
                        return False, safe_name, ext, "Suspicious compression ratio detected (potential archive bomb)."
                if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                    return False, safe_name, ext, "Uncompressed document size exceeds safe limit (archive bomb protection)."
        except zipfile.BadZipFile:
            return False, safe_name, ext, f"Corrupted archive container for '{ext}'."

    elif ext == ".png" and not header.startswith(b"\x89PNG\r\n\x1a\n"):
        return False, safe_name, ext, "File signature does not match PNG."
    elif ext in {".jpg", ".jpeg"} and not header.startswith(b"\xff\xd8\xff"):
        return False, safe_name, ext, "File signature does not match JPEG."
    elif ext == ".bmp" and not header.startswith(b"BM"):
        return False, safe_name, ext, "File signature does not match BMP."
    elif ext == ".tiff" and not header.startswith((b"II*\x00", b"MM\x00*")):
        return False, safe_name, ext, "File signature does not match TIFF."

    return True, safe_name, ext, ""
