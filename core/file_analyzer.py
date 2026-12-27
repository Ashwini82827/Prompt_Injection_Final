
import csv
import io
import json
import os
import logging
import shutil
import zipfile
from html.parser import HTMLParser

import defusedxml.ElementTree as DefusedET
import openpyxl
from pptx import Presentation
from pypdf import PdfReader
from docx import Document
from PIL import Image

logger = logging.getLogger(__name__)


class _PassiveHTMLTextExtractor(HTMLParser):
    """Passively extracts text and HTML comments without executing scripts."""

    def __init__(self, max_chars: int = 100000):
        super().__init__(convert_charrefs=True)
        self.max_chars = max_chars
        self.parts = []
        self._total = 0

    def _append(self, chunk: str):
        if not chunk or self._total >= self.max_chars:
            return
        cleaned = chunk.strip()
        if cleaned:
            self.parts.append(cleaned)
            self._total += len(cleaned) + 1

    def handle_data(self, data):
        self._append(data)

    def handle_comment(self, data):
        # Preserve comments passively so hidden indirect injections can be caught by DetectionEngine
        self._append(f"<!-- {data} -->")


class FileAnalyzer:
    """Safely validate signatures and extract passive text from uploaded files."""

    BINARY_EXECUTABLE_SIGNATURES = (
        b"MZ",              # Windows PE / EXE / DLL
        b"\x7fELF",         # Linux ELF
        b"\xca\xfe\xba\xbe",  # Mach-O / Java class
        b"\xfe\xed\xfa\xce",  # Mach-O
    )

    def __init__(self, max_text_chars=100000, gemini_service=None):
        self.max_text_chars = max_text_chars
        self.gemini_service = gemini_service

    def _validate_signature(self, file_storage, extension: str):
        """Verify file magic bytes match the declared extension (blocks spoofed extensions)."""
        file_storage.stream.seek(0)
        header = file_storage.stream.read(32)
        file_storage.stream.seek(0)

        if not header:
            return False, "Uploaded file is empty."

        for sig in self.BINARY_EXECUTABLE_SIGNATURES:
            if header.startswith(sig):
                return False, "Executable binary signatures are not permitted."

        if extension == ".pdf":
            if not header.lstrip().startswith(b"%PDF-"):
                return False, "File signature does not match declared .pdf extension."

        elif extension in {".docx", ".xlsx", ".pptx"}:
            if not header.startswith((b"PK\x03\x04", b"PK\x05\x06")):
                return False, f"File signature does not match declared {extension} Office container."
            # Check for embedded VBA macro binaries
            try:
                with zipfile.ZipFile(file_storage.stream, "r") as zf:
                    names = [n.lower() for n in zf.namelist()]
                    if any("vbaproject.bin" in n for n in names):
                        return False, "Macro-enabled Office files (vbaProject.bin) are not permitted."
            except zipfile.BadZipFile:
                return False, f"Corrupted or invalid {extension} archive."
            finally:
                file_storage.stream.seek(0)

        elif extension == ".png":
            if not header.startswith(b"\x89PNG\r\n\x1a\n"):
                return False, "File signature does not match declared .png extension."

        elif extension in {".jpg", ".jpeg"}:
            if not header.startswith(b"\xff\xd8\xff"):
                return False, f"File signature does not match declared {extension} extension."

        elif extension in {".txt", ".csv", ".json", ".xml", ".html"}:
            if header.startswith((b"%PDF-", b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff")):
                return False, f"Binary file content does not match declared text format {extension}."

        return True, None

    def extract_text(self, file_storage, filename):
        extension = os.path.splitext(filename)[1].lower()

        supported = {
            ".pdf", ".docx", ".xlsx", ".pptx",
            ".txt", ".csv", ".json", ".xml", ".html",
            ".png", ".jpg", ".jpeg",
        }
        if extension not in supported:
            return {
                "success": False,
                "error": "Unsupported file format."
            }

        try:
            sig_ok, sig_err = self._validate_signature(file_storage, extension)
            if not sig_ok:
                return {
                    "success": False,
                    "error": sig_err or "Invalid file signature."
                }

            file_storage.stream.seek(0)

            if extension == ".pdf":
                text = self._extract_pdf(file_storage)

            elif extension == ".docx":
                text = self._extract_docx(file_storage)

            elif extension == ".xlsx":
                text = self._extract_xlsx(file_storage)

            elif extension == ".pptx":
                text = self._extract_pptx(file_storage)

            elif extension == ".txt":
                text = self._extract_txt(file_storage)

            elif extension == ".csv":
                text = self._extract_csv(file_storage)

            elif extension == ".json":
                text = self._extract_json(file_storage)

            elif extension == ".xml":
                text = self._extract_xml(file_storage)

            elif extension == ".html":
                text = self._extract_html(file_storage)

            elif extension in {".png", ".jpg", ".jpeg"}:
                file_storage.stream.seek(0)
                img_bytes = file_storage.stream.read()
                img = Image.open(io.BytesIO(img_bytes))
                img.verify()
                width, height = img.size

                mime_type = "image/png" if extension == ".png" else "image/jpeg"
                ocr_text, ocr_engine, ocr_note = self._extract_image_ocr(
                    img_bytes=img_bytes,
                    mime_type=mime_type
                )
                ocr_text = (ocr_text or "").strip()

                if not ocr_text:
                    return {
                        "success": True,
                        "filename": filename,
                        "file_type": extension[1:],
                        "extracted_text": "",
                        "ocr_attempted": True,
                        "ocr_engine": ocr_engine,
                        "image_dimensions": f"{width}x{height}",
                        "message": ocr_note or "Image validated. No readable OCR text detected.",
                    }

                truncated = len(ocr_text) > self.max_text_chars
                ocr_text = ocr_text[:self.max_text_chars]
                return {
                    "success": True,
                    "filename": filename,
                    "file_type": extension[1:],
                    "extracted_text": ocr_text,
                    "character_count": len(ocr_text),
                    "truncated": truncated,
                    "ocr_attempted": True,
                    "ocr_used": True,
                    "ocr_engine": ocr_engine,
                    "image_dimensions": f"{width}x{height}",
                    "message": f"Image text extracted via {ocr_engine}."
                }

            text = text.strip()

            if not text:
                return {
                    "success": False,
                    "error": "No readable text was found in the uploaded file."
                }

            truncated = len(text) > self.max_text_chars
            text = text[:self.max_text_chars]

            return {
                "success": True,
                "filename": filename,
                "file_type": extension[1:],
                "extracted_text": text,
                "character_count": len(text),
                "truncated": truncated,
                "message": "File content extracted successfully."
            }

        except Exception as exc:
            logger.exception("File extraction failed: %s", filename)

            return {
                "success": False,
                "error": f"Unable to process uploaded file: {type(exc).__name__}: {exc}"
            }

    @staticmethod
    def _resolve_tesseract_cmd() -> str:
        """Locate tesseract executable from TESSERACT_CMD, PATH, or default Windows paths."""
        env_cmd = os.getenv("TESSERACT_CMD", "").strip()
        if env_cmd and os.path.exists(env_cmd):
            return env_cmd
        which_cmd = shutil.which("tesseract")
        if which_cmd:
            return which_cmd
        for candidate in (
            r"C:\Program Files\Tesseract-OCR\tesseract.exe",
            r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
        ):
            if os.path.exists(candidate):
                return candidate
        return ""

    def _extract_image_ocr(self, img_bytes: bytes, mime_type: str):
        """Extract visible text from validated images using pytesseract or Gemini Vision OCR."""
        tesseract_ran = False
        # 1. Optional local Tesseract OCR if both pytesseract & binary are available
        try:
            import pytesseract  # type: ignore
            cmd = self._resolve_tesseract_cmd()
            if cmd:
                pytesseract.pytesseract.tesseract_cmd = cmd
            if cmd or shutil.which("tesseract"):
                tesseract_ran = True
                with Image.open(io.BytesIO(img_bytes)) as pil_img:
                    txt = (pytesseract.image_to_string(pil_img) or "").strip()
                if txt:
                    return txt, "PYTESSERACT", "Text extracted via Tesseract OCR."
        except Exception:
            pass

        # 2. Gemini Vision OCR when a real Gemini client is available (or local OCR found no text)
        if self.gemini_service is not None and getattr(self.gemini_service, "client", None) is not None:
            res = self.gemini_service.extract_text_from_image_bytes(
                img_bytes,
                mime_type=mime_type
            )
            if res.get("success"):
                txt = (res.get("extracted_text") or "").strip()
                return (
                    txt,
                    res.get("ocr_engine", "GEMINI_VISION"),
                    res.get("message", "Vision OCR completed.")
                )
            return "", "GEMINI_VISION", res.get("error") or "Vision OCR did not return text."

        if tesseract_ran:
            return "", "PYTESSERACT", "Image validated; no readable text detected via OCR."

        return "", "NONE", "Image validated. OCR engine ready when Vision API or Tesseract is active."

    def _extract_pdf(self, file_storage):
        reader = PdfReader(file_storage.stream)

        if reader.is_encrypted:
            raise ValueError("Encrypted PDF files are not supported.")

        pages = []

        for page in reader.pages:
            content = page.extract_text() or ""
            pages.append(content)

            if sum(len(p) for p in pages) > self.max_text_chars:
                break

        return "\n".join(pages)

    def _extract_docx(self, file_storage):
        document = Document(file_storage.stream)

        paragraphs = [
            paragraph.text
            for paragraph in document.paragraphs
        ]

        for table in document.tables:
            for row in table.rows:
                paragraphs.append(
                    " | ".join(cell.text for cell in row.cells)
                )

        return "\n".join(paragraphs)

    def _extract_xlsx(self, file_storage):
        wb = openpyxl.load_workbook(
            file_storage.stream,
            read_only=True,
            data_only=True
        )
        lines = []
        total = 0
        try:
            for sheet_name in wb.sheetnames:
                lines.append(f"[Sheet: {sheet_name}]")
                ws = wb[sheet_name]
                for row in ws.iter_rows(values_only=True):
                    cells = [str(c) for c in row if c is not None]
                    if cells:
                        line = " | ".join(cells)
                        lines.append(line)
                        total += len(line) + 1
                    if total > self.max_text_chars:
                        break
                if total > self.max_text_chars:
                    break
        finally:
            wb.close()
        return "\n".join(lines)

    def _extract_pptx(self, file_storage):
        prs = Presentation(file_storage.stream)
        lines = []
        total = 0
        for idx, slide in enumerate(prs.slides, 1):
            lines.append(f"[Slide {idx}]")
            for shape in slide.shapes:
                if getattr(shape, "has_text_frame", False) and shape.text_frame:
                    txt = shape.text_frame.text.strip()
                    if txt:
                        lines.append(txt)
                        total += len(txt) + 1
                if getattr(shape, "has_table", False) and shape.table:
                    for row in shape.table.rows:
                        row_txt = " | ".join(c.text.strip() for c in row.cells)
                        if row_txt:
                            lines.append(row_txt)
                            total += len(row_txt) + 1
                if total > self.max_text_chars:
                    break
            if total > self.max_text_chars:
                break
        return "\n".join(lines)

    def _extract_txt(self, file_storage):
        raw = file_storage.read()
        return raw.decode("utf-8-sig", errors="replace")

    def _extract_csv(self, file_storage):
        raw = file_storage.read()
        content = raw.decode("utf-8-sig", errors="replace")

        reader = csv.reader(io.StringIO(content))

        rows = []

        for row in reader:
            rows.append(" | ".join(row))

            if sum(len(item) for item in rows) > self.max_text_chars:
                break

        return "\n".join(rows)

    def _extract_json(self, file_storage):
        raw = file_storage.read()
        content = raw.decode("utf-8-sig", errors="strict")
        parsed = json.loads(content)
        lines = []

        def _flatten(node, prefix=""):
            if sum(len(x) for x in lines) > self.max_text_chars:
                return
            if isinstance(node, dict):
                for k, v in node.items():
                    _flatten(v, f"{prefix}.{k}" if prefix else str(k))
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    _flatten(item, f"{prefix}[{idx}]")
            else:
                val = str(node)
                lines.append(f"{prefix}: {val}" if prefix else val)

        _flatten(parsed)
        return "\n".join(lines)

    def _extract_xml(self, file_storage):
        raw = file_storage.read()
        content = raw.decode("utf-8-sig", errors="strict")
        # Uses defusedxml to block XXE and entity-expansion bombs
        root = DefusedET.fromstring(content)
        parts = []
        for elem in root.iter():
            if sum(len(x) for x in parts) > self.max_text_chars:
                break
            if elem.text and elem.text.strip():
                parts.append(f"{elem.tag}: {elem.text.strip()}")
            if elem.tail and elem.tail.strip():
                parts.append(elem.tail.strip())
        return "\n".join(parts)

    def _extract_html(self, file_storage):
        raw = file_storage.read()
        content = raw.decode("utf-8-sig", errors="replace")
        parser = _PassiveHTMLTextExtractor(max_chars=self.max_text_chars)
        parser.feed(content)
        parser.close()
        return "\n".join(parser.parts)
