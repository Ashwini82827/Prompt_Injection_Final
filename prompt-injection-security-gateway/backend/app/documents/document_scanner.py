import time
import uuid
from typing import Any, Dict, List

from app.config import get_settings
from app.core.policy_engine import PolicyEngine
from app.documents.extractors.email_extractor import extract_email
from app.documents.extractors.excel_extractor import extract_xlsx
from app.documents.extractors.html_extractor import extract_html
from app.documents.extractors.image_ocr_extractor import extract_image_ocr
from app.documents.extractors.legacy_converter import convert_legacy_office
from app.documents.extractors.open_document_extractor import extract_opendocument
from app.documents.extractors.pdf_extractor import extract_pdf
from app.documents.extractors.powerpoint_extractor import extract_pptx
from app.documents.extractors.rtf_extractor import extract_rtf
from app.documents.extractors.text_extractor import extract_text_structured
from app.documents.extractors.word_extractor import extract_docx
from app.documents.file_classifier import classify_extension
from app.documents.file_validator import sha256_bytes, validate_uploaded_file
from app.schemas.security import PolicyDecisionType, SourceType


class DocumentSecurityScanner:
    """
    Multi-Format Document Security Scanner.

    Strictly distinguishes extraction outcomes and NEVER marks a failed,
    corrupted, password-protected, or unsupported extraction as a clean scan.
    """

    def __init__(self, policy_engine: PolicyEngine | None = None):
        self.policy_engine = policy_engine or PolicyEngine()

    def scan_bytes(self, filename: str, content_type: str | None, data: bytes) -> Dict[str, Any]:
        settings = get_settings()
        t0 = time.perf_counter()
        document_id = f"doc_{uuid.uuid4().hex[:14]}"
        file_hash = sha256_bytes(data or b"")

        valid, safe_name, ext, err_msg = validate_uploaded_file(
            filename=filename,
            content_type=content_type,
            data=data,
            max_size_bytes=settings.MAX_UPLOAD_SIZE_BYTES,
        )
        if not valid:
            return {
                "document_id": document_id,
                "original_filename": safe_name,
                "detected_mime": content_type or "application/octet-stream",
                "extension": ext or "unknown",
                "file_size": len(data or b""),
                "file_hash": file_hash,
                "extraction_status": "UNSUPPORTED" if "Unsupported" in err_msg else "EXTRACTION_FAILED",
                "extraction_method": "VALIDATOR_REJECTED",
                "ocr_status": "NOT_APPLICABLE",
                "scan_status": "REJECTED_VALIDATION",
                "risk_score": 100.0 if ("macro" in err_msg.lower() or "executable" in err_msg.lower() or "bomb" in err_msg.lower()) else 0.0,
                "risk_level": "HIGH" if ("macro" in err_msg.lower() or "executable" in err_msg.lower() or "bomb" in err_msg.lower()) else "LOW",
                "policy_decision": "BLOCK",
                "extracted_text": "",
                "findings": [],
                "explanation": f"File rejected during validation: {err_msg}",
                "metadata": {"validation_error": err_msg},
                "scan_duration_ms": round((time.perf_counter() - t0) * 1000, 2),
            }

        cat = classify_extension(ext)
        ocr_status = "NOT_APPLICABLE"
        meta: Dict[str, Any] = {}
        text = ""
        ext_status = "UNSUPPORTED"
        method = "UNKNOWN"

        if cat == "TEXT_STRUCTURED":
            text, ext_status, method, meta = extract_text_structured(data, ext, max_chars=settings.MAX_EXTRACTED_CHARS)
        elif cat == "HTML":
            text, ext_status, method, meta = extract_html(data, max_chars=settings.MAX_EXTRACTED_CHARS)
        elif cat == "PDF":
            text, ext_status, method, ocr_status, meta = extract_pdf(
                data, max_chars=settings.MAX_EXTRACTED_CHARS, max_pages=settings.MAX_PDF_PAGES
            )
        elif cat == "WORD":
            text, ext_status, method, meta = extract_docx(data, max_chars=settings.MAX_EXTRACTED_CHARS)
        elif cat == "POWERPOINT":
            text, ext_status, method, meta = extract_pptx(
                data, max_chars=settings.MAX_EXTRACTED_CHARS, max_slides=settings.MAX_SLIDES
            )
        elif cat == "EXCEL":
            text, ext_status, method, meta = extract_xlsx(
                data, max_chars=settings.MAX_EXTRACTED_CHARS, max_sheets=settings.MAX_SHEETS
            )
        elif cat == "OPENDOCUMENT":
            text, ext_status, method, meta = extract_opendocument(data, max_chars=settings.MAX_EXTRACTED_CHARS)
        elif cat == "RTF":
            text, ext_status, method, meta = extract_rtf(data, max_chars=settings.MAX_EXTRACTED_CHARS)
        elif cat == "EMAIL":
            text, ext_status, method, meta = extract_email(data, ext, max_chars=settings.MAX_EXTRACTED_CHARS)
        elif cat == "IMAGE_OCR":
            text, ext_status, method, ocr_status, meta = extract_image_ocr(
                data, ocr_enabled=settings.OCR_ENABLED, max_chars=settings.MAX_EXTRACTED_CHARS
            )
        elif cat == "LEGACY_OFFICE":
            conv_bytes, c_status, c_method, c_meta = convert_legacy_office(
                data, ext, lib_path=settings.LIBREOFFICE_PATH, enabled=settings.LIBREOFFICE_CONVERSION_ENABLED
            )
            if conv_bytes is None:
                ext_status, method, meta = c_status, c_method, c_meta
            else:
                if ext == ".doc":
                    text, ext_status, method, meta = extract_docx(conv_bytes, max_chars=settings.MAX_EXTRACTED_CHARS)
                elif ext == ".ppt":
                    text, ext_status, method, meta = extract_pptx(conv_bytes, max_chars=settings.MAX_EXTRACTED_CHARS)
                elif ext == ".xls":
                    text, ext_status, method, meta = extract_xlsx(conv_bytes, max_chars=settings.MAX_EXTRACTED_CHARS)
                method = f"{c_method}->{method}"

        # NEVER mark failed/corrupted/encrypted/unsupported extractions as CLEAN!
        if ext_status in {"CORRUPTED", "EXTRACTION_FAILED", "PASSWORD_PROTECTED", "UNSUPPORTED"} or not text.strip():
            note = meta.get("error") or meta.get("note") or "No readable text could be extracted."
            return {
                "document_id": document_id,
                "original_filename": safe_name,
                "detected_mime": content_type or "application/octet-stream",
                "extension": ext,
                "file_size": len(data),
                "file_hash": file_hash,
                "extraction_status": ext_status,
                "extraction_method": method,
                "ocr_status": ocr_status,
                "scan_status": "INCOMPLETE_SCAN",
                "risk_score": 0.0,
                "risk_level": "UNKNOWN",
                "policy_decision": "FLAG",
                "extracted_text": "",
                "findings": [],
                "explanation": f"Incomplete scan ({ext_status}): {note}. Not reported as clean.",
                "metadata": meta,
                "scan_duration_ms": round((time.perf_counter() - t0) * 1000, 2),
            }

        # Scan extracted text (bounded safely to preprocessor limit per chunk) through 4-layer engine as UNTRUSTED_DOCUMENT!
        # Evaluate sliding chunks if document exceeds prompt limit so hidden payloads deep inside aren't missed.
        chunk_size = max(1000, settings.MAX_PROMPT_CHARS - 200)
        chunks: List[str] = [text[i : i + chunk_size] for i in range(0, len(text), chunk_size)][:10]

        worst_eval = None
        all_findings: List[Dict[str, Any]] = []
        seen_f = set()
        for ch_idx, chunk in enumerate(chunks):
            ev = self.policy_engine.evaluate(
                chunk,
                source_type=SourceType.UNTRUSTED_DOCUMENT,
                allow_sanitization=False,
            )
            for f in ev.detection_summary.findings:
                key = (f.finding_id, f.matched_indicator or "")
                if key not in seen_f:
                    seen_f.add(key)
                    fd = f.model_dump()
                    fd["location"] = f"chunk_{ch_idx + 1}:{f.location or ''}"
                    all_findings.append(fd)
            if worst_eval is None or ev.risk.final_score > worst_eval.risk.final_score:
                worst_eval = ev
            if ev.policy_decision == PolicyDecisionType.BLOCK:
                worst_eval = ev
                break

        assert worst_eval is not None
        return {
            "document_id": document_id,
            "original_filename": safe_name,
            "detected_mime": content_type or "application/octet-stream",
            "extension": ext,
            "file_size": len(data),
            "file_hash": file_hash,
            "extraction_status": ext_status,
            "extraction_method": method,
            "ocr_status": ocr_status,
            "scan_status": "COMPLETED",
            "risk_score": worst_eval.risk.final_score,
            "risk_level": worst_eval.risk.risk_level,
            "policy_decision": worst_eval.policy_decision.value,
            "extracted_text": text[:50000],
            "findings": all_findings,
            "explanation": worst_eval.explanation,
            "metadata": meta,
            "scan_duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
