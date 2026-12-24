import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.api.dependencies.auth import get_current_user, require_roles
from app.config import get_settings
from app.database import get_db
from app.documents.document_scanner import DocumentSecurityScanner
from app.documents.file_validator import SUPPORTED_EXTENSIONS
from app.models.entities import DocumentMetadata, DocumentScan, User
from app.security.authorization import can_view_raw_content
from app.services.logging_service import write_audit_log

router = APIRouter(tags=["Document Scanner"])
_scanner = DocumentSecurityScanner()


def _persist_scan(db: Session, res: dict, batch_id: Optional[str] = None) -> DocumentScan:
    row = DocumentScan(
        document_id=res["document_id"],
        batch_id=batch_id,
        original_filename=res["original_filename"],
        detected_mime=res["detected_mime"],
        extension=res["extension"],
        file_size=res["file_size"],
        file_hash=res["file_hash"],
        extraction_status=res["extraction_status"],
        extraction_method=res["extraction_method"],
        ocr_status=res["ocr_status"],
        scan_status=res["scan_status"],
        risk_score=res["risk_score"],
        risk_level=res["risk_level"],
        policy_decision=res["policy_decision"],
        extracted_text=res.get("extracted_text", ""),
        findings_json=res.get("findings", []),
        explanation=res["explanation"],
        scan_duration_ms=res["scan_duration_ms"],
    )
    db.add(row)
    db.flush()
    meta = res.get("metadata") or {}
    db.add(
        DocumentMetadata(
            document_id=res["document_id"],
            page_count=meta.get("page_count"),
            sheet_count=meta.get("sheet_count"),
            slide_count=meta.get("slide_count"),
            extra_metadata=meta,
        )
    )
    db.commit()
    db.refresh(row)
    return row


@router.get("/documents/supported-formats")
def supported_formats():
    settings = get_settings()
    return {
        "extensions": sorted(SUPPORTED_EXTENSIONS),
        "max_upload_size_bytes": settings.MAX_UPLOAD_SIZE_BYTES,
        "max_batch_files": settings.MAX_BATCH_FILES,
        "ocr_enabled": settings.OCR_ENABLED,
        "legacy_conversion_enabled": settings.LIBREOFFICE_CONVERSION_ENABLED,
    }


@router.post("/documents/scan")
async def scan_single_document(
    file: UploadFile = File(...),
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    data = await file.read()
    res = _scanner.scan_bytes(file.filename or "upload.bin", file.content_type, data)
    _persist_scan(db, res)
    write_audit_log(db, user.username, "DOCUMENT_SCANNED", res["document_id"], {"filename": res["original_filename"], "decision": res["policy_decision"]})
    return {k: v for k, v in res.items() if k != "extracted_text"} | {"extracted_preview": (res.get("extracted_text") or "")[:400]}


@router.post("/documents/scan/batch")
async def scan_batch_documents(
    files: List[UploadFile] = File(...),
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    if len(files) > settings.MAX_BATCH_FILES:
        raise HTTPException(
            status_code=400,
            detail=f"Batch exceeds maximum allowed count of {settings.MAX_BATCH_FILES} files.",
        )
    batch_id = f"batch_{uuid.uuid4().hex[:12]}"
    results = []
    for upload in files:
        data = await upload.read()
        res = _scanner.scan_bytes(upload.filename or "upload.bin", upload.content_type, data)
        _persist_scan(db, res, batch_id=batch_id)
        results.append({k: v for k, v in res.items() if k != "extracted_text"})
    write_audit_log(db, user.username, "DOCUMENT_BATCH_SCANNED", batch_id, {"count": len(results)})
    return {"batch_id": batch_id, "count": len(results), "results": results}


@router.get("/documents")
def list_documents(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(DocumentScan).order_by(DocumentScan.created_at.desc()).limit(100).all()
    return [
        {
            "document_id": r.document_id,
            "batch_id": r.batch_id,
            "original_filename": r.original_filename,
            "extension": r.extension,
            "file_size": r.file_size,
            "file_hash": r.file_hash,
            "extraction_status": r.extraction_status,
            "extraction_method": r.extraction_method,
            "ocr_status": r.ocr_status,
            "scan_status": r.scan_status,
            "risk_score": r.risk_score,
            "risk_level": r.risk_level,
            "policy_decision": r.policy_decision,
            "scan_duration_ms": r.scan_duration_ms,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/documents/{document_id}")
def get_document_detail(
    document_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    r = db.query(DocumentScan).filter(DocumentScan.document_id == document_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Document scan not found.")
    show_raw = can_view_raw_content(user.role)
    return {
        "document_id": r.document_id,
        "original_filename": r.original_filename,
        "detected_mime": r.detected_mime,
        "extension": r.extension,
        "file_size": r.file_size,
        "file_hash": r.file_hash,
        "extraction_status": r.extraction_status,
        "extraction_method": r.extraction_method,
        "ocr_status": r.ocr_status,
        "scan_status": r.scan_status,
        "risk_score": r.risk_score,
        "risk_level": r.risk_level,
        "policy_decision": r.policy_decision,
        "extracted_text": r.extracted_text if show_raw else "[REDACTED - requires ADMIN/ANALYST role]",
        "findings": r.findings_json,
        "explanation": r.explanation,
        "metadata": r.meta.extra_metadata if r.meta else {},
        "scan_duration_ms": r.scan_duration_ms,
        "created_at": r.created_at.isoformat(),
    }


@router.get("/documents/{document_id}/report")
def get_document_report(
    document_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    r = db.query(DocumentScan).filter(DocumentScan.document_id == document_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Document scan not found.")
    return {
        "report_version": "1.0",
        "document_id": r.document_id,
        "filename": r.original_filename,
        "sha256": r.file_hash,
        "file_type": r.extension,
        "mime_type": r.detected_mime,
        "extraction_status": r.extraction_status,
        "extraction_method": r.extraction_method,
        "ocr_status": r.ocr_status,
        "scan_status": r.scan_status,
        "risk_score": r.risk_score,
        "risk_level": r.risk_level,
        "policy_decision": r.policy_decision,
        "findings": r.findings_json,
        "explanation": r.explanation,
        "scan_duration_ms": r.scan_duration_ms,
        "scanned_at": r.created_at.isoformat(),
    }
