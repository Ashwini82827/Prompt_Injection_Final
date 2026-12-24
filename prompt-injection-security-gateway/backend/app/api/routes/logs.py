import csv
import io
import json
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.dependencies.auth import get_current_user
from app.database import get_db
from app.models.entities import Application, SecurityRequest, User
from app.security.authorization import can_view_raw_content

router = APIRouter(tags=["Security Logs"])


def _csv_safe(val: object) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


@router.get("/logs/export")
def export_logs(
    format: str = Query(default="json", pattern="^(csv|json)$"),
    decision: Optional[str] = None,
    risk_level: Optional[str] = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityRequest)
    if decision and decision.upper() != "ALL":
        q = q.filter(SecurityRequest.policy_decision == decision.upper())
    if risk_level and risk_level.upper() != "ALL":
        q = q.filter(SecurityRequest.risk_level == risk_level.upper())
    rows = q.order_by(SecurityRequest.created_at.desc()).limit(2000).all()

    show_raw = can_view_raw_content(user.role)
    items = [
        {
            "request_id": r.request_id,
            "created_at": r.created_at.isoformat(),
            "source_type": r.source_type,
            "risk_score": r.risk_score,
            "risk_level": r.risk_level,
            "policy_decision": r.policy_decision,
            "action_taken": r.action_taken,
            "approval_status": r.approval_status,
            "sanitization_status": r.sanitization_status,
            "provider_forwarded": r.provider_forwarded,
            "prompt_hash": r.prompt_hash,
            "prompt_preview": (r.original_prompt[:180] if (show_raw and r.original_prompt) else "[REDACTED]"),
            "processing_ms": r.processing_ms,
        }
        for r in rows
    ]

    if format == "json":
        return Response(
            content=json.dumps(items, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="security_logs.json"'},
        )

    buf = io.StringIO()
    headers = list(items[0].keys()) if items else [
        "request_id", "created_at", "source_type", "risk_score", "risk_level",
        "policy_decision", "action_taken", "approval_status", "provider_forwarded", "prompt_hash",
    ]
    writer = csv.DictWriter(buf, fieldnames=headers)
    writer.writeheader()
    for item in items:
        writer.writerow({k: _csv_safe(v) for k, v in item.items()})
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="security_logs.csv"'},
    )


@router.get("/logs")
def list_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    search: Optional[str] = None,
    decision: Optional[str] = None,
    risk_level: Optional[str] = None,
    application_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityRequest)
    if decision and decision.upper() != "ALL":
        q = q.filter(SecurityRequest.policy_decision == decision.upper())
    if risk_level and risk_level.upper() != "ALL":
        q = q.filter(SecurityRequest.risk_level == risk_level.upper())
    if application_id:
        app_row = db.query(Application).filter(Application.app_id == application_id).first()
        if app_row:
            q = q.filter(SecurityRequest.application_id == app_row.id)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(
            (SecurityRequest.request_id.ilike(term))
            | (SecurityRequest.prompt_hash.ilike(term))
            | (SecurityRequest.original_prompt.ilike(term))
        )
    if date_from:
        try:
            q = q.filter(SecurityRequest.created_at >= datetime.fromisoformat(date_from))
        except ValueError:
            pass
    if date_to:
        try:
            q = q.filter(SecurityRequest.created_at <= datetime.fromisoformat(date_to))
        except ValueError:
            pass

    total = q.count()
    rows = (
        q.order_by(SecurityRequest.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    show_raw = can_view_raw_content(user.role)
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "request_id": r.request_id,
                "created_at": r.created_at.isoformat(),
                "source_type": r.source_type,
                "risk_score": r.risk_score,
                "risk_level": r.risk_level,
                "policy_decision": r.policy_decision,
                "action_taken": r.action_taken,
                "approval_status": r.approval_status,
                "sanitization_status": r.sanitization_status,
                "provider_forwarded": r.provider_forwarded,
                "llm_model": r.llm_model,
                "prompt_hash": r.prompt_hash,
                "prompt_preview": (r.original_prompt[:140] if (show_raw and r.original_prompt) else "[REDACTED]"),
                "processing_ms": r.processing_ms,
            }
            for r in rows
        ],
    }


@router.get("/logs/{request_id}")
def get_log_detail(
    request_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    r = db.query(SecurityRequest).filter(SecurityRequest.request_id == request_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Security request log not found.")
    show_raw = can_view_raw_content(user.role)
    return {
        "request_id": r.request_id,
        "created_at": r.created_at.isoformat(),
        "source_type": r.source_type,
        "client_ip": r.client_ip,
        "prompt_hash": r.prompt_hash,
        "original_prompt": r.original_prompt if show_raw else "[REDACTED - requires ADMIN/ANALYST role]",
        "normalized_prompt": r.normalized_prompt if show_raw else "[REDACTED]",
        "risk_score": r.risk_score,
        "risk_level": r.risk_level,
        "policy_decision": r.policy_decision,
        "action_taken": r.action_taken,
        "approval_status": r.approval_status,
        "sanitization_status": r.sanitization_status,
        "provider_forwarded": r.provider_forwarded,
        "llm_provider": r.llm_provider,
        "llm_model": r.llm_model,
        "llm_response_preview": r.llm_response_preview,
        "ml_label": r.ml_label,
        "ml_confidence": r.ml_confidence,
        "processing_ms": r.processing_ms,
        "findings": [
            {
                "finding_id": f.finding_id,
                "layer": f.layer,
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "matched_indicator": f.matched_indicator,
                "location": f.location,
                "explanation": f.explanation,
            }
            for f in r.findings
        ],
        "risk_assessment": (
            {
                "rule_score": r.risk_assessment.rule_score,
                "ml_score": r.risk_assessment.ml_score,
                "structural_score": r.risk_assessment.structural_score,
                "trust_penalty": r.risk_assessment.trust_penalty,
                "final_score": r.risk_assessment.final_score,
                "weights_used": r.risk_assessment.weights_used,
                "mandatory_override": r.risk_assessment.mandatory_override,
                "explanation": r.risk_assessment.explanation,
            }
            if r.risk_assessment
            else None
        ),
        "sanitization": (
            {
                "sanitized_prompt": r.sanitization_record.sanitized_prompt if show_raw else "[REDACTED]",
                "transformations": r.sanitization_record.transformations,
                "rescan_score": r.sanitization_record.rescan_score,
                "rescan_decision": r.sanitization_record.rescan_decision,
                "succeeded": r.sanitization_record.succeeded,
            }
            if r.sanitization_record
            else None
        ),
        "approvals": [
            {
                "reviewer": a.reviewer_username,
                "decision": a.decision,
                "comments": a.comments,
                "revalidation_decision": a.revalidation_decision,
                "revalidation_score": a.revalidation_score,
                "reviewed_at": a.reviewed_at.isoformat(),
            }
            for a in r.approval_records
        ],
    }
