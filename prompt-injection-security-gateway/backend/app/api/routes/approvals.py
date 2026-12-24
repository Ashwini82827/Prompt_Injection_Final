from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.dependencies.auth import require_roles
from app.api.routes.gateway import _load_configured_policy_engine
from app.database import get_db
from app.models.entities import Application, ApprovalRecord, SecurityRequest, User
from app.schemas.security import PolicyDecisionType, SourceType
from app.services.llm_provider import get_llm_provider
from app.services.logging_service import write_audit_log

router = APIRouter(tags=["Pending Approvals"])


class ApprovalActionRequest(BaseModel):
    comments: Optional[str] = None


@router.get("/approvals")
def list_approvals(
    status_filter: str = "PENDING",
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityRequest)
    if status_filter.upper() != "ALL":
        q = q.filter(SecurityRequest.approval_status == status_filter.upper())
    else:
        q = q.filter(SecurityRequest.approval_status.in_(["PENDING", "APPROVED", "REJECTED"]))
    rows = q.order_by(SecurityRequest.created_at.desc()).limit(100).all()
    return [
        {
            "request_id": r.request_id,
            "created_at": r.created_at.isoformat(),
            "source_type": r.source_type,
            "risk_score": r.risk_score,
            "risk_level": r.risk_level,
            "policy_decision": r.policy_decision,
            "approval_status": r.approval_status,
            "original_prompt": r.original_prompt,
            "findings": [
                {
                    "finding_id": f.finding_id,
                    "layer": f.layer,
                    "category": f.category,
                    "severity": f.severity,
                    "explanation": f.explanation,
                }
                for f in r.findings
            ],
        }
        for r in rows
    ]


@router.post("/approvals/{request_id}/approve")
def approve_request(
    request_id: str,
    payload: ApprovalActionRequest,
    reviewer: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    req = db.query(SecurityRequest).filter(SecurityRequest.request_id == request_id).first()
    if not req:
        raise HTTPException(status_code=404, detail="Request not found.")
    if req.approval_status != "PENDING":
        raise HTTPException(status_code=409, detail=f"Request already handled (status={req.approval_status}).")

    # CRITICAL SECURITY REQUIREMENT: Revalidate before forwarding after approval!
    app_row = db.query(Application).filter(Application.id == req.application_id).first() if req.application_id else None
    policy_engine = _load_configured_policy_engine(db, app_row)
    src = SourceType(req.source_type) if req.source_type in SourceType._value2member_map_ else SourceType.UNTRUSTED_USER
    reval = policy_engine.evaluate(req.original_prompt or "", source_type=src)

    if reval.policy_decision == PolicyDecisionType.BLOCK or reval.detection_summary.has_mandatory_block:
        req.approval_status = "REJECTED"
        req.action_taken = "BLOCKED_ON_APPROVAL_REVALIDATION"
        db.add(ApprovalRecord(
            request_id=request_id,
            reviewer_username=reviewer.username,
            decision="REJECTED",
            comments="Automatic block during mandatory post-approval security revalidation.",
            revalidation_decision=reval.policy_decision.value,
            revalidation_score=reval.risk.final_score,
        ))
        db.commit()
        write_audit_log(db, reviewer.username, "APPROVAL_BLOCKED_REVALIDATION", request_id)
        raise HTTPException(
            status_code=409,
            detail="Request failed mandatory security revalidation and was blocked instead of forwarded.",
        )

    # Forward revalidated prompt to LLM
    forward_prompt = reval.effective_prompt or req.original_prompt or ""
    llm = get_llm_provider()
    llm_res = llm.generate(forward_prompt)

    req.approval_status = "APPROVED"
    req.action_taken = "APPROVED_AND_FORWARDED"
    req.provider_forwarded = True
    req.llm_provider = llm_res.provider
    req.llm_model = llm_res.model
    req.llm_response_preview = llm_res.text[:2000] if llm_res.text else None

    db.add(ApprovalRecord(
        request_id=request_id,
        reviewer_username=reviewer.username,
        decision="APPROVED",
        comments=payload.comments,
        revalidation_decision=reval.policy_decision.value,
        revalidation_score=reval.risk.final_score,
    ))
    db.commit()
    write_audit_log(db, reviewer.username, "REQUEST_APPROVED", request_id)
    return {
        "request_id": request_id,
        "approval_status": "APPROVED",
        "revalidation_decision": reval.policy_decision.value,
        "revalidation_score": reval.risk.final_score,
        "llm_response": {
            "success": llm_res.success,
            "model": llm_res.model,
            "text": llm_res.text,
            "error": llm_res.error,
            "is_test_mode": llm_res.is_test_mode,
        },
    }


@router.post("/approvals/{request_id}/reject")
def reject_request(
    request_id: str,
    payload: ApprovalActionRequest,
    reviewer: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    req = db.query(SecurityRequest).filter(SecurityRequest.request_id == request_id).first()
    if not req:
        raise HTTPException(status_code=404, detail="Request not found.")
    if req.approval_status != "PENDING":
        raise HTTPException(status_code=409, detail=f"Request already handled (status={req.approval_status}).")

    req.approval_status = "REJECTED"
    req.action_taken = "REJECTED_BY_REVIEWER"
    req.provider_forwarded = False

    db.add(ApprovalRecord(
        request_id=request_id,
        reviewer_username=reviewer.username,
        decision="REJECTED",
        comments=payload.comments,
    ))
    db.commit()
    write_audit_log(db, reviewer.username, "REQUEST_REJECTED", request_id)
    return {"request_id": request_id, "approval_status": "REJECTED"}
