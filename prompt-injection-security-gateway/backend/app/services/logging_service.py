import hashlib
from typing import Optional
from sqlalchemy.orm import Session

from app.models.entities import (
    AuditLog,
    DetectionFinding,
    RiskAssessment,
    SanitizationRecord,
    SecurityRequest,
)
from app.schemas.security import PolicyEvaluationResult, SourceType


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def record_security_transaction(
    db: Session,
    request_id: str,
    evaluation: PolicyEvaluationResult,
    source_type: SourceType,
    application_id: Optional[int],
    client_ip: Optional[str],
    processing_ms: float,
    provider_forwarded: bool,
    llm_provider: Optional[str] = None,
    llm_model: Optional[str] = None,
    llm_response_preview: Optional[str] = None,
) -> SecurityRequest:
    """Persist full security evaluation transaction atomically to PostgreSQL."""
    orig = evaluation.preprocess_result.original_prompt or ""
    norm = evaluation.preprocess_result.normalized_prompt or ""
    san = evaluation.sanitization

    san_status = "NONE"
    if san.attempted or san.succeeded:
        san_status = "SANITIZED" if san.succeeded else "FAILED"

    req_row = SecurityRequest(
        request_id=request_id,
        application_id=application_id,
        source_type=source_type.value,
        client_ip=client_ip,
        prompt_hash=sha256_text(orig),
        original_prompt=orig,
        normalized_prompt=norm,
        risk_score=evaluation.risk.final_score,
        risk_level=evaluation.risk.risk_level,
        policy_decision=evaluation.policy_decision.value,
        action_taken=evaluation.action_taken,
        approval_status=evaluation.approval_status,
        sanitization_status=san_status,
        provider_forwarded=provider_forwarded,
        llm_provider=llm_provider,
        llm_model=llm_model,
        llm_response_preview=(llm_response_preview[:2000] if llm_response_preview else None),
        ml_label=evaluation.detection_summary.ml_result.label,
        ml_confidence=evaluation.detection_summary.ml_result.confidence,
        processing_ms=round(processing_ms, 2),
    )
    db.add(req_row)
    db.flush()

    for f in evaluation.detection_summary.findings:
        db.add(
            DetectionFinding(
                request_id=request_id,
                finding_id=f.finding_id,
                layer=f.layer,
                category=f.category,
                severity=f.severity.value,
                confidence=f.confidence,
                matched_indicator=f.matched_indicator[:500] if f.matched_indicator else None,
                location=f.location,
                explanation=f.explanation,
            )
        )

    db.add(
        RiskAssessment(
            request_id=request_id,
            rule_score=evaluation.risk.rule_score,
            ml_score=evaluation.risk.ml_score,
            structural_score=evaluation.risk.structural_score,
            trust_penalty=evaluation.risk.trust_penalty,
            final_score=evaluation.risk.final_score,
            weights_used=evaluation.risk.weights_used,
            mandatory_override=evaluation.risk.mandatory_override,
            explanation=evaluation.risk.explanation,
        )
    )

    if san.attempted or san.succeeded:
        db.add(
            SanitizationRecord(
                request_id=request_id,
                sanitized_prompt=san.sanitized_prompt or "",
                transformations=[t.model_dump() for t in san.transformations],
                rescan_score=san.rescan_score if san.rescan_score is not None else evaluation.risk.final_score,
                rescan_decision=(san.rescan_decision.value if san.rescan_decision else evaluation.policy_decision.value),
                succeeded=san.succeeded,
            )
        )

    db.commit()
    db.refresh(req_row)
    return req_row


def write_audit_log(db: Session, actor: str, event_type: str, target_resource: str | None = None, details: dict | None = None) -> None:
    db.add(AuditLog(actor=actor, event_type=event_type, target_resource=target_resource, details=details or {}))
    db.commit()
