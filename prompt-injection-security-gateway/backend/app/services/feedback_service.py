from sqlalchemy.orm import Session

from app.models.entities import DetectionFeedback, SecurityRequest


def submit_feedback(
    db: Session,
    request_id: str,
    reviewer: str,
    feedback_type: str,
    comments: str | None = None,
) -> DetectionFeedback:
    """
    Record authorized reviewer feedback for controlled future model/rule evaluation.
    Never modifies production model weights or live policies automatically.
    """
    req = db.query(SecurityRequest).filter(SecurityRequest.request_id == request_id).first()
    if req is None:
        raise ValueError(f"Security request '{request_id}' not found.")

    clean_type = feedback_type.upper()
    if clean_type not in {"CORRECT_DETECTION", "FALSE_POSITIVE", "UNCERTAIN"}:
        raise ValueError("feedback_type must be CORRECT_DETECTION, FALSE_POSITIVE, or UNCERTAIN.")

    row = DetectionFeedback(
        request_id=request_id,
        reviewer=reviewer,
        original_decision=req.policy_decision,
        feedback_type=clean_type,
        comments=comments,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row
