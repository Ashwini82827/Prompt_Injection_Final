from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.dependencies.auth import get_current_user, require_roles
from app.database import get_db
from app.models.entities import DetectionFeedback, User
from app.services.feedback_service import submit_feedback
from app.services.logging_service import write_audit_log

router = APIRouter(tags=["Feedback"])


class FeedbackRequest(BaseModel):
    request_id: str
    feedback_type: str = Field(description="CORRECT_DETECTION | FALSE_POSITIVE | UNCERTAIN")
    comments: Optional[str] = Field(default=None, max_length=1000)


@router.post("/feedback")
def create_feedback(
    payload: FeedbackRequest,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    try:
        row = submit_feedback(db, payload.request_id, user.username, payload.feedback_type, payload.comments)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    write_audit_log(db, user.username, "FEEDBACK_SUBMITTED", payload.request_id, {"feedback_type": row.feedback_type})
    return {
        "id": row.id,
        "request_id": row.request_id,
        "reviewer": row.reviewer,
        "original_decision": row.original_decision,
        "feedback_type": row.feedback_type,
        "created_at": row.created_at.isoformat(),
    }


@router.get("/feedback")
def list_feedback(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(DetectionFeedback).order_by(DetectionFeedback.created_at.desc()).limit(100).all()
    counts = {"CORRECT_DETECTION": 0, "FALSE_POSITIVE": 0, "UNCERTAIN": 0}
    for r in rows:
        counts[r.feedback_type] = counts.get(r.feedback_type, 0) + 1
    return {
        "summary": counts,
        "items": [
            {
                "id": r.id,
                "request_id": r.request_id,
                "reviewer": r.reviewer,
                "original_decision": r.original_decision,
                "feedback_type": r.feedback_type,
                "comments": r.comments,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }
