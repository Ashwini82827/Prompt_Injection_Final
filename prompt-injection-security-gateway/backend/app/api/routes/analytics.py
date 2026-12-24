from collections import Counter
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.dependencies.auth import get_current_user
from app.database import get_db
from app.models.entities import Application, DetectionFinding, DocumentScan, SecurityRequest, User

router = APIRouter(tags=["Analytics"])


@router.get("/analytics/overview")
def analytics_overview(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    total = db.query(func.count(SecurityRequest.id)).scalar() or 0
    decisions_raw = (
        db.query(SecurityRequest.policy_decision, func.count(SecurityRequest.id))
        .group_by(SecurityRequest.policy_decision)
        .all()
    )
    decisions = {k: int(v) for k, v in decisions_raw}
    risk_raw = (
        db.query(SecurityRequest.risk_level, func.count(SecurityRequest.id))
        .group_by(SecurityRequest.risk_level)
        .all()
    )
    risk_dist = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
    for k, v in risk_raw:
        if k in risk_dist:
            risk_dist[k] = int(v)

    avg_risk = float(db.query(func.avg(SecurityRequest.risk_score)).scalar() or 0.0)
    pending_approvals = (
        db.query(func.count(SecurityRequest.id))
        .filter(SecurityRequest.approval_status == "PENDING")
        .scalar()
        or 0
    )
    total_docs = db.query(func.count(DocumentScan.id)).scalar() or 0

    recent_rows = (
        db.query(SecurityRequest)
        .order_by(SecurityRequest.created_at.desc())
        .limit(8)
        .all()
    )
    high_risk_rows = (
        db.query(SecurityRequest)
        .filter(SecurityRequest.risk_level == "HIGH")
        .order_by(SecurityRequest.created_at.desc())
        .limit(5)
        .all()
    )
    top_patterns = (
        db.query(DetectionFinding.category, func.count(DetectionFinding.id).label("cnt"))
        .group_by(DetectionFinding.category)
        .order_by(func.count(DetectionFinding.id).desc())
        .limit(6)
        .all()
    )
    app_activity = (
        db.query(Application.name, func.count(SecurityRequest.id))
        .join(SecurityRequest, SecurityRequest.application_id == Application.id)
        .group_by(Application.name)
        .all()
    )

    return {
        "total_requests": int(total),
        "allowed_requests": decisions.get("ALLOW", 0),
        "flagged_requests": decisions.get("FLAG", 0),
        "blocked_requests": decisions.get("BLOCK", 0),
        "sanitized_requests": decisions.get("SANITIZE", 0),
        "pending_approvals": int(pending_approvals),
        "total_documents_scanned": int(total_docs),
        "average_risk_score": round(avg_risk, 2),
        "risk_distribution": risk_dist,
        "decision_counts": decisions,
        "top_patterns": [{"category": c, "count": int(cnt)} for c, cnt in top_patterns],
        "application_activity": [{"application": n, "count": int(cnt)} for n, cnt in app_activity],
        "recent_activity": [
            {
                "request_id": r.request_id,
                "created_at": r.created_at.isoformat(),
                "source_type": r.source_type,
                "risk_score": r.risk_score,
                "risk_level": r.risk_level,
                "policy_decision": r.policy_decision,
                "provider_forwarded": r.provider_forwarded,
            }
            for r in recent_rows
        ],
        "high_risk_events": [
            {
                "request_id": r.request_id,
                "created_at": r.created_at.isoformat(),
                "risk_score": r.risk_score,
                "policy_decision": r.policy_decision,
                "source_type": r.source_type,
            }
            for r in high_risk_rows
        ],
    }


@router.get("/analytics/trends")
def analytics_trends(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    rows = db.query(SecurityRequest).filter(SecurityRequest.created_at >= since).all()
    buckets = {}
    for r in rows:
        key = r.created_at.strftime("%Y-%m-%d %H:00")
        b = buckets.setdefault(key, {"hour": key, "total": 0, "ALLOW": 0, "FLAG": 0, "BLOCK": 0, "SANITIZE": 0})
        b["total"] += 1
        b[r.policy_decision] = b.get(r.policy_decision, 0) + 1
    return {"series": [buckets[k] for k in sorted(buckets.keys())]}


@router.get("/analytics/detection")
def analytics_detection(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    findings = db.query(DetectionFinding).all()
    by_layer = Counter(f.layer for f in findings)
    by_severity = Counter(f.severity for f in findings)
    by_category = Counter(f.category for f in findings)
    return {
        "total_findings": len(findings),
        "by_layer": dict(by_layer),
        "by_severity": dict(by_severity),
        "by_category": dict(by_category),
    }
