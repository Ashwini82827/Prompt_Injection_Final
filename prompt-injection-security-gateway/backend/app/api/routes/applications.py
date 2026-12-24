import uuid
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.dependencies.auth import get_current_user, require_roles
from app.database import get_db
from app.models.entities import ApiKey, Application, User
from app.security.api_keys import generate_api_key
from app.services.logging_service import write_audit_log

router = APIRouter(tags=["Applications"])


class CreateAppRequest(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    description: Optional[str] = Field(default=None, max_length=500)
    flag_mode: str = Field(default="HOLD_FOR_APPROVAL")
    allow_max: int = Field(default=30, ge=0, le=99)
    flag_max: int = Field(default=70, ge=1, le=99)
    block_min: int = Field(default=71, ge=1, le=100)


class PatchAppRequest(BaseModel):
    status: Optional[str] = None
    flag_mode: Optional[str] = None
    allow_max: Optional[int] = Field(default=None, ge=0, le=99)
    flag_max: Optional[int] = Field(default=None, ge=1, le=99)
    block_min: Optional[int] = Field(default=None, ge=1, le=100)
    revoke_key_id: Optional[str] = None


@router.get("/applications")
def list_applications(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    apps = db.query(Application).order_by(Application.created_at.desc()).all()
    return [
        {
            "app_id": a.app_id,
            "name": a.name,
            "description": a.description,
            "status": a.status,
            "flag_mode": a.flag_mode,
            "allow_max": a.allow_max,
            "flag_max": a.flag_max,
            "block_min": a.block_min,
            "created_at": a.created_at.isoformat(),
            "keys": [
                {
                    "key_id": k.key_id,
                    "key_prefix": k.key_prefix,
                    "is_revoked": k.is_revoked,
                    "created_at": k.created_at.isoformat(),
                }
                for k in a.api_keys
            ],
        }
        for a in apps
    ]


@router.post("/applications", status_code=status.HTTP_201_CREATED)
def create_application(
    payload: CreateAppRequest,
    admin: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    if db.query(Application).filter(Application.name == payload.name.strip()).first():
        raise HTTPException(status_code=409, detail="Application name already exists.")
    if payload.allow_max >= payload.flag_max or payload.block_min <= payload.flag_max:
        raise HTTPException(status_code=400, detail="Thresholds must satisfy allow_max < flag_max < block_min.")

    app_row = Application(
        app_id=f"app_{uuid.uuid4().hex[:12]}",
        name=payload.name.strip(),
        description=payload.description,
        status="ACTIVE",
        flag_mode=payload.flag_mode if payload.flag_mode in ("HOLD_FOR_APPROVAL", "MONITOR_ONLY") else "HOLD_FOR_APPROVAL",
        allow_max=payload.allow_max,
        flag_max=payload.flag_max,
        block_min=payload.block_min,
    )
    db.add(app_row)
    db.flush()

    plaintext, prefix, key_hash = generate_api_key()
    key_row = ApiKey(
        key_id=f"key_{uuid.uuid4().hex[:12]}",
        application_id=app_row.id,
        key_prefix=prefix,
        key_hash=key_hash,
    )
    db.add(key_row)
    db.commit()
    write_audit_log(db, admin.username, "APPLICATION_CREATED", app_row.app_id, {"name": app_row.name})
    return {
        "app_id": app_row.app_id,
        "name": app_row.name,
        "status": app_row.status,
        "api_key_once": plaintext,
        "key_id": key_row.key_id,
        "warning": "Store this API key safely; it will not be shown again.",
    }


@router.patch("/applications/{application_id}")
def patch_application(
    application_id: str,
    payload: PatchAppRequest,
    admin: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    app_row = db.query(Application).filter(Application.app_id == application_id).first()
    if not app_row:
        raise HTTPException(status_code=404, detail="Application not found.")
    if payload.status and payload.status.upper() in ("ACTIVE", "SUSPENDED"):
        app_row.status = payload.status.upper()
    if payload.flag_mode and payload.flag_mode.upper() in ("HOLD_FOR_APPROVAL", "MONITOR_ONLY"):
        app_row.flag_mode = payload.flag_mode.upper()
    if payload.allow_max is not None:
        app_row.allow_max = payload.allow_max
    if payload.flag_max is not None:
        app_row.flag_max = payload.flag_max
    if payload.block_min is not None:
        app_row.block_min = payload.block_min
    if payload.revoke_key_id:
        key_row = db.query(ApiKey).filter(
            ApiKey.key_id == payload.revoke_key_id, ApiKey.application_id == app_row.id
        ).first()
        if key_row:
            key_row.is_revoked = True
            key_row.revoked_at = datetime.now(timezone.utc)
    db.commit()
    write_audit_log(db, admin.username, "APPLICATION_UPDATED", app_row.app_id, payload.model_dump(exclude_none=True))
    return {"app_id": app_row.app_id, "status": app_row.status, "flag_mode": app_row.flag_mode}
