from typing import Dict
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.dependencies.auth import get_current_user, require_roles
from app.config import get_settings
from app.database import get_db
from app.models.entities import ApplicationSetting, User
from app.services.logging_service import write_audit_log

router = APIRouter(tags=["Settings"])

EDITABLE_KEYS = {
    "ALLOW_MAX_SCORE",
    "FLAG_MAX_SCORE",
    "BLOCK_MIN_SCORE",
    "DEFAULT_FLAG_MODE",
    "WEIGHT_RULE",
    "WEIGHT_ML",
    "WEIGHT_STRUCTURAL",
    "WEIGHT_TRUST",
    "RETENTION_DAYS",
}


class SettingsUpdateRequest(BaseModel):
    updates: Dict[str, str]


@router.get("/settings")
def get_gateway_settings(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    settings = get_settings()
    stored = {r.setting_key: r.setting_value for r in db.query(ApplicationSetting).all()}
    return {
        "editable": {
            "ALLOW_MAX_SCORE": stored.get("ALLOW_MAX_SCORE", str(settings.ALLOW_MAX_SCORE)),
            "FLAG_MAX_SCORE": stored.get("FLAG_MAX_SCORE", str(settings.FLAG_MAX_SCORE)),
            "BLOCK_MIN_SCORE": stored.get("BLOCK_MIN_SCORE", str(settings.BLOCK_MIN_SCORE)),
            "DEFAULT_FLAG_MODE": stored.get("DEFAULT_FLAG_MODE", settings.DEFAULT_FLAG_MODE),
            "WEIGHT_RULE": stored.get("WEIGHT_RULE", str(settings.WEIGHT_RULE)),
            "WEIGHT_ML": stored.get("WEIGHT_ML", str(settings.WEIGHT_ML)),
            "WEIGHT_STRUCTURAL": stored.get("WEIGHT_STRUCTURAL", str(settings.WEIGHT_STRUCTURAL)),
            "WEIGHT_TRUST": stored.get("WEIGHT_TRUST", str(settings.WEIGHT_TRUST)),
            "RETENTION_DAYS": stored.get("RETENTION_DAYS", "90"),
        },
        "environment": {
            "llm_provider": settings.LLM_PROVIDER,
            "llm_model": settings.LLM_MODEL,
            "llm_api_key_configured": bool(settings.LLM_API_KEY and settings.LLM_API_KEY != "your_api_key_here"),
            "ml_model_name": settings.ML_MODEL_NAME,
            "ml_enabled": settings.ML_ENABLED,
            "ocr_enabled": settings.OCR_ENABLED,
            "rate_limit_per_minute": settings.RATE_LIMIT_PER_MINUTE,
        },
    }


@router.patch("/settings")
def update_gateway_settings(
    payload: SettingsUpdateRequest,
    admin: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    applied = {}
    for k, v in payload.updates.items():
        if k not in EDITABLE_KEYS:
            raise HTTPException(status_code=400, detail=f"Setting '{k}' is not editable via API.")
        if k == "DEFAULT_FLAG_MODE" and v not in ("HOLD_FOR_APPROVAL", "MONITOR_ONLY"):
            raise HTTPException(status_code=400, detail="DEFAULT_FLAG_MODE must be HOLD_FOR_APPROVAL or MONITOR_ONLY.")
        existing = db.query(ApplicationSetting).filter(ApplicationSetting.setting_key == k).first()
        if existing:
            existing.setting_value = str(v)
        else:
            db.add(ApplicationSetting(setting_key=k, setting_value=str(v)))
        applied[k] = str(v)
    db.commit()
    write_audit_log(db, admin.username, "SETTINGS_UPDATED", "application_settings", applied)
    return {"updated": applied}
