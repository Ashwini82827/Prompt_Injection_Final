from fastapi import APIRouter

from app.api.dependencies.auth import get_redis_status
from app.config import get_settings
from app.database import check_database_health
from app.detection.ml_detector import ml_classifier_service
from app.services.llm_provider import get_llm_provider

router = APIRouter(tags=["Health"])


@router.get("/health")
def health():
    db_ok, db_err = check_database_health()
    return {
        "status": "ok" if db_ok else "degraded",
        "database_connected": db_ok,
        "database_error": db_err,
    }


@router.get("/status")
def status():
    settings = get_settings()
    db_ok, db_err = check_database_health()
    redis_ok, redis_msg = get_redis_status()
    llm = get_llm_provider()
    ml_classifier_service._ensure_loaded()
    return {
        "app_name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
        "postgresql": {"connected": db_ok, "error": db_err},
        "redis": {"connected": redis_ok, "status": redis_msg},
        "llm_provider": {
            "provider": settings.LLM_PROVIDER,
            "model": settings.LLM_MODEL,
            "configured": llm.is_configured(),
            "mode": "LIVE" if llm.is_configured() else "TEST_MODE_NO_CREDENTIALS",
        },
        "ml_classifier": {
            "status": ml_classifier_service._status,
            "model_name": settings.ML_MODEL_NAME,
            "model_version": ml_classifier_service._model_version,
            "is_finetuned": ml_classifier_service._is_finetuned,
        },
    }
