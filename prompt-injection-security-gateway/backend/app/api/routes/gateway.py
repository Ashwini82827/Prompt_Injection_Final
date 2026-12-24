import time
import uuid
from typing import Any, Dict, Optional
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.dependencies.auth import resolve_gateway_principal
from app.config import get_settings
from app.core.policy_engine import PolicyEngine
from app.core.risk_scoring import RiskScoringEngine
from app.database import get_db
from app.models.entities import Application, ApplicationSetting, User
from app.schemas.security import FlagMode, SourceType
from app.services.llm_provider import get_llm_provider
from app.services.logging_service import record_security_transaction

router = APIRouter(tags=["Gateway & Analysis"])


class GatewayRequest(BaseModel):
    prompt: str = Field(..., description="Untrusted prompt text to evaluate and protect.")
    application_id: Optional[str] = Field(default=None, description="Optional application ID when called from Playground.")
    source_type: Optional[SourceType] = Field(
        default=None,
        description="Requested source context (server restricts TRUSTED_* labels for external callers).",
    )
    allow_sanitization: bool = True
    system_instruction: Optional[str] = Field(default=None, max_length=2000)


def _load_configured_policy_engine(db: Session, app_row: Optional[Application]) -> PolicyEngine:
    settings = get_settings()
    cfg = {s.setting_key: s.setting_value for s in db.query(ApplicationSetting).all()}

    def _f(key: str, default: float) -> float:
        try:
            return float(cfg.get(key, default))
        except (TypeError, ValueError):
            return default

    def _i(key: str, default: int) -> int:
        try:
            return int(float(cfg.get(key, default)))
        except (TypeError, ValueError):
            return default

    allow_max = app_row.allow_max if app_row else _i("ALLOW_MAX_SCORE", settings.ALLOW_MAX_SCORE)
    flag_max = app_row.flag_max if app_row else _i("FLAG_MAX_SCORE", settings.FLAG_MAX_SCORE)
    block_min = app_row.block_min if app_row else _i("BLOCK_MIN_SCORE", settings.BLOCK_MIN_SCORE)
    flag_mode_str = app_row.flag_mode if app_row else cfg.get("DEFAULT_FLAG_MODE", settings.DEFAULT_FLAG_MODE)
    flag_mode = FlagMode.MONITOR_ONLY if flag_mode_str == "MONITOR_ONLY" else FlagMode.HOLD_FOR_APPROVAL

    scorer = RiskScoringEngine(
        w_rule=_f("WEIGHT_RULE", settings.WEIGHT_RULE),
        w_ml=_f("WEIGHT_ML", settings.WEIGHT_ML),
        w_structural=_f("WEIGHT_STRUCTURAL", settings.WEIGHT_STRUCTURAL),
        w_trust=_f("WEIGHT_TRUST", settings.WEIGHT_TRUST),
        allow_max=allow_max,
        flag_max=flag_max,
        block_min=block_min,
    )
    return PolicyEngine(risk_scorer=scorer, flag_mode=flag_mode)


def _resolve_server_source_type(requested: Optional[SourceType], user: Optional[User]) -> SourceType:
    """
    Never blindly trust client-supplied TRUSTED_SYSTEM / TRUSTED_DEVELOPER labels!
    Only authenticated ADMIN users in server-controlled contexts may inspect trusted labels.
    """
    if requested is None:
        return SourceType.UNTRUSTED_USER
    if requested in (SourceType.TRUSTED_SYSTEM, SourceType.TRUSTED_DEVELOPER):
        if user and user.role.upper() == "ADMIN":
            return requested
        return SourceType.UNTRUSTED_USER
    return requested


def _format_response(request_id: str, ev, processing_ms: float, provider_forwarded: bool, llm_result: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {
        "request_id": request_id,
        "policy_decision": ev.policy_decision.value,
        "action_taken": ev.action_taken,
        "risk_score": ev.risk.final_score,
        "risk_level": ev.risk.risk_level,
        "risk_breakdown": ev.risk.model_dump(),
        "findings": [f.model_dump() for f in ev.detection_summary.findings],
        "ml_classification": ev.detection_summary.ml_result.model_dump(),
        "preprocessing": {
            "char_count": ev.preprocess_result.char_count,
            "zero_width_chars": ev.preprocess_result.zero_width_chars,
            "bidi_chars": ev.preprocess_result.bidi_chars,
            "homoglyphs": ev.preprocess_result.homoglyphs,
            "encoded_segments": [s.model_dump() for s in ev.preprocess_result.encoded_segments],
            "unusual_delimiters": ev.preprocess_result.unusual_delimiters,
            "findings_notes": ev.preprocess_result.findings_notes,
        },
        "sanitization": ev.sanitization.model_dump(),
        "requires_human_approval": ev.requires_human_approval,
        "approval_status": ev.approval_status,
        "provider_forwarded": provider_forwarded,
        "llm_response": llm_result,
        "explanation": ev.explanation,
        "processing_ms": round(processing_ms, 2),
    }


@router.post("/analyze")
def analyze_prompt(
    payload: GatewayRequest,
    request: Request,
    principal=Depends(resolve_gateway_principal),
    db: Session = Depends(get_db),
):
    """Secondary Sidecar/SDK Analysis-Only endpoint (NEVER forwards to LLM)."""
    app_row, user = principal
    if not app_row and payload.application_id:
        app_row = db.query(Application).filter(Application.app_id == payload.application_id).first()

    t0 = time.perf_counter()
    request_id = f"req_{uuid.uuid4().hex[:16]}"
    source_type = _resolve_server_source_type(payload.source_type, user)
    policy_engine = _load_configured_policy_engine(db, app_row)

    ev = policy_engine.evaluate(
        payload.prompt,
        source_type=source_type,
        allow_sanitization=payload.allow_sanitization,
    )
    elapsed = (time.perf_counter() - t0) * 1000

    record_security_transaction(
        db=db,
        request_id=request_id,
        evaluation=ev,
        source_type=source_type,
        application_id=app_row.id if app_row else None,
        client_ip=request.client.host if request.client else None,
        processing_ms=elapsed,
        provider_forwarded=False,
    )
    return _format_response(request_id, ev, elapsed, provider_forwarded=False, llm_result=None)


@router.post("/gateway")
def inline_gateway(
    payload: GatewayRequest,
    request: Request,
    principal=Depends(resolve_gateway_principal),
    db: Session = Depends(get_db),
):
    """
    PRIMARY Inline Security Gateway Endpoint.
    Enforces ALLOW, SANITIZE (with rescan), FLAG (HOLD_FOR_APPROVAL / MONITOR_ONLY), and BLOCK.
    Blocked or held requests NEVER reach the LLM provider.
    """
    app_row, user = principal
    if not app_row and payload.application_id:
        app_row = db.query(Application).filter(Application.app_id == payload.application_id).first()

    t0 = time.perf_counter()
    request_id = f"req_{uuid.uuid4().hex[:16]}"
    source_type = _resolve_server_source_type(payload.source_type, user)
    policy_engine = _load_configured_policy_engine(db, app_row)

    ev = policy_engine.evaluate(
        payload.prompt,
        source_type=source_type,
        allow_sanitization=payload.allow_sanitization,
    )

    llm_dict: Optional[Dict[str, Any]] = None
    provider_forwarded = False
    llm_provider_name = None
    llm_model_name = None
    llm_preview = None

    if ev.should_forward_to_llm and ev.effective_prompt:
        llm = get_llm_provider()
        llm_res = llm.generate(ev.effective_prompt, system_instruction=payload.system_instruction)
        provider_forwarded = True
        llm_provider_name = llm_res.provider
        llm_model_name = llm_res.model
        llm_preview = llm_res.text
        llm_dict = {
            "success": llm_res.success,
            "provider": llm_res.provider,
            "model": llm_res.model,
            "text": llm_res.text,
            "error": llm_res.error,
            "latency_ms": llm_res.latency_ms,
            "usage": llm_res.usage,
            "is_test_mode": llm_res.is_test_mode,
        }

    elapsed = (time.perf_counter() - t0) * 1000
    record_security_transaction(
        db=db,
        request_id=request_id,
        evaluation=ev,
        source_type=source_type,
        application_id=app_row.id if app_row else None,
        client_ip=request.client.host if request.client else None,
        processing_ms=elapsed,
        provider_forwarded=provider_forwarded,
        llm_provider=llm_provider_name,
        llm_model=llm_model_name,
        llm_response_preview=llm_preview,
    )
    return _format_response(request_id, ev, elapsed, provider_forwarded=provider_forwarded, llm_result=llm_dict)
