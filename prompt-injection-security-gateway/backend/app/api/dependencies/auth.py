import threading
import time
from typing import Dict, List, Optional, Tuple
from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models.entities import ApiKey, Application, User
from app.security.api_keys import verify_api_key_hash
from app.security.authentication import decode_access_token
from app.security.authorization import VALID_ROLES

_rate_lock = threading.Lock()
_memory_buckets: Dict[str, List[float]] = {}
_redis_client = None
_redis_checked = False


def get_redis_status() -> Tuple[bool, str]:
    global _redis_client, _redis_checked
    settings = get_settings()
    if not _redis_checked:
        _redis_checked = True
        try:
            import redis  # type: ignore

            client = redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=1)
            client.ping()
            _redis_client = client
        except Exception:
            _redis_client = None
    if _redis_client is None:
        return False, "UNAVAILABLE (using in-memory optional fallback)"
    try:
        _redis_client.ping()
        return True, "CONNECTED"
    except Exception:
        return False, "DISCONNECTED (using in-memory optional fallback)"


def enforce_rate_limit(request: Request, key_suffix: str = "") -> None:
    settings = get_settings()
    limit = settings.RATE_LIMIT_PER_MINUTE
    ip = request.client.host if request.client else "unknown"
    bucket = f"rl:{ip}:{key_suffix}"
    now = time.time()
    window = 60.0

    # Optional Redis rate limiter
    redis_ok, _ = get_redis_status()
    if redis_ok and _redis_client is not None:
        try:
            pipe = _redis_client.pipeline()
            pipe.zremrangebyscore(bucket, 0, now - window)
            pipe.zadd(bucket, {str(now): now})
            pipe.zcard(bucket)
            pipe.expire(bucket, int(window) + 5)
            _, _, count, _ = pipe.execute()
            if int(count) > limit:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please slow down.",
                )
            return
        except HTTPException:
            raise
        except Exception:
            pass

    # Safe in-memory sliding window fallback
    with _rate_lock:
        timestamps = [t for t in _memory_buckets.get(bucket, []) if (now - t) < window]
        if len(timestamps) >= limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please slow down.",
            )
        timestamps.append(now)
        _memory_buckets[bucket] = timestamps


def get_current_user(
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing Bearer access token.")
    token = authorization.split(" ", 1)[1].strip()
    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired access token.")
    user = db.query(User).filter(User.username == payload["sub"], User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account not found or inactive.")
    return user


def require_roles(*allowed_roles: str):
    allowed = {r.upper() for r in allowed_roles if r.upper() in VALID_ROLES}

    def _checker(user: User = Depends(get_current_user)) -> User:
        if user.role.upper() not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role: {sorted(allowed)}.",
            )
        return user

    return _checker


def resolve_gateway_principal(
    request: Request,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Tuple[Optional[Application], Optional[User]]:
    """
    Authenticate `/api/v1/gateway` or `/api/v1/analyze` callers via either:
      1. Application API key (`X-API-Key`), OR
      2. Authenticated ADMIN/ANALYST JWT Bearer token (for dashboard Playground).
    """
    enforce_rate_limit(request, key_suffix="gateway")

    if x_api_key:
        prefix = x_api_key[:14]
        candidates = db.query(ApiKey).filter(ApiKey.key_prefix == prefix, ApiKey.is_revoked.is_(False)).all()
        for key_row in candidates:
            if verify_api_key_hash(x_api_key, key_row.key_hash):
                app_row = db.query(Application).filter(Application.id == key_row.application_id).first()
                if not app_row or app_row.status != "ACTIVE":
                    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Application is suspended.")
                return app_row, None
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked X-API-Key.")

    if authorization and authorization.lower().startswith("bearer "):
        user = get_current_user(authorization=authorization, db=db)
        if user.role.upper() not in {"ADMIN", "ANALYST"}:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="VIEWER role cannot invoke gateway.")
        return None, user

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required. Supply X-API-Key or Bearer token.",
    )
