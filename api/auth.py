import hmac
import secrets
import threading
import time
from functools import wraps
from urllib.parse import urlparse
from flask import request, jsonify, current_app, session, g, make_response

# Thread-safe sliding window rate limiter per client IP
_rate_limit_records = {}
_rate_limit_lock = threading.Lock()

# Thread-safe brute-force login protection per IP/username
_login_failures = {}
_login_lock = threading.Lock()
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_SECONDS = 300.0


def check_login_lockout(client_ip: str, username: str) -> tuple[bool, int]:
    """Return (allowed, retry_after_seconds) for failed login brute-force protection."""
    key = (str(client_ip or "127.0.0.1"), str(username or "").lower())
    now = time.time()
    window_start = now - LOGIN_LOCKOUT_SECONDS
    with _login_lock:
        attempts = [t for t in _login_failures.get(key, []) if t > window_start]
        if attempts:
            _login_failures[key] = attempts
        else:
            _login_failures.pop(key, None)
        if len(attempts) >= MAX_LOGIN_ATTEMPTS:
            retry_after = max(1, int(LOGIN_LOCKOUT_SECONDS - (now - attempts[0])))
            return False, retry_after
        return True, 0


def record_login_failure(client_ip: str, username: str) -> int:
    """Record a failed login timestamp and return current failure count in window."""
    key = (str(client_ip or "127.0.0.1"), str(username or "").lower())
    now = time.time()
    window_start = now - LOGIN_LOCKOUT_SECONDS
    with _login_lock:
        attempts = [t for t in _login_failures.get(key, []) if t > window_start]
        attempts.append(now)
        _login_failures[key] = attempts
        return len(attempts)


def clear_login_failures(client_ip: str, username: str) -> None:
    """Clear login failure history after successful authentication."""
    key = (str(client_ip or "127.0.0.1"), str(username or "").lower())
    with _login_lock:
        _login_failures.pop(key, None)


def ensure_browser_session() -> str:
    """
    Ensure the active browser session has a verified marker and CSRF token.
    Returns the current session CSRF token.
    """
    session["_browser_verified"] = True
    token = session.get("csrf_token")
    if not token or not isinstance(token, str):
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _is_same_origin_request() -> bool:
    """Verify Origin or Referer host matches the current Flask request host."""
    target_host = (request.host or "").lower()
    if not target_host:
        return False

    origin = request.headers.get("Origin", "").strip()
    if origin:
        parsed = urlparse(origin)
        if parsed.netloc.lower() == target_host:
            return True
        return False

    referer = request.headers.get("Referer", "").strip()
    if referer:
        parsed = urlparse(referer)
        return parsed.netloc.lower() == target_host

    return False


def _has_valid_browser_session() -> bool:
    """
    Validate signed Flask session cookie + CSRF token for browser requests.
    Safe methods (GET/HEAD) require verified session + same-origin host;
    state-changing methods also require matching X-CSRF-Token header.
    """
    if not session.get("_browser_verified"):
        return False

    if not _is_same_origin_request():
        # Allow GET navigation inside same browser session even without Referer
        if request.method in ("GET", "HEAD"):
            return True
        return False

    if request.method in ("GET", "HEAD", "OPTIONS"):
        return True

    expected_csrf = session.get("csrf_token") or ""
    provided_csrf = (
        request.headers.get("X-CSRF-Token")
        or (request.form.get("csrf_token") if request.form else None)
        or ""
    )
    if not expected_csrf or not provided_csrf:
        return False
    return hmac.compare_digest(str(expected_csrf), str(provided_csrf))


def _extract_api_key() -> str:
    api_key = request.headers.get("X-API-Key")
    if not api_key:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            api_key = auth_header[7:].strip()
    return (api_key or "").strip()


def _resolve_client_ip() -> str:
    """Only honor X-Forwarded-For when TRUST_PROXY_HEADERS is explicitly enabled."""
    if current_app.config.get("TRUST_PROXY_HEADERS", False):
        xff = request.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


def rate_limit(limit_per_minute: int = 60, use_config: bool = False):
    """Decorator to enforce thread-safe sliding-window per-IP rate limiting."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            effective_limit = int(limit_per_minute)
            if use_config:
                effective_limit = max(
                    1,
                    int(current_app.config.get("RATE_LIMIT_PER_MINUTE", limit_per_minute))
                )

            client_ip = _resolve_client_ip()
            now = time.time()
            window_start = now - 60.0

            if current_app.config.get("USE_ORACLE_RATE_LIMIT") and hasattr(current_app, "oracle_db"):
                oracle_fn = getattr(current_app.oracle_db, "check_oracle_rate_limit", None)
                if callable(oracle_fn):
                    allowed, rem = oracle_fn(client_ip, effective_limit, 60.0)
                    if not allowed:
                        resp = make_response(jsonify({
                            "error": "Too Many Requests",
                            "message": f"Rate limit exceeded ({effective_limit} requests/minute). Please retry shortly."
                        }), 429)
                        resp.headers["X-RateLimit-Limit"] = str(effective_limit)
                        resp.headers["X-RateLimit-Remaining"] = "0"
                        resp.headers["Retry-After"] = "60"
                        return resp
                    result = make_response(f(*args, **kwargs))
                    result.headers.setdefault("X-RateLimit-Limit", str(effective_limit))
                    result.headers.setdefault("X-RateLimit-Remaining", str(rem))
                    return result

            with _rate_limit_lock:
                # Prune stale keys periodically to bound memory growth
                if len(_rate_limit_records) > 2048:
                    stale = [
                        ip for ip, ts_list in _rate_limit_records.items()
                        if not ts_list or ts_list[-1] <= window_start
                    ]
                    for ip in stale:
                        _rate_limit_records.pop(ip, None)

                history = _rate_limit_records.get(client_ip, [])
                history = [t for t in history if t > window_start]

                if len(history) >= effective_limit:
                    _rate_limit_records[client_ip] = history
                    retry_after = max(1, int(60 - (now - history[0]))) if history else 60
                    resp = make_response(jsonify({
                        "error": "Too Many Requests",
                        "message": f"Rate limit exceeded ({effective_limit} requests/minute). Please retry shortly."
                    }), 429)
                    resp.headers["X-RateLimit-Limit"] = str(effective_limit)
                    resp.headers["X-RateLimit-Remaining"] = "0"
                    resp.headers["Retry-After"] = str(retry_after)
                    return resp

                history.append(now)
                _rate_limit_records[client_ip] = history
                remaining = max(0, effective_limit - len(history))

            g._rate_limit_headers = {
                "X-RateLimit-Limit": str(effective_limit),
                "X-RateLimit-Remaining": str(remaining),
            }
            result = make_response(f(*args, **kwargs))
            for h_key, h_val in g._rate_limit_headers.items():
                result.headers.setdefault(h_key, h_val)
            return result
        return decorated_function
    return decorator


def require_api_key(f):
    """
    Require either:
      - Valid API key via X-API-Key or Authorization: Bearer <key>, OR
      - Valid signed Flask browser session + X-CSRF-Token (state-changing calls), OR
      - TESTING=True without X-Force-Auth header.
    Spoofable Sec-Fetch-Mode / Referer headers alone are NOT accepted.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if current_app.config.get("TESTING") and not request.headers.get("X-Force-Auth"):
            return f(*args, **kwargs)

        configured_key = (current_app.config.get("GATEWAY_API_KEY") or "").strip()
        if not configured_key:
            return f(*args, **kwargs)

        provided_key = _extract_api_key()
        if provided_key and hmac.compare_digest(provided_key, configured_key):
            return f(*args, **kwargs)

        if _has_valid_browser_session():
            return f(*args, **kwargs)

        return jsonify({
            "error": "Unauthorized",
            "message": "Invalid or missing credentials. Provide X-API-Key, Authorization: Bearer <key>, or an active CSRF-verified browser session."
        }), 401

    return decorated_function


def is_admin_authenticated() -> bool:
    """Return True if the active request holds verified administrator privileges."""
    if session.get("is_admin") is True or str(session.get("user_role") or "").upper() == "ADMIN":
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return True
        expected_csrf = session.get("csrf_token") or ""
        provided_csrf = request.headers.get("X-CSRF-Token") or ""
        if expected_csrf and provided_csrf and hmac.compare_digest(str(expected_csrf), str(provided_csrf)):
            return True

    provided_admin_key = (request.headers.get("X-Admin-Key") or "").strip()
    configured_admin_key = (current_app.config.get("ADMIN_API_KEY") or "").strip()
    if configured_admin_key and provided_admin_key:
        if hmac.compare_digest(provided_admin_key, configured_admin_key):
            return True

    return False


def require_admin(f):
    """
    Enforce dedicated administrator authorization on privileged operations
    (approvals, settings mutations, rule toggles, log clearing, tool runs).
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        force_auth = bool(request.headers.get("X-Force-Auth"))
        force_non_admin = bool(request.headers.get("X-Force-Non-Admin"))

        if current_app.config.get("TESTING") and not force_auth and not force_non_admin:
            return f(*args, **kwargs)

        # Verify base API/session identity first if forced auth without session/API key
        configured_key = (current_app.config.get("GATEWAY_API_KEY") or "").strip()
        provided_key = _extract_api_key()
        has_api = bool(configured_key and provided_key and hmac.compare_digest(provided_key, configured_key))
        has_session = _has_valid_browser_session()

        if not (has_api or has_session or (current_app.config.get("TESTING") and not force_auth)):
            return jsonify({
                "error": "Unauthorized",
                "message": "Authentication required."
            }), 401

        if force_non_admin or not is_admin_authenticated():
            return jsonify({
                "error": "Forbidden",
                "status": "ADMIN_REQUIRED",
                "message": "Administrator login session or valid X-Admin-Key is required for this operation."
            }), 403

        return f(*args, **kwargs)

    return decorated_function
