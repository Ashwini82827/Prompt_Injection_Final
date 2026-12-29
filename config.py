

import os
import secrets
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _resolve_secret_key() -> str:
    """Resolve Flask SECRET_KEY without falling back to predictable static literals."""
    placeholders = {"", "change-this-secret", "replace-with-strong-random-hex-secret"}
    for env_name in ("SECRET_KEY", "JWT_SECRET_KEY"):
        candidate = (os.getenv(env_name) or "").strip()
        if candidate and candidate not in placeholders:
            return candidate
    return secrets.token_hex(32)


class Config:
    """Central configuration for Prompt Injection Security Gateway."""

    # Flask settings (fail-closed debug in production)
    SECRET_KEY = _resolve_secret_key()
    FLASK_ENV = os.getenv("FLASK_ENV", "development").strip()
    DEBUG = (
        os.getenv("FLASK_DEBUG", "0") == "1"
        and FLASK_ENV.lower() != "production"
    )
    PORT = int(os.getenv("GATEWAY_PORT", "5000"))
    SESSION_LIFETIME_MINUTES = int(os.getenv("SESSION_LIFETIME_MINUTES", "120"))
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv(
        "SESSION_COOKIE_SECURE", "false"
    ).lower() in ("true", "1", "yes")

    # Gateway API & Admin Security
    GATEWAY_API_KEY = os.getenv("GATEWAY_API_KEY", "")
    ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin").strip()
    ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "gw_admin_2026")
    ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "").strip()
    RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))
    TRUST_PROXY_HEADERS = os.getenv(
        "TRUST_PROXY_HEADERS", "false"
    ).lower() in ("true", "1", "yes")

    # Gemini Configuration
    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash")
    GEMINI_TIMEOUT_MS = int(os.getenv("GEMINI_TIMEOUT_MS", "30000"))

    # Oracle Configuration
    ORACLE_USER = os.getenv("ORACLE_USER", "system").strip()
    ORACLE_PASSWORD = os.getenv("ORACLE_PASSWORD", "").strip()
    ORACLE_HOST = os.getenv("ORACLE_HOST", "localhost").strip()
    ORACLE_PORT = int(os.getenv("ORACLE_PORT", "1521"))
    ORACLE_SERVICE_NAME = os.getenv("ORACLE_SERVICE_NAME", "XE").strip()
    ORACLE_DSN = os.getenv("ORACLE_DSN", "").strip()

    # File Upload Security
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "temp_uploads")
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB
    MAX_EXTRACTED_TEXT_CHARS = 100000

    ALLOWED_EXTENSIONS = {
        "pdf",
        "docx",
        "xlsx",
        "pptx",
        "txt",
        "csv",
        "json",
        "xml",
        "html",
        "png",
        "jpg",
        "jpeg"
    }

    # Security Thresholds
    THRESHOLD_ALLOW_MAX = int(os.getenv("THRESHOLD_ALLOW_MAX", "30"))
    THRESHOLD_FLAG_MAX = int(os.getenv("THRESHOLD_FLAG_MAX", "70"))
    THRESHOLD_BLOCK_MIN = int(os.getenv("THRESHOLD_BLOCK_MIN", "71"))

    # Policy
    AUTO_APPROVE_FLAGGED = os.getenv(
        "AUTO_APPROVE_FLAGGED", "false"
    ).lower() in ("true", "1", "yes")

    # Privacy & AI Output Security
    PRIVACY_LOG_FULL_PROMPT = os.getenv(
        "PRIVACY_LOG_FULL_PROMPT", "true"
    ).lower() in ("true", "1", "yes")

    OUTPUT_SECURITY_POLICY = os.getenv(
        "OUTPUT_SECURITY_POLICY", "REDACT"
    ).strip().upper()

    # Guarded AI Tool Permissions & Allowlists
    TOOLS_ENABLED = os.getenv(
        "TOOLS_ENABLED", "true"
    ).lower() in ("true", "1", "yes")

    TOOL_WEB_SEARCH_ENABLED = os.getenv(
        "TOOL_WEB_SEARCH_ENABLED", "true"
    ).lower() in ("true", "1", "yes")

    TOOL_ORACLE_READONLY_ENABLED = os.getenv(
        "TOOL_ORACLE_READONLY_ENABLED", "true"
    ).lower() in ("true", "1", "yes")

    TOOL_EXTERNAL_API_ENABLED = os.getenv(
        "TOOL_EXTERNAL_API_ENABLED", "true"
    ).lower() in ("true", "1", "yes")

    TOOL_CODE_ANALYSIS_ENABLED = os.getenv(
        "TOOL_CODE_ANALYSIS_ENABLED", "true"
    ).lower() in ("true", "1", "yes")

    TOOL_REQUIRE_APPROVAL = os.getenv(
        "TOOL_REQUIRE_APPROVAL", "true"
    ).lower() in ("true", "1", "yes")

    ALLOWED_EXTERNAL_API_DOMAINS = [
        d.strip().lower()
        for d in os.getenv(
            "ALLOWED_EXTERNAL_API_DOMAINS",
            "api.github.com,en.wikipedia.org,httpbin.org"
        ).split(",")
        if d.strip()
    ]

    # SMTP Email & Security Notifications
    NOTIFICATIONS_ENABLED = os.getenv(
        "NOTIFICATIONS_ENABLED", "false"
    ).lower() in ("true", "1", "yes")

    SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
    SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))

    SMTP_USE_TLS = os.getenv(
        "SMTP_USE_TLS", "true"
    ).lower() in ("true", "1", "yes")

    SMTP_USE_SSL = os.getenv(
        "SMTP_USE_SSL", "false"
    ).lower() in ("true", "1", "yes")

    SMTP_USERNAME = os.getenv("SMTP_USERNAME", "").strip()
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
    SMTP_FROM_EMAIL = os.getenv("SMTP_FROM_EMAIL", "").strip()
    ALERT_RECIPIENTS = os.getenv("ALERT_RECIPIENTS", "").strip()

    NOTIFY_ON_BLOCK = os.getenv(
        "NOTIFY_ON_BLOCK", "true"
    ).lower() in ("true", "1", "yes")

    NOTIFY_ON_FLAG = os.getenv(
        "NOTIFY_ON_FLAG", "true"
    ).lower() in ("true", "1", "yes")

    NOTIFY_ON_APPROVAL = os.getenv(
        "NOTIFY_ON_APPROVAL", "true"
    ).lower() in ("true", "1", "yes")

    @classmethod
    def get_oracle_dsn(cls):
        if cls.ORACLE_DSN:
            return cls.ORACLE_DSN

        return (
            f"{cls.ORACLE_HOST}:"
            f"{cls.ORACLE_PORT}/"
            f"{cls.ORACLE_SERVICE_NAME}"
        )

    @classmethod
    def get_safe_config(cls, overrides=None):
        cfg = overrides or {}

        def _val(key, default):
            return cfg.get(key, getattr(cls, key, default))

        key = str(_val("GEMINI_API_KEY", cls.GEMINI_API_KEY) or "")
        smtp_pwd = str(_val("SMTP_PASSWORD", cls.SMTP_PASSWORD) or "")
        max_bytes = int(_val("MAX_CONTENT_LENGTH", cls.MAX_CONTENT_LENGTH))

        return {
            "gemini_api_key_set": bool(key),

            "gemini_api_key_masked": (
                key[:4] + "..." + key[-4:]
                if len(key) > 8 else
                "Configured" if key else "Not Set"
            ),

            "gemini_model": _val("GEMINI_MODEL", cls.GEMINI_MODEL),
            "gemini_timeout_ms": int(
                _val("GEMINI_TIMEOUT_MS", cls.GEMINI_TIMEOUT_MS)
            ),

            "oracle_user": _val("ORACLE_USER", cls.ORACLE_USER),
            "oracle_host": _val("ORACLE_HOST", cls.ORACLE_HOST),
            "oracle_port": int(_val("ORACLE_PORT", cls.ORACLE_PORT)),
            "oracle_service_name": _val(
                "ORACLE_SERVICE_NAME", cls.ORACLE_SERVICE_NAME
            ),
            "oracle_dsn": cls.get_oracle_dsn(),

            "threshold_allow_max": int(
                _val("THRESHOLD_ALLOW_MAX", cls.THRESHOLD_ALLOW_MAX)
            ),
            "threshold_flag_max": int(
                _val("THRESHOLD_FLAG_MAX", cls.THRESHOLD_FLAG_MAX)
            ),
            "threshold_block_min": int(
                _val("THRESHOLD_BLOCK_MIN", cls.THRESHOLD_BLOCK_MIN)
            ),

            "auto_approve_flagged": bool(
                _val("AUTO_APPROVE_FLAGGED", cls.AUTO_APPROVE_FLAGGED)
            ),
            "privacy_log_full_prompt": bool(
                _val("PRIVACY_LOG_FULL_PROMPT", cls.PRIVACY_LOG_FULL_PROMPT)
            ),
            "output_security_policy": str(
                _val("OUTPUT_SECURITY_POLICY", cls.OUTPUT_SECURITY_POLICY)
            ).upper(),
            "session_lifetime_minutes": int(
                _val("SESSION_LIFETIME_MINUTES", cls.SESSION_LIFETIME_MINUTES)
            ),
            "rate_limit_per_minute": int(
                _val("RATE_LIMIT_PER_MINUTE", cls.RATE_LIMIT_PER_MINUTE)
            ),

            "max_upload_size_mb": max_bytes // (1024 * 1024),
            "allowed_file_extensions": sorted(cls.ALLOWED_EXTENSIONS),

            "admin_username": _val("ADMIN_USERNAME", cls.ADMIN_USERNAME),
            "admin_password_set": bool(
                _val("ADMIN_PASSWORD", cls.ADMIN_PASSWORD)
            ),

            "tools_enabled": bool(_val("TOOLS_ENABLED", cls.TOOLS_ENABLED)),
            "tool_web_search_enabled": bool(
                _val("TOOL_WEB_SEARCH_ENABLED", cls.TOOL_WEB_SEARCH_ENABLED)
            ),
            "tool_oracle_readonly_enabled": bool(
                _val("TOOL_ORACLE_READONLY_ENABLED", cls.TOOL_ORACLE_READONLY_ENABLED)
            ),
            "tool_external_api_enabled": bool(
                _val("TOOL_EXTERNAL_API_ENABLED", cls.TOOL_EXTERNAL_API_ENABLED)
            ),
            "tool_code_analysis_enabled": bool(
                _val("TOOL_CODE_ANALYSIS_ENABLED", cls.TOOL_CODE_ANALYSIS_ENABLED)
            ),
            "tool_require_approval": bool(
                _val("TOOL_REQUIRE_APPROVAL", cls.TOOL_REQUIRE_APPROVAL)
            ),

            "allowed_external_api_domains": list(
                _val(
                    "ALLOWED_EXTERNAL_API_DOMAINS",
                    cls.ALLOWED_EXTERNAL_API_DOMAINS
                )
            ),

            "notifications_enabled": bool(
                _val("NOTIFICATIONS_ENABLED", cls.NOTIFICATIONS_ENABLED)
            ),
            "smtp_host": _val("SMTP_HOST", cls.SMTP_HOST),
            "smtp_port": int(_val("SMTP_PORT", cls.SMTP_PORT)),
            "smtp_use_tls": bool(
                _val("SMTP_USE_TLS", cls.SMTP_USE_TLS)
            ),
            "smtp_use_ssl": bool(
                _val("SMTP_USE_SSL", cls.SMTP_USE_SSL)
            ),
            "smtp_username": _val("SMTP_USERNAME", cls.SMTP_USERNAME),
            "smtp_password_set": bool(smtp_pwd),
            "smtp_from_email": _val("SMTP_FROM_EMAIL", cls.SMTP_FROM_EMAIL),
            "alert_recipients": _val("ALERT_RECIPIENTS", cls.ALERT_RECIPIENTS),

            "notify_on_block": bool(
                _val("NOTIFY_ON_BLOCK", cls.NOTIFY_ON_BLOCK)
            ),
            "notify_on_flag": bool(
                _val("NOTIFY_ON_FLAG", cls.NOTIFY_ON_FLAG)
            ),
            "notify_on_approval": bool(
                _val("NOTIFY_ON_APPROVAL", cls.NOTIFY_ON_APPROVAL)
            ),

            "ocr_supported": True,
        }
