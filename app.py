
import os
import sys
import logging
from datetime import timedelta
from flask import Flask, jsonify, render_template, request, session
from config import Config

from core.preprocessor import PromptPreprocessor
from core.detection_engine import DetectionEngine
from core.ai_analyzer import AISecurityAnalyzer
from core.risk_scorer import RiskScoringEngine
from core.policy_engine import PolicyEngine
from core.gemini_service import GeminiService
from core.oracle_db import OracleDatabaseManager
from core.file_analyzer import FileAnalyzer
from core.tool_gateway import GuardedToolManager
from core.email_service import EmailNotificationService
from core.output_guard import OutputSecurityAnalyzer
from core.execution_events import ExecutionEventBroker

from api.auth import ensure_browser_session, is_admin_authenticated
from api.routes import api_bp
from web.routes import web_bp

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)

logger = logging.getLogger("GatewayApp")


def create_app():
    """Application factory for Prompt Injection Security Gateway."""

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static"
    )

    app.config.from_object(Config)
    app.permanent_session_lifetime = timedelta(
        minutes=max(5, int(app.config.get("SESSION_LIFETIME_MINUTES", 120)))
    )

    # Create temporary upload directory
    os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)

    # 1. Initialize Oracle Database Manager
    oracle_db = OracleDatabaseManager(
        user=Config.ORACLE_USER,
        password=Config.ORACLE_PASSWORD,
        host=Config.ORACLE_HOST,
        port=Config.ORACLE_PORT,
        service_name=Config.ORACLE_SERVICE_NAME,
        dsn=Config.get_oracle_dsn()
    )

    is_testing = bool(
        os.environ.get("PYTEST_CURRENT_TEST")
        or "pytest" in sys.modules
    )

    if not is_testing:
        try:
            init_res = oracle_db.init_database()

            if init_res.get("success"):
                logger.info(
                    "Oracle Database schema successfully verified and initialized."
                )
            else:
                logger.warning(
                    "Oracle DB initial verification deferred: %s",
                    init_res.get("message")
                )

            # Hydrate runtime configuration overrides from Oracle APPLICATION_CONFIG
            persisted_cfg = oracle_db.get_all_config()
            int_keys = {
                "THRESHOLD_ALLOW_MAX", "THRESHOLD_FLAG_MAX", "THRESHOLD_BLOCK_MIN",
                "RATE_LIMIT_PER_MINUTE", "MAX_CONTENT_LENGTH", "GEMINI_TIMEOUT_MS", "SMTP_PORT",
                "SESSION_LIFETIME_MINUTES",
            }
            bool_keys = {
                "AUTO_APPROVE_FLAGGED", "PRIVACY_LOG_FULL_PROMPT",
                "TOOLS_ENABLED", "TOOL_WEB_SEARCH_ENABLED", "TOOL_ORACLE_READONLY_ENABLED",
                "TOOL_EXTERNAL_API_ENABLED", "TOOL_CODE_ANALYSIS_ENABLED", "TOOL_REQUIRE_APPROVAL",
                "NOTIFICATIONS_ENABLED", "SMTP_USE_TLS", "SMTP_USE_SSL",
                "NOTIFY_ON_BLOCK", "NOTIFY_ON_FLAG", "NOTIFY_ON_APPROVAL",
            }
            str_keys = {
                "GEMINI_MODEL", "SMTP_HOST", "SMTP_USERNAME",
                "SMTP_FROM_EMAIL", "ALERT_RECIPIENTS", "OUTPUT_SECURITY_POLICY",
            }
            for k, v in persisted_cfg.items():
                if k in int_keys:
                    try:
                        app.config[k] = int(v)
                    except (TypeError, ValueError):
                        pass
                elif k in bool_keys:
                    app.config[k] = str(v).lower() in ("true", "1", "yes")
                elif k in str_keys:
                    app.config[k] = str(v)

        except Exception as e:
            logger.warning(
                "Could not connect to Oracle DB at startup: %s",
                e
            )

    # 2. Initialize Gemini LLM Service
    gemini_service = GeminiService(
        api_key=Config.GEMINI_API_KEY,
        model=app.config.get("GEMINI_MODEL", Config.GEMINI_MODEL),
        timeout_ms=app.config.get("GEMINI_TIMEOUT_MS", Config.GEMINI_TIMEOUT_MS),
    )

    # 3. Initialize Security Preprocessor
    preprocessor = PromptPreprocessor(max_length=12000)

    # 4. Initialize Detection Engine (and sync persisted rule settings from Oracle)
    detection_engine = DetectionEngine()
    if not is_testing:
        try:
            for r in oracle_db.get_detection_rules():
                detection_engine.update_rule(
                    r["id"],
                    severity=r.get("severity"),
                    weight=r.get("weight"),
                    description=r.get("description"),
                    is_enabled=r.get("is_enabled", True),
                )
        except Exception:
            pass

    # 5. Initialize AI Security Analyzer
    ai_analyzer = AISecurityAnalyzer(
        api_key=Config.GEMINI_API_KEY,
        model=app.config.get("GEMINI_MODEL", Config.GEMINI_MODEL)
    )

    # 6. Initialize Risk Scoring Engine
    risk_scorer = RiskScoringEngine(
        allow_max=int(app.config.get("THRESHOLD_ALLOW_MAX", Config.THRESHOLD_ALLOW_MAX)),
        flag_max=int(app.config.get("THRESHOLD_FLAG_MAX", Config.THRESHOLD_FLAG_MAX)),
        block_min=int(app.config.get("THRESHOLD_BLOCK_MIN", Config.THRESHOLD_BLOCK_MIN)),
    )

    # 7. Initialize Policy Engine
    policy_engine = PolicyEngine(
        preprocessor=preprocessor,
        detection_engine=detection_engine,
        risk_scorer=risk_scorer,
        ai_analyzer=ai_analyzer,
        auto_approve_flagged=bool(app.config.get("AUTO_APPROVE_FLAGGED", Config.AUTO_APPROVE_FLAGGED)),
    )

    # 8. Initialize File Analyzer (with OCR integration)
    file_analyzer = FileAnalyzer(
        max_text_chars=Config.MAX_EXTRACTED_TEXT_CHARS,
        gemini_service=gemini_service,
    )

    # 9. Initialize Guarded AI Tools & Email Notification Service
    tool_manager = GuardedToolManager(
        policy_engine=policy_engine,
        oracle_db=oracle_db,
        config_getter=lambda: app.config,
    )
    email_service = EmailNotificationService(
        oracle_db=oracle_db,
        config_getter=lambda: app.config,
    )
    output_guard = OutputSecurityAnalyzer(
        secret_values_getter=lambda: {
            "GEMINI_API_KEY": app.config.get("GEMINI_API_KEY", ""),
            "GATEWAY_API_KEY": app.config.get("GATEWAY_API_KEY", ""),
            "ADMIN_API_KEY": app.config.get("ADMIN_API_KEY", ""),
            "ADMIN_PASSWORD": app.config.get("ADMIN_PASSWORD", ""),
            "ORACLE_PASSWORD": app.config.get("ORACLE_PASSWORD", ""),
            "SECRET_KEY": app.config.get("SECRET_KEY", ""),
            "SMTP_PASSWORD": app.config.get("SMTP_PASSWORD", ""),
        },
        default_policy=str(app.config.get("OUTPUT_SECURITY_POLICY", "REDACT")),
    )
    event_broker = ExecutionEventBroker(max_traces=200)

    logger.info("File Analyzer, Guarded Tool Manager, Email Service, Output Guard, and Execution Event Broker initialized.")

    # Attach services to Flask application
    app.oracle_db = oracle_db
    app.gemini_service = gemini_service
    app.preprocessor = preprocessor
    app.detection_engine = detection_engine
    app.ai_analyzer = ai_analyzer
    app.risk_scorer = risk_scorer
    app.policy_engine = policy_engine
    app.file_analyzer = file_analyzer
    app.tool_manager = tool_manager
    app.email_service = email_service
    app.output_guard = output_guard
    app.event_broker = event_broker

    # Register Blueprints
    app.register_blueprint(api_bp)
    app.register_blueprint(web_bp)

    # Mint signed browser session & CSRF token only on HTML web navigation routes
    @app.before_request
    def _ensure_ui_csrf_session():
        if not request.path.startswith("/api/") and not request.path.startswith("/static/"):
            ensure_browser_session()

    # Apply defensive HTTP security headers on every response
    @app.after_request
    def _apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=()",
        )
        return response

    # Global Template Context Processor
    @app.context_processor
    def inject_system_status():

        oracle_status = app.oracle_db.test_connection()
        gemini_ready = bool(app.gemini_service.api_key)

        return {
            "oracle_connected": oracle_status.get("connected", False),
            "oracle_dsn": oracle_db.dsn,
            "oracle_version": oracle_status.get("version"),
            "gemini_ready": gemini_ready,
            "gemini_model": app.gemini_service.model,
            "gateway_port": Config.PORT,
            "csrf_token": session.get("csrf_token", ""),
            "is_admin": is_admin_authenticated(),
            "admin_username": session.get("admin_user") if is_admin_authenticated() else None,
        }

    # Custom Error Handlers
    @app.errorhandler(404)
    def handle_not_found(e):
        return render_template(
            "base.html",
            error_title="404 - Page Not Found",
            error_message="The requested endpoint or page does not exist."
        ), 404

    @app.errorhandler(413)
    def handle_file_too_large(e):
        return jsonify({
            "success": False,
            "error": "Uploaded file exceeds the 16 MB size limit."
        }), 413

    @app.errorhandler(500)
    def handle_server_error(e):
        return jsonify({
            "error": "Internal Server Error",
            "message": "An unexpected error occurred in the gateway."
        }), 500

    return app


app = create_app()


if __name__ == "__main__":

    port = Config.PORT

    logger.info("=" * 65)
    logger.info("  PROMPT INJECTION SECURITY GATEWAY FOR AI APPLICATIONS")
    logger.info("  Server running at: http://127.0.0.1:%s", port)
    logger.info(
        "  Oracle DB Host: %s:%s/%s",
        Config.ORACLE_HOST,
        Config.ORACLE_PORT,
        Config.ORACLE_SERVICE_NAME
    )
    logger.info("  Gemini Model: %s", Config.GEMINI_MODEL)
    logger.info("  File Analyzer: ENABLED")
    logger.info("=" * 65)

    app.run(
        host="127.0.0.1",
        port=port,
        debug=Config.DEBUG
    )
