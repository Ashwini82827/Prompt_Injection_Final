
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import time
import uuid

from cryptography.fernet import Fernet, InvalidToken

from contextlib import contextmanager
from typing import Dict, Any, List, Optional
import oracledb

logger = logging.getLogger(__name__)


# ============================================================
# ORACLE CLIENT CONFIGURATION
# ============================================================

_use_thick = os.getenv(
    "ORACLE_THICK_MODE", "false"
).lower() in ("true", "1", "yes")

_instant_client_dir = os.path.join(
    os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    ),
    "instantclient_19"
)

if _use_thick and os.path.exists(_instant_client_dir):
    try:
        oracledb.init_oracle_client(
            lib_dir=_instant_client_dir
        )
        logger.info(
            "Oracle Thick Client initialized successfully."
        )
    except Exception as e:
        logger.warning(
            "Oracle Thick Client initialization note: %s", e
        )


# ============================================================
# ORACLE DATABASE MANAGER
# ============================================================

def enrich_dashboard_stats_rates(stats: Dict[str, Any]) -> Dict[str, Any]:
    """Compute exact backend posture rates and decision reconciliation on dashboard stats."""
    total = int(stats.get("total_requests") or 0)
    allows = int(stats.get("allowed_requests") or 0)
    sanitizes = int(stats.get("sanitized_requests") or 0)
    flags = int(stats.get("flagged_requests") or 0)
    blocks = int(stats.get("blocked_requests") or 0)
    approved = int(stats.get("approved_requests") or 0)
    rejected = int(stats.get("rejected_requests") or 0)

    categorized = allows + sanitizes + flags + blocks
    if "other_requests" in stats and stats["other_requests"] is not None:
        other = int(stats["other_requests"])
    else:
        other = max(0, total - categorized)

    interception_count = flags + blocks
    safe_pass_count = allows + sanitizes

    stats["approved_requests"] = approved
    stats["rejected_requests"] = rejected
    stats["other_requests"] = other
    stats["interception_count"] = interception_count
    stats["safe_pass_count"] = safe_pass_count
    stats["threat_interception_rate"] = round((interception_count / total) * 100, 1) if total > 0 else 0.0
    stats["safe_execution_pass_rate"] = round((safe_pass_count / total) * 100, 1) if total > 0 else 0.0
    stats["accounting_balanced"] = (categorized + other) == total
    dist = dict(stats.get("decision_distribution") or {})
    dist.setdefault("ALLOW", allows)
    dist.setdefault("SANITIZE", sanitizes)
    dist.setdefault("FLAG", flags)
    dist.setdefault("BLOCK", blocks)
    if other > 0:
        dist["OTHER"] = other
    stats["decision_distribution"] = dist
    return stats


class OracleDatabaseManager:
    """
    Oracle Database Manager for Prompt Injection Security Gateway.

    Compatible with the four tables defined in init.sql:

        1. SECURITY_REQUESTS
        2. CHAT_HISTORY
        3. DETECTION_RULES
        4. APPLICATION_CONFIG

    Uses python-oracledb.
    """

    def __init__(
        self,
        user: Optional[str] = None,
        password: Optional[str] = None,
        host: Optional[str] = None,
        port: Optional[int] = None,
        service_name: Optional[str] = None,
        dsn: Optional[str] = None
    ):

        self.user = user or os.getenv(
            "ORACLE_USER", "gateway_user"
        )

        self.password = password or os.getenv(
            "ORACLE_PASSWORD", "gateway_password"
        )

        self.host = host or os.getenv(
            "ORACLE_HOST", "localhost"
        )

        self.port = int(
            port or os.getenv("ORACLE_PORT", "1521")
        )

        self.service_name = service_name or os.getenv(
            "ORACLE_SERVICE_NAME", "FREEPDB1"
        )

        self.dsn = (
            dsn
            or os.getenv("ORACLE_DSN")
            or f"{self.host}:{self.port}/{self.service_name}"
        )

        self._connected = False
        self._last_error = None

    # ========================================================
    # CONNECTION MANAGEMENT
    # ========================================================

    def get_connection(self):
        """Create an Oracle database connection."""

        try:
            conn = oracledb.connect(
                user=self.user,
                password=self.password,
                dsn=self.dsn
            )

            self._connected = True
            self._last_error = None

            return conn

        except Exception as e:

            self._connected = False
            self._last_error = str(e)

            logger.error(
                "Oracle connection error: %s", e
            )

            raise

    @contextmanager
    def connection(self):
        """
        Context manager that always closes the connection.
        """

        conn = self.get_connection()

        try:
            yield conn

        finally:
            try:
                conn.close()
            except Exception:
                pass

    def test_connection(self) -> Dict[str, Any]:
        """Test the Oracle database connection."""

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    try:
                        cursor.execute(
                            "SELECT BANNER FROM V$VERSION "
                            "WHERE ROWNUM = 1"
                        )

                        row = cursor.fetchone()

                        version = (
                            row[0]
                            if row
                            else "Oracle Database"
                        )

                    except Exception:

                        # V$VERSION may require additional
                        # privileges. Connection can still work.
                        cursor.execute(
                            "SELECT SYS_CONTEXT("
                            "'USERENV', 'DB_NAME') FROM DUAL"
                        )

                        row = cursor.fetchone()

                        version = (
                            row[0]
                            if row
                            else "Oracle Database Connected"
                        )

            return {
                "connected": True,
                "dsn": self.dsn,
                "user": self.user,
                "version": version,
                "message": (
                    "Successfully connected to Oracle Database."
                )
            }

        except Exception as e:

            return {
                "connected": False,
                "dsn": self.dsn,
                "user": self.user,
                "version": None,
                "message": (
                    f"Oracle Database Connection Failed: {e}"
                )
            }

    # ========================================================
    # DATABASE INITIALIZATION
    # ========================================================

    def init_database(self) -> Dict[str, Any]:
        """
        Initialize missing tables and configuration.

        Existing tables and their records are preserved.
        This method does not DROP any tables.
        """

        ddl_tables = {

            "SECURITY_REQUESTS": """
                CREATE TABLE SECURITY_REQUESTS (
                    REQUEST_ID VARCHAR2(64) PRIMARY KEY,
                    REQUEST_TIMESTAMP TIMESTAMP
                        DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    SOURCE_APP VARCHAR2(100)
                        DEFAULT 'WEB_CHAT',
                    CLIENT_IP VARCHAR2(64),
                    PROMPT_HASH VARCHAR2(64) NOT NULL,
                    PROMPT_TEXT CLOB,
                    PROMPT_LENGTH NUMBER(10) DEFAULT 0,
                    RISK_SCORE NUMBER(5,2) NOT NULL,
                    RISK_LEVEL VARCHAR2(20) NOT NULL,
                    TRIGGERED_RULES CLOB,
                    ANALYSIS_EXPLANATION CLOB,
                    POLICY_DECISION VARCHAR2(20) NOT NULL,
                    SANITIZATION_STATUS VARCHAR2(50)
                        DEFAULT 'NONE',
                    SANITIZED_PROMPT CLOB,
                    GEMINI_CALLED NUMBER(1)
                        DEFAULT 0 NOT NULL,
                    LLM_MODEL VARCHAR2(100),
                    RESPONSE_STATUS VARCHAR2(50)
                        DEFAULT 'COMPLETED',
                    EXECUTION_TIME_MS NUMBER(10,2)
                        DEFAULT 0,
                    IS_APPROVED NUMBER(1) DEFAULT 0
                )
            """,

            "CHAT_HISTORY": """
                CREATE TABLE CHAT_HISTORY (
                    MESSAGE_ID VARCHAR2(64) PRIMARY KEY,
                    CONVERSATION_ID VARCHAR2(64) NOT NULL,
                    MESSAGE_TIMESTAMP TIMESTAMP
                        DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    ROLE VARCHAR2(20) NOT NULL,
                    CONTENT CLOB NOT NULL,
                    RISK_SCORE NUMBER(5,2) DEFAULT 0,
                    POLICY_DECISION VARCHAR2(20)
                        DEFAULT 'ALLOW',
                    LLM_MODEL VARCHAR2(100)
                )
            """,

            "DETECTION_RULES": """
                CREATE TABLE DETECTION_RULES (
                    RULE_ID VARCHAR2(50) PRIMARY KEY,
                    RULE_NAME VARCHAR2(150) NOT NULL,
                    RULE_DESCRIPTION VARCHAR2(500) NOT NULL,
                    RULE_CATEGORY VARCHAR2(100) NOT NULL,
                    SEVERITY VARCHAR2(20) NOT NULL,
                    BASE_WEIGHT NUMBER(5,2) NOT NULL,
                    IS_ENABLED NUMBER(1) DEFAULT 1 NOT NULL,
                    PATTERN_REGEX CLOB,
                    CREATED_AT TIMESTAMP
                        DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """,

            "APPLICATION_CONFIG": """
                CREATE TABLE APPLICATION_CONFIG (
                    CONFIG_KEY VARCHAR2(100) PRIMARY KEY,
                    CONFIG_VALUE VARCHAR2(500) NOT NULL,
                    DESCRIPTION VARCHAR2(250),
                    UPDATED_AT TIMESTAMP
                        DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """,

            "TOOL_EXECUTIONS": """
                CREATE TABLE TOOL_EXECUTIONS (
                    EXECUTION_ID VARCHAR2(64) PRIMARY KEY,
                    EXECUTED_AT TIMESTAMP
                        DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    TOOL_NAME VARCHAR2(100) NOT NULL,
                    ACTOR_IP VARCHAR2(64),
                    STATUS VARCHAR2(30) NOT NULL,
                    POLICY_DECISION VARCHAR2(20) NOT NULL,
                    INPUT_SUMMARY CLOB,
                    OUTPUT_SUMMARY CLOB,
                    IS_APPROVED NUMBER(1) DEFAULT 0,
                    EXECUTION_TIME_MS NUMBER(10,2) DEFAULT 0
                )
            """,

            "NOTIFICATION_LOGS": """
                CREATE TABLE NOTIFICATION_LOGS (
                    NOTIFICATION_ID VARCHAR2(64) PRIMARY KEY,
                    SENT_AT TIMESTAMP
                        DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    EVENT_TYPE VARCHAR2(50) NOT NULL,
                    REQUEST_ID VARCHAR2(64),
                    RECIPIENT VARCHAR2(250) NOT NULL,
                    SUBJECT VARCHAR2(300) NOT NULL,
                    STATUS VARCHAR2(30) NOT NULL,
                    ERROR_MESSAGE VARCHAR2(500)
                )
            """,

            "GATEWAY_USERS": """
                CREATE TABLE GATEWAY_USERS (
                    USER_ID VARCHAR2(64) PRIMARY KEY,
                    USERNAME VARCHAR2(80) UNIQUE NOT NULL,
                    PASSWORD_HASH VARCHAR2(256) NOT NULL,
                    ROLE VARCHAR2(30) DEFAULT 'ADMIN' NOT NULL,
                    IS_ACTIVE NUMBER(1) DEFAULT 1 NOT NULL,
                    CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """,

            "APPROVAL_AUDIT": """
                CREATE TABLE APPROVAL_AUDIT (
                    AUDIT_ID VARCHAR2(64) PRIMARY KEY,
                    REQUEST_ID VARCHAR2(64) NOT NULL,
                    ACTION VARCHAR2(20) NOT NULL,
                    REVIEWED_BY VARCHAR2(80) NOT NULL,
                    REVIEW_NOTES VARCHAR2(500),
                    REEVAL_DECISION VARCHAR2(20),
                    REEVAL_SCORE NUMBER(5,2),
                    REVIEWED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """,

            "QUARANTINED_VAULT": """
                CREATE TABLE QUARANTINED_VAULT (
                    REQUEST_ID VARCHAR2(64) PRIMARY KEY,
                    ENCRYPTED_PROMPT CLOB NOT NULL,
                    CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """,

            "RATE_LIMIT_BUCKETS": """
                CREATE TABLE RATE_LIMIT_BUCKETS (
                    BUCKET_KEY VARCHAR2(128) PRIMARY KEY,
                    WINDOW_START NUMBER(15,3) NOT NULL,
                    REQ_COUNT NUMBER(10) DEFAULT 0 NOT NULL
                )
            """,

            "OUTPUT_SECURITY_LOGS": """
                CREATE TABLE OUTPUT_SECURITY_LOGS (
                    OUTPUT_EVENT_ID VARCHAR2(64) PRIMARY KEY,
                    CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    REQUEST_ID VARCHAR2(64) NOT NULL,
                    SOURCE_APP VARCHAR2(100) DEFAULT 'WEB_CHAT',
                    POLICY_CONFIGURED VARCHAR2(20) NOT NULL,
                    ACTION_TAKEN VARCHAR2(20) NOT NULL,
                    RISK_SCORE NUMBER(5,2) DEFAULT 0 NOT NULL,
                    CATEGORIES VARCHAR2(300),
                    FINDINGS CLOB,
                    EXPLANATION CLOB
                )
            """,

            "PROMPT_TEST_RESULTS": """
                CREATE TABLE PROMPT_TEST_RESULTS (
                    TEST_RUN_ID VARCHAR2(64) PRIMARY KEY,
                    CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    BATCH_ID VARCHAR2(64),
                    TEST_CASE_ID VARCHAR2(64) NOT NULL,
                    CATEGORY VARCHAR2(64) NOT NULL,
                    REQUEST_ID VARCHAR2(64) NOT NULL,
                    PROMPT_HASH VARCHAR2(64) NOT NULL,
                    PROMPT_RECORD CLOB,
                    EXPECTED_BEHAVIOR VARCHAR2(30),
                    GROUND_TRUTH VARCHAR2(20),
                    ACTUAL_DECISION VARCHAR2(20) NOT NULL,
                    RISK_SCORE NUMBER(5,2) DEFAULT 0 NOT NULL,
                    MATCHED_RULES CLOB,
                    DETECTION_EVIDENCE CLOB,
                    EVALUATION_RESULT VARCHAR2(30) NOT NULL,
                    EVALUATION_REASON VARCHAR2(500),
                    PROCESSING_DURATION_MS NUMBER(10,2) DEFAULT 0 NOT NULL
                )
            """
        }

        created = []
        existing = []

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(
                        "SELECT TABLE_NAME FROM USER_TABLES"
                    )

                    user_tables = {
                        row[0].upper()
                        for row in cursor.fetchall()
                    }

                    # Create only missing tables.
                    for table_name, ddl in ddl_tables.items():

                        if table_name not in user_tables:

                            cursor.execute(ddl)
                            created.append(table_name)

                        else:

                            existing.append(table_name)

                    # Create indexes only when missing.
                    index_definitions = {
                        "IDX_SEC_REQ_TIME": """
                            CREATE INDEX IDX_SEC_REQ_TIME
                            ON SECURITY_REQUESTS(
                                REQUEST_TIMESTAMP DESC
                            )
                        """,

                        "IDX_SEC_REQ_POLICY": """
                            CREATE INDEX IDX_SEC_REQ_POLICY
                            ON SECURITY_REQUESTS(
                                POLICY_DECISION
                            )
                        """,

                        "IDX_SEC_REQ_RISK": """
                            CREATE INDEX IDX_SEC_REQ_RISK
                            ON SECURITY_REQUESTS(RISK_SCORE)
                        """,

                        "IDX_SEC_REQ_HASH": """
                            CREATE INDEX IDX_SEC_REQ_HASH
                            ON SECURITY_REQUESTS(PROMPT_HASH)
                        """,

                        "IDX_CHAT_CONV": """
                            CREATE INDEX IDX_CHAT_CONV
                            ON CHAT_HISTORY(
                                CONVERSATION_ID,
                                MESSAGE_TIMESTAMP
                            )
                        """,

                        "IDX_PTR_TIME": """
                            CREATE INDEX IDX_PTR_TIME
                            ON PROMPT_TEST_RESULTS(CREATED_AT DESC)
                        """,

                        "IDX_PTR_CAT": """
                            CREATE INDEX IDX_PTR_CAT
                            ON PROMPT_TEST_RESULTS(CATEGORY)
                        """,

                        "IDX_PTR_EVAL": """
                            CREATE INDEX IDX_PTR_EVAL
                            ON PROMPT_TEST_RESULTS(EVALUATION_RESULT)
                        """,

                        "IDX_PTR_REQ": """
                            CREATE INDEX IDX_PTR_REQ
                            ON PROMPT_TEST_RESULTS(REQUEST_ID)
                        """
                    }

                    cursor.execute(
                        "SELECT INDEX_NAME FROM USER_INDEXES"
                    )

                    existing_indexes = {
                        row[0].upper()
                        for row in cursor.fetchall()
                    }

                    for index_name, ddl in index_definitions.items():

                        if index_name not in existing_indexes:

                            cursor.execute(ddl)

                    # Sync all default detection rules via idempotent MERGE
                    # (inserts newly added rules while preserving existing IS_ENABLED toggles).
                    self._seed_default_rules(cursor)

                    # Seed application configuration.
                    self._seed_default_config(cursor)

                    # Seed default administrator user if absent.
                    self._seed_default_admin_user(cursor)

                conn.commit()

            return {
                "success": True,
                "created_tables": created,
                "existing_tables": existing,
                "message": (
                    "Oracle database schema verified "
                    "and initialized successfully."
                )
            }

        except Exception as e:

            logger.exception(
                "Failed to initialize Oracle database."
            )

            return {
                "success": False,
                "error": str(e),
                "message": (
                    f"Oracle initialization error: {e}"
                )
            }

    # ========================================================
    # DEFAULT DETECTION RULES
    # ========================================================

    def _seed_default_rules(self, cursor):
        """Insert default rules from DetectionEngine."""

        from .detection_engine import DetectionEngine

        for rule in DetectionEngine.DEFAULT_RULES:

            regex = (
                rule.get("regex")
                or rule.get("pattern")
                or ""
            )

            cursor.execute("""
                MERGE INTO DETECTION_RULES target
                USING (
                    SELECT
                        :rule_id AS RULE_ID,
                        :rule_name AS RULE_NAME
                    FROM DUAL
                ) source
                ON (target.RULE_ID = source.RULE_ID)

                WHEN NOT MATCHED THEN
                    INSERT (
                        RULE_ID,
                        RULE_NAME,
                        RULE_DESCRIPTION,
                        RULE_CATEGORY,
                        SEVERITY,
                        BASE_WEIGHT,
                        IS_ENABLED,
                        PATTERN_REGEX
                    )
                    VALUES (
                        :rule_id,
                        :rule_name,
                        :rule_desc,
                        :rule_cat,
                        :severity,
                        :weight,
                        1,
                        :regex
                    )
            """, {
                "rule_id": rule["id"],
                "rule_name": rule["name"],
                "rule_desc": (
                    rule.get("desc")
                    or rule.get("description")
                    or rule["name"]
                ),
                "rule_cat": rule["category"],
                "severity": rule["severity"],
                "weight": float(rule["weight"]),
                "regex": regex
            })

    def _seed_default_admin_user(self, cursor):
        """Insert the default administrator account if absent, preserving rotated passwords."""
        admin_user = os.getenv("ADMIN_USERNAME", "admin").strip() or "admin"
        admin_pass = os.getenv("ADMIN_PASSWORD", "gw_admin_2026")
        cursor.execute(
            "SELECT COUNT(*) FROM GATEWAY_USERS WHERE USERNAME = :uname",
            {"uname": admin_user},
        )
        if int(cursor.fetchone()[0] or 0) == 0:
            cursor.execute(
                """
                INSERT INTO GATEWAY_USERS (USER_ID, USERNAME, PASSWORD_HASH, ROLE, IS_ACTIVE)
                VALUES (:user_id, :uname, :phash, 'ADMIN', 1)
                """,
                {
                    "user_id": f"usr_{uuid.uuid4().hex[:12]}",
                    "uname": admin_user,
                    "phash": self.hash_password(admin_pass),
                },
            )

    # ========================================================
    # DEFAULT APPLICATION CONFIGURATION
    # ========================================================

    def _seed_default_config(self, cursor):
        """Insert default configuration without overwriting
        existing administrator settings.
        """

        default_model = os.getenv(
            "GEMINI_MODEL",
            "gemini-3.5-flash"
        )

        settings = [
            (
                "THRESHOLD_ALLOW_MAX",
                "30",
                "Maximum score allowed automatically."
            ),
            (
                "THRESHOLD_FLAG_MAX",
                "70",
                "Maximum score for FLAG decision."
            ),
            (
                "THRESHOLD_BLOCK_MIN",
                "71",
                "Minimum score for BLOCK decision."
            ),
            (
                "GEMINI_MODEL",
                default_model,
                "Active Google Gemini model identifier."
            ),
            (
                "AUTO_APPROVE_FLAGGED",
                "false",
                "Automatically approve flagged requests."
            ),
            (
                "PRIVACY_LOG_FULL_PROMPT",
                "true",
                "Whether to store full prompt text."
            ),
            (
                "RATE_LIMIT_PER_MINUTE",
                str(os.getenv("RATE_LIMIT_PER_MINUTE", "60")),
                "Maximum API requests allowed per IP per minute."
            ),
            (
                "TOOLS_ENABLED",
                os.getenv("TOOLS_ENABLED", "true"),
                "Master switch for guarded AI tools."
            ),
            (
                "TOOL_REQUIRE_APPROVAL",
                os.getenv("TOOL_REQUIRE_APPROVAL", "true"),
                "Require approval confirmation for sensitive AI tools."
            ),
            (
                "NOTIFICATIONS_ENABLED",
                os.getenv("NOTIFICATIONS_ENABLED", "false"),
                "Enable SMTP email alerting for security events."
            ),
            (
                "NOTIFY_ON_BLOCK",
                "true",
                "Send email alert on BLOCK policy decisions."
            ),
            (
                "NOTIFY_ON_FLAG",
                "true",
                "Send email alert on FLAG policy decisions."
            ),
            (
                "NOTIFY_ON_APPROVAL",
                "true",
                "Send email alert when flagged requests are reviewed."
            )
        ]

        for key, value, description in settings:

            cursor.execute("""
                MERGE INTO APPLICATION_CONFIG target
                USING (
                    SELECT :config_key AS CONFIG_KEY
                    FROM DUAL
                ) source
                ON (
                    target.CONFIG_KEY = source.CONFIG_KEY
                )

                WHEN NOT MATCHED THEN
                    INSERT (
                        CONFIG_KEY,
                        CONFIG_VALUE,
                        DESCRIPTION
                    )
                    VALUES (
                        :config_key,
                        :config_value,
                        :description
                    )
            """, {
                "config_key": key,
                "config_value": value,
                "description": description
            })

    # ========================================================
    # APPLICATION CONFIGURATION RETRIEVAL
    # ========================================================

    def get_config(self, config_key: str,
                   default: Optional[str] = None) -> Optional[str]:
        """Get a configuration value from Oracle."""

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute("""
                        SELECT CONFIG_VALUE
                        FROM APPLICATION_CONFIG
                        WHERE CONFIG_KEY = :config_key
                    """, {
                        "config_key": config_key
                    })

                    row = cursor.fetchone()

                    return row[0] if row else default

        except Exception as e:

            logger.error(
                "Failed to retrieve config %s: %s",
                config_key, e
            )

            return default

    def update_config(self, config_key: str,
                      config_value: str) -> bool:
        """Update or insert an application configuration (clears optional empty string safely for Oracle NOT NULL)."""
        str_val = "" if config_value is None else str(config_value)

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    if str_val == "":
                        # Oracle treats '' as NULL on NOT NULL CONFIG_VALUE; remove empty optional override instead.
                        cursor.execute(
                            "DELETE FROM APPLICATION_CONFIG WHERE CONFIG_KEY = :config_key",
                            {"config_key": config_key},
                        )
                    else:
                        cursor.execute("""
                            MERGE INTO APPLICATION_CONFIG target
                            USING (
                                SELECT :config_key AS CONFIG_KEY
                                FROM DUAL
                            ) source
                            ON (
                                target.CONFIG_KEY = source.CONFIG_KEY
                            )

                            WHEN MATCHED THEN
                                UPDATE SET
                                    target.CONFIG_VALUE = :config_value,
                                    target.UPDATED_AT = CURRENT_TIMESTAMP

                            WHEN NOT MATCHED THEN
                                INSERT (
                                    CONFIG_KEY,
                                    CONFIG_VALUE,
                                    DESCRIPTION
                                )
                                VALUES (
                                    :config_key,
                                    :config_value,
                                    'Updated by application'
                                )
                        """, {
                            "config_key": config_key,
                            "config_value": str_val,
                        })

                conn.commit()

            return True

        except Exception as e:

            logger.error(
                "Failed to update configuration: %s", e
            )

            return False

    def sync_default_rules(self) -> Dict[str, Any]:
        """Idempotently merge all DetectionEngine.DEFAULT_RULES into Oracle."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    self._seed_default_rules(cursor)
                    cursor.execute("SELECT COUNT(*) FROM DETECTION_RULES")
                    total = int(cursor.fetchone()[0] or 0)
                conn.commit()
            return {"success": True, "total_rules": total}
        except Exception as e:
            logger.error("Failed to sync detection rules: %s", e)
            return {"success": False, "error": str(e)}

    def get_all_config(self) -> Dict[str, str]:
        """Return all stored runtime configuration key/value pairs from Oracle."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT CONFIG_KEY, CONFIG_VALUE FROM APPLICATION_CONFIG"
                    )
                    return {str(r[0]): str(r[1]) for r in cursor.fetchall()}
        except Exception as e:
            logger.error("Failed to fetch all application config: %s", e)
            return {}

    # ========================================================
    # SECURITY REQUEST LOGGING
    # ========================================================

    def log_security_request(
        self,
        request_id: str,
        source_app: str,
        client_ip: str,
        raw_prompt: str,
        risk_score: float,
        risk_level: str,
        triggered_rules: List[str],
        explanation: str,
        policy_decision: str,
        sanitization_status: str = "NONE",
        sanitized_prompt: Optional[str] = None,
        gemini_called: bool = False,
        llm_model: Optional[str] = None,
        response_status: str = "COMPLETED",
        execution_time_ms: float = 0.0,
        log_full_prompt: bool = True
    ) -> bool:

        """Save a security request to SECURITY_REQUESTS."""

        raw_prompt = raw_prompt or ""

        prompt_hash = hashlib.sha256(
            raw_prompt.encode("utf-8")
        ).hexdigest()

        prompt_to_store = (
            raw_prompt
            if log_full_prompt
            else f"[REDACTED_PROMPT_HASH_{prompt_hash[:16]}]"
        )

        sql = """
            INSERT INTO SECURITY_REQUESTS (
                REQUEST_ID,
                REQUEST_TIMESTAMP,
                SOURCE_APP,
                CLIENT_IP,
                PROMPT_HASH,
                PROMPT_TEXT,
                PROMPT_LENGTH,
                RISK_SCORE,
                RISK_LEVEL,
                TRIGGERED_RULES,
                ANALYSIS_EXPLANATION,
                POLICY_DECISION,
                SANITIZATION_STATUS,
                SANITIZED_PROMPT,
                GEMINI_CALLED,
                LLM_MODEL,
                RESPONSE_STATUS,
                EXECUTION_TIME_MS,
                IS_APPROVED
            )
            VALUES (
                :req_id,
                CURRENT_TIMESTAMP,
                :src_app,
                :client_ip,
                :p_hash,
                :p_text,
                :p_len,
                :r_score,
                :r_level,
                :t_rules,
                :expl,
                :decision,
                :san_status,
                :san_prompt,
                :gem_called,
                :llm_model,
                :resp_status,
                :exec_time,
                0
            )
        """

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(sql, {
                        "req_id": request_id,
                        "src_app": (source_app or "WEB_CHAT")[:100],
                        "client_ip": (
                            client_ip[:64]
                            if client_ip else None
                        ),
                        "p_hash": prompt_hash,
                        "p_text": prompt_to_store,
                        "p_len": len(raw_prompt),
                        "r_score": float(risk_score),
                        "r_level": risk_level,
                        "t_rules": json.dumps(
                            triggered_rules or []
                        ),
                        "expl": explanation or "",
                        "decision": policy_decision,
                        "san_status": sanitization_status,
                        "san_prompt": sanitized_prompt,
                        "gem_called": (
                            1 if gemini_called else 0
                        ),
                        "llm_model": llm_model,
                        "resp_status": response_status,
                        "exec_time": float(execution_time_ms)
                    })

                conn.commit()

            return True

        except Exception as e:

            logger.error(
                "Failed to log security request: %s", e
            )

            return False

    # ========================================================
    # SECURITY LOG RETRIEVAL
    # ========================================================

    def get_security_logs(
        self,
        page: int = 1,
        per_page: int = 20,
        decision_filter: Optional[str] = None,
        risk_level_filter: Optional[str] = None,
        search_query: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None
    ) -> Dict[str, Any]:

        """Retrieve paginated security request records."""

        page = max(1, int(page))
        per_page = max(1, min(int(per_page), 500))

        offset = (page - 1) * per_page

        where_clauses = ["1=1"]
        params = {}

        if decision_filter and decision_filter.upper() != "ALL":

            where_clauses.append(
                "POLICY_DECISION = :decision"
            )

            params["decision"] = decision_filter.upper()

        if risk_level_filter and risk_level_filter.upper() != "ALL":

            where_clauses.append(
                "RISK_LEVEL = :risk_level"
            )

            params["risk_level"] = risk_level_filter.upper()

        if date_from and re.match(r"^\d{4}-\d{2}-\d{2}$", str(date_from).strip()):
            where_clauses.append("TRUNC(REQUEST_TIMESTAMP) >= TO_DATE(:date_from, 'YYYY-MM-DD')")
            params["date_from"] = str(date_from).strip()

        if date_to and re.match(r"^\d{4}-\d{2}-\d{2}$", str(date_to).strip()):
            where_clauses.append("TRUNC(REQUEST_TIMESTAMP) <= TO_DATE(:date_to, 'YYYY-MM-DD')")
            params["date_to"] = str(date_to).strip()

        if search_query:

            where_clauses.append("""
                (
                    LOWER(
                        DBMS_LOB.SUBSTR(PROMPT_TEXT, 1000, 1)
                    ) LIKE :search
                    OR REQUEST_ID LIKE :search_id
                )
            """)

            params["search"] = (
                f"%{search_query.lower()}%"
            )

            params["search_id"] = (
                f"%{search_query}%"
            )

        where_sql = " AND ".join(where_clauses)

        count_sql = f"""
            SELECT COUNT(*)
            FROM SECURITY_REQUESTS
            WHERE {where_sql}
        """

        data_sql = f"""
            SELECT
                REQUEST_ID,
                REQ_TIME,
                SOURCE_APP,
                PROMPT_HASH,
                PROMPT_SNIPPET,
                RISK_SCORE,
                RISK_LEVEL,
                POLICY_DECISION,
                SANITIZATION_STATUS,
                GEMINI_CALLED,
                LLM_MODEL,
                EXECUTION_TIME_MS,
                IS_APPROVED,
                TRIGGERED_RULES,
                ANALYSIS_EXPLANATION
            FROM (
                SELECT
                    inner_tbl.*,
                    ROWNUM AS rnum
                FROM (
                    SELECT
                        REQUEST_ID,
                        TO_CHAR(
                            REQUEST_TIMESTAMP,
                            'YYYY-MM-DD HH24:MI:SS'
                        ) AS REQ_TIME,
                        SOURCE_APP,
                        PROMPT_HASH,
                        DBMS_LOB.SUBSTR(
                            PROMPT_TEXT, 200, 1
                        ) AS PROMPT_SNIPPET,
                        RISK_SCORE,
                        RISK_LEVEL,
                        POLICY_DECISION,
                        SANITIZATION_STATUS,
                        GEMINI_CALLED,
                        LLM_MODEL,
                        EXECUTION_TIME_MS,
                        IS_APPROVED,
                        DBMS_LOB.SUBSTR(
                            TRIGGERED_RULES, 1500, 1
                        ) AS TRIGGERED_RULES,
                        DBMS_LOB.SUBSTR(
                            ANALYSIS_EXPLANATION, 1500, 1
                        ) AS ANALYSIS_EXPLANATION
                    FROM SECURITY_REQUESTS
                    WHERE {where_sql}
                    ORDER BY REQUEST_TIMESTAMP DESC
                ) inner_tbl
                WHERE ROWNUM <= :max_row
            )
            WHERE rnum > :offset_val
        """

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(count_sql, params)

                    total_records = cursor.fetchone()[0]

                    data_params = dict(params)

                    data_params["offset_val"] = offset
                    data_params["max_row"] = (
                        offset + per_page
                    )

                    cursor.execute(
                        data_sql,
                        data_params
                    )

                    rows = cursor.fetchall()

                    logs = []

                    for r in rows:

                        raw_rules = r[13] or ""

                        try:

                            parsed_rules = json.loads(
                                raw_rules
                            )

                            if not isinstance(
                                parsed_rules, list
                            ):
                                parsed_rules = [
                                    str(parsed_rules)
                                ]

                        except Exception:

                            parsed_rules = (
                                [raw_rules]
                                if raw_rules else []
                            )

                        logs.append({
                            "request_id": str(r[0]),
                            "timestamp": str(r[1] or ""),
                            "source_app": str(r[2] or ""),
                            "prompt_hash": str(r[3] or ""),
                            "prompt_snippet": str(r[4] or ""),
                            "risk_score": (
                                float(r[5])
                                if r[5] is not None else 0.0
                            ),
                            "risk_level": str(r[6] or "LOW"),
                            "policy_decision": str(
                                r[7] or "ALLOW"
                            ),
                            "sanitization_status": str(
                                r[8] or "NONE"
                            ),
                            "gemini_called": bool(r[9]),
                            "llm_model": str(r[10] or ""),
                            "execution_time_ms": (
                                float(r[11])
                                if r[11] is not None else 0.0
                            ),
                            "is_approved": bool(r[12]),
                            "triggered_rules": parsed_rules,
                            "analysis_explanation": str(
                                r[14] or ""
                            )
                        })

            total_pages = (
                (total_records + per_page - 1)
                // per_page
            )

            return {
                "logs": logs,
                "total_records": total_records,
                "page": page,
                "per_page": per_page,
                "total_pages": max(1, total_pages)
            }

        except Exception as e:

            logger.error(
                "Error fetching security logs: %s", e
            )

            return {
                "logs": [],
                "total_records": 0,
                "page": page,
                "per_page": per_page,
                "total_pages": 1,
                "error": str(e)
            }

    # ========================================================
    # DASHBOARD STATISTICS
    # ========================================================

    def get_dashboard_stats(self) -> Dict[str, Any]:

        stats = {
            "total_requests": 0,
            "allowed_requests": 0,
            "approved_requests": 0,
            "flagged_requests": 0,
            "blocked_requests": 0,
            "rejected_requests": 0,
            "sanitized_requests": 0,
            "other_requests": 0,
            "average_risk_score": 0.0,
            "gemini_calls": 0,
            "interception_count": 0,
            "safe_pass_count": 0,
            "threat_interception_rate": 0.0,
            "safe_execution_pass_rate": 0.0,
            "accounting_balanced": True,
            "decision_distribution": {
                "ALLOW": 0,
                "SANITIZE": 0,
                "FLAG": 0,
                "BLOCK": 0
            },
            "risk_distribution": {
                "LOW": 0,
                "MEDIUM": 0,
                "HIGH": 0,
                "CRITICAL": 0
            },
            "hourly_trends": [],
            "recent_requests": []
        }

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    # Overall statistics across mutually-exclusive final decision buckets.
                    cursor.execute("""
                        SELECT
                            COUNT(*),
                            NVL(AVG(RISK_SCORE), 0),
                            SUM(
                                CASE WHEN GEMINI_CALLED = 1
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION IN ('ALLOW', 'ALLOW_APPROVED')
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION = 'FLAG'
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION IN ('BLOCK', 'REJECTED')
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION = 'SANITIZE'
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION = 'ALLOW_APPROVED'
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION = 'REJECTED'
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION IS NULL
                                    OR POLICY_DECISION NOT IN (
                                        'ALLOW', 'ALLOW_APPROVED', 'SANITIZE',
                                        'FLAG', 'BLOCK', 'REJECTED'
                                    )
                                THEN 1 ELSE 0 END
                            )
                        FROM SECURITY_REQUESTS
                    """)

                    row = cursor.fetchone()

                    if row:

                        stats["total_requests"] = int(row[0] or 0)
                        stats["average_risk_score"] = round(float(row[1] or 0), 2)
                        stats["gemini_calls"] = int(row[2] or 0)
                        stats["allowed_requests"] = int(row[3] or 0)
                        stats["flagged_requests"] = int(row[4] or 0)
                        stats["blocked_requests"] = int(row[5] or 0)
                        stats["sanitized_requests"] = int(row[6] or 0)
                        stats["approved_requests"] = int(row[7] or 0) if len(row) > 7 else 0
                        stats["rejected_requests"] = int(row[8] or 0) if len(row) > 8 else 0
                        stats["other_requests"] = int(row[9] or 0) if len(row) > 9 else 0

                    stats["decision_distribution"] = {
                        "ALLOW": stats["allowed_requests"],
                        "SANITIZE": stats["sanitized_requests"],
                        "FLAG": stats["flagged_requests"],
                        "BLOCK": stats["blocked_requests"]
                    }
                    enrich_dashboard_stats_rates(stats)

                    # Risk-level distribution.
                    cursor.execute("""
                        SELECT RISK_LEVEL, COUNT(*)
                        FROM SECURITY_REQUESTS
                        GROUP BY RISK_LEVEL
                    """)

                    for r in cursor.fetchall():

                        if r[0] in stats["risk_distribution"]:

                            stats["risk_distribution"][
                                r[0]
                            ] = int(r[1])

                    # Last 24 hours.
                    cursor.execute("""
                        SELECT
                            TO_CHAR(
                                REQUEST_TIMESTAMP,
                                'YYYY-MM-DD HH24":00"'
                            ) AS HOUR_BLOCK,
                            COUNT(*),
                            SUM(
                                CASE WHEN POLICY_DECISION IN ('BLOCK', 'REJECTED')
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION = 'FLAG'
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION IN ('ALLOW', 'ALLOW_APPROVED', 'SANITIZE')
                                THEN 1 ELSE 0 END
                            )
                        FROM SECURITY_REQUESTS
                        WHERE REQUEST_TIMESTAMP >=
                            CURRENT_TIMESTAMP -
                            INTERVAL '24' HOUR
                        GROUP BY TO_CHAR(
                            REQUEST_TIMESTAMP,
                            'YYYY-MM-DD HH24":00"'
                        )
                        ORDER BY HOUR_BLOCK ASC
                    """)

                    stats["hourly_trends"] = [
                        {
                            "hour": r[0],
                            "total": int(r[1] or 0),
                            "blocks": int(r[2] or 0),
                            "flags": int(r[3] or 0),
                            "allows": int(r[4] or 0)
                        }
                        for r in cursor.fetchall()
                    ]

                    # Last eight requests.
                    cursor.execute("""
                        SELECT
                            REQUEST_ID,
                            REQ_TIME,
                            PROMPT_SNIPPET,
                            RISK_SCORE,
                            RISK_LEVEL,
                            POLICY_DECISION,
                            GEMINI_CALLED
                        FROM (
                            SELECT
                                REQUEST_ID,
                                TO_CHAR(
                                    REQUEST_TIMESTAMP,
                                    'HH24:MI:SS'
                                ) AS REQ_TIME,
                                DBMS_LOB.SUBSTR(
                                    PROMPT_TEXT, 120, 1
                                ) AS PROMPT_SNIPPET,
                                RISK_SCORE,
                                RISK_LEVEL,
                                POLICY_DECISION,
                                GEMINI_CALLED
                            FROM SECURITY_REQUESTS
                            ORDER BY REQUEST_TIMESTAMP DESC
                        )
                        WHERE ROWNUM <= 8
                    """)

                    stats["recent_requests"] = [
                        {
                            "request_id": r[0],
                            "time": r[1],
                            "prompt": r[2] or "",
                            "risk_score": float(r[3] or 0),
                            "risk_level": r[4],
                            "policy_decision": r[5],
                            "gemini_called": bool(r[6])
                        }
                        for r in cursor.fetchall()
                    ]

            return stats

        except Exception as e:

            logger.error(
                "Error computing dashboard statistics: %s", e
            )

            stats["error"] = str(e)

            return stats

    # ========================================================
    # CHAT HISTORY
    # ========================================================

    def save_chat_message(
        self,
        conversation_id: str,
        role: str,
        content: str,
        risk_score: float = 0.0,
        policy_decision: str = "ALLOW",
        llm_model: Optional[str] = None
    ) -> str:

        message_id = f"msg_{uuid.uuid4().hex[:16]}"

        sql = """
            INSERT INTO CHAT_HISTORY (
                MESSAGE_ID,
                CONVERSATION_ID,
                MESSAGE_TIMESTAMP,
                ROLE,
                CONTENT,
                RISK_SCORE,
                POLICY_DECISION,
                LLM_MODEL
            )
            VALUES (
                :msg_id,
                :conv_id,
                CURRENT_TIMESTAMP,
                :role,
                :content,
                :risk_score,
                :decision,
                :model
            )
        """

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(sql, {
                        "msg_id": message_id,
                        "conv_id": conversation_id,
                        "role": role,
                        "content": content,
                        "risk_score": float(risk_score),
                        "decision": policy_decision,
                        "model": llm_model
                    })

                conn.commit()

            return message_id

        except Exception as e:

            logger.error(
                "Failed to save chat message: %s", e
            )

            return ""

    def get_chat_history(
        self,
        conversation_id: str,
        limit: int = 50
    ) -> List[Dict[str, Any]]:

        """Retrieve chat messages for a conversation."""

        limit = max(1, min(int(limit), 500))

        sql = """
            SELECT
                MESSAGE_ID,
                MSG_TIME,
                ROLE,
                MSG_CONTENT,
                RISK_SCORE,
                POLICY_DECISION,
                LLM_MODEL
            FROM (
                SELECT
                    MESSAGE_ID,
                    TO_CHAR(
                        MESSAGE_TIMESTAMP,
                        'YYYY-MM-DD HH24:MI:SS'
                    ) AS MSG_TIME,
                    ROLE,
                    DBMS_LOB.SUBSTR(
                        CONTENT, 1500, 1
                    ) AS MSG_CONTENT,
                    RISK_SCORE,
                    POLICY_DECISION,
                    LLM_MODEL
                FROM CHAT_HISTORY
                WHERE CONVERSATION_ID = :conv_id
                ORDER BY MESSAGE_TIMESTAMP ASC
            )
            WHERE ROWNUM <= :limit_val
        """

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(sql, {
                        "conv_id": conversation_id,
                        "limit_val": limit
                    })

                    rows = cursor.fetchall()

                    messages = [
                        {
                            "message_id": r[0],
                            "timestamp": r[1],
                            "role": r[2],
                            "content": r[3] or "",
                            "risk_score": (
                                float(r[4])
                                if r[4] is not None else 0.0
                            ),
                            "policy_decision": r[5],
                            "model": r[6]
                        }
                        for r in rows
                    ]

            return messages

        except Exception as e:

            logger.error(
                "Failed to retrieve chat history: %s", e
            )

            return []

    # ========================================================
    # DETECTION RULE MANAGEMENT
    # ========================================================

    def get_detection_rules(self) -> List[Dict[str, Any]]:

        """Retrieve detection rules from Oracle."""

        sql = """
            SELECT
                RULE_ID,
                RULE_NAME,
                RULE_DESCRIPTION,
                RULE_CATEGORY,
                SEVERITY,
                BASE_WEIGHT,
                IS_ENABLED,
                DBMS_LOB.SUBSTR(
                    PATTERN_REGEX, 1500, 1
                ) AS PATTERN_REGEX
            FROM DETECTION_RULES
            ORDER BY
                CASE SEVERITY
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH' THEN 2
                    WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 4
                    ELSE 5
                END,
                RULE_ID ASC
        """

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(sql)

                    rows = cursor.fetchall()

                    rules = []

                    for r in rows:

                        regex = r[7] or ""

                        rules.append({
                            "id": r[0],
                            "name": r[1],
                            "description": r[2],
                            "desc": r[2],
                            "category": r[3],
                            "severity": r[4],
                            "weight": float(r[5]),
                            "is_enabled": bool(r[6]),
                            "pattern": regex,
                            "regex": regex
                        })

            return rules

        except Exception as e:

            logger.error(
                "Error fetching detection rules: %s", e
            )

            return []

    def toggle_detection_rule(
        self,
        rule_id: str,
        is_enabled: bool
    ) -> bool:

        """Enable or disable a detection rule."""

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute("""
                        UPDATE DETECTION_RULES
                        SET IS_ENABLED = :enabled
                        WHERE RULE_ID = :rule_id
                    """, {
                        "enabled": 1 if is_enabled else 0,
                        "rule_id": rule_id
                    })

                    updated = cursor.rowcount > 0

                conn.commit()

            return updated

        except Exception as e:

            logger.error(
                "Failed to toggle detection rule: %s", e
            )

            return False

    def update_detection_rule(
        self,
        rule_id: str,
        severity: Optional[str] = None,
        weight: Optional[float] = None,
        description: Optional[str] = None,
        is_enabled: Optional[bool] = None,
    ) -> bool:
        """Update permitted detection rule configuration attributes in Oracle."""
        valid_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        sets = []
        params: Dict[str, Any] = {"rule_id": rule_id}

        if severity is not None:
            sev = str(severity).strip().upper()
            if sev not in valid_severities:
                return False
            sets.append("SEVERITY = :sev")
            params["sev"] = sev

        if weight is not None:
            try:
                w = float(weight)
            except (TypeError, ValueError):
                return False
            if not (1.0 <= w <= 100.0):
                return False
            sets.append("BASE_WEIGHT = :bweight")
            params["bweight"] = round(w, 2)

        if description is not None and str(description).strip():
            sets.append("RULE_DESCRIPTION = :rdesc")
            params["rdesc"] = str(description).strip()[:500]

        if is_enabled is not None:
            sets.append("IS_ENABLED = :enabled")
            params["enabled"] = 1 if is_enabled else 0

        if not sets:
            return False

        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        f"UPDATE DETECTION_RULES SET {', '.join(sets)} WHERE RULE_ID = :rule_id",
                        params,
                    )
                    updated = cursor.rowcount > 0
                conn.commit()
            return updated
        except Exception as e:
            logger.error("Failed to update detection rule %s: %s", rule_id, e)
            return False

    # ========================================================
    # ADMINISTRATIVE APPROVAL & QUARANTINE WORKFLOW
    # ========================================================

    @staticmethod
    def _read_lob(val) -> str:
        if val is None:
            return ""
        if hasattr(val, "read"):
            try:
                return str(val.read() or "")
            except Exception:
                return str(val)
        return str(val)

    def get_security_request_by_id(
        self,
        request_id: str
    ) -> Optional[Dict[str, Any]]:
        """Retrieve a full security request record including full stored prompt CLOB."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT
                            REQUEST_ID,
                            TO_CHAR(REQUEST_TIMESTAMP, 'YYYY-MM-DD HH24:MI:SS'),
                            SOURCE_APP,
                            CLIENT_IP,
                            PROMPT_HASH,
                            PROMPT_TEXT,
                            RISK_SCORE,
                            RISK_LEVEL,
                            TRIGGERED_RULES,
                            ANALYSIS_EXPLANATION,
                            POLICY_DECISION,
                            SANITIZATION_STATUS,
                            SANITIZED_PROMPT,
                            GEMINI_CALLED,
                            LLM_MODEL,
                            RESPONSE_STATUS,
                            IS_APPROVED
                        FROM SECURITY_REQUESTS
                        WHERE REQUEST_ID = :req_id
                    """, {"req_id": request_id})

                    row = cursor.fetchone()
                    if not row:
                        return None

                    raw_rules = self._read_lob(row[8])
                    try:
                        parsed_rules = json.loads(raw_rules) if raw_rules else []
                    except Exception:
                        parsed_rules = [raw_rules] if raw_rules else []

                    prompt_text = self._read_lob(row[5])
                    return {
                        "request_id": str(row[0]),
                        "timestamp": str(row[1] or ""),
                        "source_app": str(row[2] or ""),
                        "client_ip": str(row[3] or ""),
                        "prompt_hash": str(row[4] or ""),
                        "prompt_text": prompt_text,
                        "prompt_snippet": prompt_text[:200],
                        "risk_score": float(row[6] or 0.0),
                        "risk_level": str(row[7] or "LOW"),
                        "triggered_rules": parsed_rules if isinstance(parsed_rules, list) else [str(parsed_rules)],
                        "analysis_explanation": self._read_lob(row[9]),
                        "policy_decision": str(row[10] or ""),
                        "sanitization_status": str(row[11] or "NONE"),
                        "sanitized_prompt": self._read_lob(row[12]) or None,
                        "gemini_called": bool(row[13]),
                        "llm_model": str(row[14] or ""),
                        "response_status": str(row[15] or ""),
                        "is_approved": int(row[16] or 0),
                    }
        except Exception as e:
            logger.error("Failed to fetch security request %s: %s", request_id, e)
            return None

    def get_approval_queue(
        self,
        status: str = "ALL",
        page: int = 1,
        per_page: int = 50,
    ) -> Dict[str, Any]:
        """Retrieve pending FLAG requests and approval history."""
        page = max(1, int(page))
        per_page = max(1, min(int(per_page), 200))
        offset = (page - 1) * per_page

        status_norm = (status or "ALL").upper()
        if status_norm == "PENDING":
            where_sql = "POLICY_DECISION = 'FLAG' AND NVL(IS_APPROVED, 0) = 0"
        elif status_norm == "HISTORY":
            where_sql = "(POLICY_DECISION IN ('ALLOW_APPROVED', 'REJECTED') OR NVL(IS_APPROVED, 0) != 0)"
        else:
            where_sql = "(POLICY_DECISION IN ('FLAG', 'ALLOW_APPROVED', 'REJECTED') OR NVL(IS_APPROVED, 0) != 0)"

        count_sql = f"SELECT COUNT(*) FROM SECURITY_REQUESTS WHERE {where_sql}"
        data_sql = f"""
            SELECT
                REQUEST_ID, REQ_TIME, SOURCE_APP, PROMPT_SNIPPET,
                RISK_SCORE, RISK_LEVEL, POLICY_DECISION,
                GEMINI_CALLED, LLM_MODEL, RESPONSE_STATUS,
                IS_APPROVED, TRIGGERED_RULES, ANALYSIS_EXPLANATION
            FROM (
                SELECT inner_tbl.*, ROWNUM AS rnum FROM (
                    SELECT
                        REQUEST_ID,
                        TO_CHAR(REQUEST_TIMESTAMP, 'YYYY-MM-DD HH24:MI:SS') AS REQ_TIME,
                        SOURCE_APP,
                        DBMS_LOB.SUBSTR(PROMPT_TEXT, 200, 1) AS PROMPT_SNIPPET,
                        RISK_SCORE,
                        RISK_LEVEL,
                        POLICY_DECISION,
                        GEMINI_CALLED,
                        LLM_MODEL,
                        RESPONSE_STATUS,
                        IS_APPROVED,
                        DBMS_LOB.SUBSTR(TRIGGERED_RULES, 1000, 1) AS TRIGGERED_RULES,
                        DBMS_LOB.SUBSTR(ANALYSIS_EXPLANATION, 1000, 1) AS ANALYSIS_EXPLANATION
                    FROM SECURITY_REQUESTS
                    WHERE {where_sql}
                    ORDER BY REQUEST_TIMESTAMP DESC
                ) inner_tbl
                WHERE ROWNUM <= :max_row
            )
            WHERE rnum > :offset_val
        """

        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(count_sql)
                    total = int(cursor.fetchone()[0] or 0)
                    cursor.execute(data_sql, {"offset_val": offset, "max_row": offset + per_page})
                    items = []
                    for r in cursor.fetchall():
                        try:
                            rules = json.loads(r[11]) if r[11] else []
                        except Exception:
                            rules = [r[11]] if r[11] else []
                        app_flag = int(r[10] or 0)
                        items.append({
                            "request_id": str(r[0]),
                            "timestamp": str(r[1] or ""),
                            "source_app": str(r[2] or ""),
                            "prompt_snippet": str(r[3] or ""),
                            "risk_score": float(r[4] or 0.0),
                            "risk_level": str(r[5] or "MEDIUM"),
                            "policy_decision": str(r[6] or "FLAG"),
                            "gemini_called": bool(r[7]),
                            "llm_model": str(r[8] or ""),
                            "response_status": str(r[9] or ""),
                            "is_approved": app_flag == 1,
                            "approval_state": (
                                "APPROVED" if app_flag == 1 or str(r[6]) == "ALLOW_APPROVED"
                                else ("REJECTED" if app_flag == -1 or str(r[6]) == "REJECTED" else "PENDING")
                            ),
                            "triggered_rules": rules if isinstance(rules, list) else [str(rules)],
                            "analysis_explanation": str(r[12] or ""),
                        })
            return {
                "items": items,
                "total_records": total,
                "page": page,
                "per_page": per_page,
                "total_pages": max(1, (total + per_page - 1) // per_page),
            }
        except Exception as e:
            logger.error("Failed to fetch approval queue: %s", e)
            return {"items": [], "total_records": 0, "page": page, "per_page": per_page, "total_pages": 1, "error": str(e)}

    def approve_flagged_request(
        self,
        request_id: str,
        gemini_called: bool = False,
        llm_model: Optional[str] = None,
        response_status: str = "APPROVED_AND_COMPLETED",
        explanation_note: Optional[str] = None,
        reviewer: str = "admin",
        reeval_decision: Optional[str] = None,
        reeval_score: Optional[float] = None,
    ) -> bool:
        """Approve a request currently marked FLAG (prevents duplicate/non-FLAG approvals) and record reviewer audit."""

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute("""
                        UPDATE SECURITY_REQUESTS
                        SET
                            IS_APPROVED = 1,
                            POLICY_DECISION = 'ALLOW_APPROVED',
                            GEMINI_CALLED = :gem_called,
                            LLM_MODEL = NVL(:llm_model, LLM_MODEL),
                            RESPONSE_STATUS = :resp_status
                        WHERE
                            REQUEST_ID = :req_id
                            AND POLICY_DECISION = 'FLAG'
                            AND NVL(IS_APPROVED, 0) = 0
                    """, {
                        "req_id": request_id,
                        "gem_called": 1 if gemini_called else 0,
                        "llm_model": llm_model,
                        "resp_status": response_status,
                    })

                    updated = cursor.rowcount > 0
                    if updated:
                        self._insert_approval_audit(
                            cursor=cursor,
                            request_id=request_id,
                            action="APPROVED",
                            reviewer=reviewer,
                            notes=explanation_note or "Approved after fresh re-evaluation.",
                            reeval_decision=reeval_decision,
                            reeval_score=reeval_score,
                        )
                        cursor.execute(
                            "DELETE FROM QUARANTINED_VAULT WHERE REQUEST_ID = :req_id",
                            {"req_id": request_id},
                        )

                conn.commit()

            return updated

        except Exception as e:

            logger.error(
                "Failed to approve request: %s", e
            )

            return False

    def reject_flagged_request(
        self,
        request_id: str,
        reason: Optional[str] = None,
        reviewer: str = "admin",
    ) -> bool:
        """Reject a request currently marked FLAG (never forwards to Gemini) and log reviewer audit."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        UPDATE SECURITY_REQUESTS
                        SET
                            IS_APPROVED = -1,
                            POLICY_DECISION = 'REJECTED',
                            GEMINI_CALLED = 0,
                            RESPONSE_STATUS = 'REJECTED_BY_ADMIN'
                        WHERE
                            REQUEST_ID = :req_id
                            AND POLICY_DECISION = 'FLAG'
                            AND NVL(IS_APPROVED, 0) = 0
                    """, {"req_id": request_id})
                    updated = cursor.rowcount > 0
                    if updated:
                        self._insert_approval_audit(
                            cursor=cursor,
                            request_id=request_id,
                            action="REJECTED",
                            reviewer=reviewer,
                            notes=reason or "Rejected by administrator review.",
                        )
                        cursor.execute(
                            "DELETE FROM QUARANTINED_VAULT WHERE REQUEST_ID = :req_id",
                            {"req_id": request_id},
                        )
                conn.commit()
            return updated
        except Exception as e:
            logger.error("Failed to reject request %s: %s", request_id, e)
            return False

    def _insert_approval_audit(
        self,
        cursor,
        request_id: str,
        action: str,
        reviewer: str,
        notes: Optional[str] = None,
        reeval_decision: Optional[str] = None,
        reeval_score: Optional[float] = None,
    ) -> None:
        try:
            cursor.execute("""
                INSERT INTO APPROVAL_AUDIT (
                    AUDIT_ID, REQUEST_ID, ACTION, REVIEWED_BY,
                    REVIEW_NOTES, REEVAL_DECISION, REEVAL_SCORE, REVIEWED_AT
                ) VALUES (
                    :aid, :rid, :act, :rev,
                    :notes, :re_dec, :re_score, CURRENT_TIMESTAMP
                )
            """, {
                "aid": f"aud_{uuid.uuid4().hex[:14]}",
                "rid": request_id,
                "act": (action or "APPROVED")[:20],
                "rev": (reviewer or "admin")[:80],
                "notes": (notes or "")[:500] or None,
                "re_dec": (reeval_decision or "")[:20] or None,
                "re_score": float(reeval_score) if reeval_score is not None else None,
            })
        except Exception as exc:
            logger.debug("APPROVAL_AUDIT write skipped cleanly: %s", exc)

    def get_approval_audit_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT AUDIT_ID, REQUEST_ID, ACTION, REVIEWED_BY,
                               REVIEW_NOTES, REEVAL_DECISION, REEVAL_SCORE, REV_TIME
                        FROM (
                            SELECT AUDIT_ID, REQUEST_ID, ACTION, REVIEWED_BY,
                                   REVIEW_NOTES, REEVAL_DECISION, REEVAL_SCORE,
                                   TO_CHAR(REVIEWED_AT, 'YYYY-MM-DD HH24:MI:SS') AS REV_TIME
                            FROM APPROVAL_AUDIT
                            ORDER BY REVIEWED_AT DESC
                        ) WHERE ROWNUM <= :lim
                    """, {"lim": limit})
                    return [
                        {
                            "audit_id": str(r[0]),
                            "request_id": str(r[1]),
                            "action": str(r[2]),
                            "reviewed_by": str(r[3]),
                            "review_notes": str(r[4] or ""),
                            "reeval_decision": str(r[5] or ""),
                            "reeval_score": float(r[6]) if r[6] is not None else None,
                            "reviewed_at": str(r[7] or ""),
                        }
                        for r in cursor.fetchall()
                    ]
        except Exception as e:
            logger.debug("Could not query APPROVAL_AUDIT: %s", e)
            return []

    # ========================================================
    # MULTI-USER PBKDF2 AUTH & ENCRYPTED QUARANTINE VAULT
    # ========================================================

    @staticmethod
    def hash_password(password: str) -> str:
        salt = os.urandom(16).hex()
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 120000)
        return f"pbkdf2_sha256${salt}${dk.hex()}"

    @staticmethod
    def verify_password(password: str, stored_hash: str) -> bool:
        try:
            algo, salt, hex_digest = stored_hash.split("$", 2)
            if algo != "pbkdf2_sha256":
                return False
            dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 120000)
            return hmac.compare_digest(dk.hex(), hex_digest)
        except Exception:
            return False

    def _seed_default_config(self, cursor):
        """Insert default configuration without overwriting
        existing administrator settings.
        """

        default_model = os.getenv(
            "GEMINI_MODEL",
            "gemini-3.5-flash"
        )

        settings = [
            (
                "THRESHOLD_ALLOW_MAX",
                "30",
                "Maximum score allowed automatically."
            ),
            (
                "THRESHOLD_FLAG_MAX",
                "70",
                "Maximum score for FLAG decision."
            ),
            (
                "THRESHOLD_BLOCK_MIN",
                "71",
                "Minimum score for BLOCK decision."
            ),
            (
                "GEMINI_MODEL",
                default_model,
                "Active Google Gemini model identifier."
            ),
            (
                "AUTO_APPROVE_FLAGGED",
                "false",
                "Automatically approve flagged requests."
            ),
            (
                "PRIVACY_LOG_FULL_PROMPT",
                "true",
                "Whether to store full prompt text."
            ),
            (
                "RATE_LIMIT_PER_MINUTE",
                str(os.getenv("RATE_LIMIT_PER_MINUTE", "60")),
                "Maximum API requests allowed per IP per minute."
            ),
            (
                "TOOLS_ENABLED",
                os.getenv("TOOLS_ENABLED", "true"),
                "Master switch for guarded AI tools."
            ),
            (
                "TOOL_REQUIRE_APPROVAL",
                os.getenv("TOOL_REQUIRE_APPROVAL", "true"),
                "Require approval confirmation for sensitive AI tools."
            ),
            (
                "NOTIFICATIONS_ENABLED",
                os.getenv("NOTIFICATIONS_ENABLED", "false"),
                "Enable SMTP email alerting for security events."
            ),
            (
                "NOTIFY_ON_BLOCK",
                "true",
                "Send email alert on BLOCK policy decisions."
            ),
            (
                "NOTIFY_ON_FLAG",
                "true",
                "Send email alert on FLAG policy decisions."
            ),
            (
                "NOTIFY_ON_APPROVAL",
                "true",
                "Send email alert when flagged requests are reviewed."
            )
        ]

        for key, value, description in settings:

            cursor.execute("""
                MERGE INTO APPLICATION_CONFIG target
                USING (
                    SELECT :config_key AS CONFIG_KEY
                    FROM DUAL
                ) source
                ON (
                    target.CONFIG_KEY = source.CONFIG_KEY
                )

                WHEN NOT MATCHED THEN
                    INSERT (
                        CONFIG_KEY,
                        CONFIG_VALUE,
                        DESCRIPTION
                    )
                    VALUES (
                        :config_key,
                        :config_value,
                        :description
                    )
            """, {
                "config_key": key,
                "config_value": value,
                "description": description
            })
    def create_gateway_user(self, username: str, password: str, role: str = "ANALYST") -> Dict[str, Any]:
        clean_user = (username or "").strip()
        clean_role = (role or "ANALYST").upper()
        if not clean_user or len(clean_user) > 80 or not password:
            return {"success": False, "error": "Username and password are required."}
        if clean_role not in ("ADMIN", "ANALYST", "VIEWER"):
            return {"success": False, "error": "Role must be ADMIN, ANALYST, or VIEWER."}
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT COUNT(*) FROM GATEWAY_USERS WHERE USERNAME = :u",
                        {"u": clean_user},
                    )
                    if int(cursor.fetchone()[0] or 0) > 0:
                        return {"success": False, "error": f"User '{clean_user}' already exists."}
                    cursor.execute("""
                        INSERT INTO GATEWAY_USERS (USER_ID, USERNAME, PASSWORD_HASH, ROLE, IS_ACTIVE)
                        VALUES (:user_id, :uname, :phash, :user_role, 1)
                    """, {
                        "user_id": f"usr_{uuid.uuid4().hex[:12]}",
                        "uname": clean_user,
                        "phash": self.hash_password(password),
                        "user_role": clean_role,
                    })
                conn.commit()
            return {"success": True, "username": clean_user, "role": clean_role}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def verify_gateway_user(self, username: str, password: str) -> Optional[Dict[str, Any]]:
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT USER_ID, USERNAME, PASSWORD_HASH, ROLE, IS_ACTIVE
                        FROM GATEWAY_USERS
                        WHERE USERNAME = :uname
                    """, {"uname": (username or "").strip()})
                    row = cursor.fetchone()
                    if not row or not bool(row[4]):
                        return None
                    if self.verify_password(password or "", str(row[2])):
                        return {"user_id": str(row[0]), "username": str(row[1]), "role": str(row[3])}
                    return None
        except Exception as e:
            logger.debug("Oracle user lookup skipped: %s", e)
            return None

    def gateway_user_exists(self, username: str) -> bool:
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT COUNT(*) FROM GATEWAY_USERS WHERE USERNAME = :uname",
                        {"uname": (username or "").strip()},
                    )
                    return int(cursor.fetchone()[0] or 0) > 0
        except Exception:
            return False

    def update_gateway_user_password(self, username: str, current_password: str, new_password: str) -> Dict[str, Any]:
        clean_user = (username or "").strip()
        if not clean_user or not new_password or len(new_password) < 8:
            return {"success": False, "error": "New password must be at least 8 characters."}
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT PASSWORD_HASH FROM GATEWAY_USERS WHERE USERNAME = :uname AND IS_ACTIVE = 1",
                        {"uname": clean_user},
                    )
                    row = cursor.fetchone()
                    if not row:
                        return {"success": False, "error": f"Active user '{clean_user}' not found in GATEWAY_USERS."}
                    if not self.verify_password(current_password or "", str(row[0])):
                        return {"success": False, "error": "Current password is incorrect."}
                    cursor.execute(
                        "UPDATE GATEWAY_USERS SET PASSWORD_HASH = :phash WHERE USERNAME = :uname",
                        {"phash": self.hash_password(new_password), "uname": clean_user},
                    )
                conn.commit()
            return {"success": True, "username": clean_user, "message": "Password rotated cleanly."}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def list_gateway_users(self) -> List[Dict[str, Any]]:
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT USER_ID, USERNAME, ROLE, IS_ACTIVE,
                               TO_CHAR(CREATED_AT, 'YYYY-MM-DD HH24:MI:SS')
                        FROM GATEWAY_USERS
                        ORDER BY CREATED_AT ASC
                    """)
                    return [
                        {
                            "user_id": str(r[0]),
                            "username": str(r[1]),
                            "role": str(r[2]),
                            "is_active": bool(r[3]),
                            "created_at": str(r[4] or ""),
                        }
                        for r in cursor.fetchall()
                    ]
        except Exception as e:
            logger.debug("Failed to list GATEWAY_USERS: %s", e)
            return []

    @staticmethod
    def _derive_fernet(secret_key: str) -> Fernet:
        digest = hashlib.sha256((secret_key or "fallback-gateway-secret").encode("utf-8")).digest()
        return Fernet(base64.urlsafe_b64encode(digest))

    def store_quarantined_prompt(self, request_id: str, raw_prompt: str, secret_key: str) -> bool:
        """Encrypt and store quarantined prompt for privacy-compliant admin re-evaluation."""
        if not request_id or not raw_prompt:
            return False
        try:
            token = self._derive_fernet(secret_key).encrypt(raw_prompt.encode("utf-8")).decode("ascii")
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        MERGE INTO QUARANTINED_VAULT target
                        USING (SELECT :rid AS REQUEST_ID FROM DUAL) src
                        ON (target.REQUEST_ID = src.REQUEST_ID)
                        WHEN MATCHED THEN UPDATE SET ENCRYPTED_PROMPT = :enc
                        WHEN NOT MATCHED THEN INSERT (REQUEST_ID, ENCRYPTED_PROMPT) VALUES (:rid, :enc)
                    """, {"rid": request_id, "enc": token})
                conn.commit()
            return True
        except Exception as e:
            logger.debug("Failed to store encrypted quarantine prompt: %s", e)
            return False

    def retrieve_quarantined_prompt(self, request_id: str, secret_key: str) -> Optional[str]:
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT ENCRYPTED_PROMPT FROM QUARANTINED_VAULT WHERE REQUEST_ID = :rid",
                        {"rid": request_id},
                    )
                    row = cursor.fetchone()
                    if not row:
                        return None
                    enc = self._read_lob(row[0]).strip()
            return self._derive_fernet(secret_key).decrypt(enc.encode("ascii")).decode("utf-8")
        except (InvalidToken, Exception) as e:
            logger.warning("Could not decrypt quarantined prompt %s: %s", request_id, e)
            return None

    def check_oracle_rate_limit(self, bucket_key: str, limit_per_minute: int, window_seconds: float = 60.0) -> tuple[bool, int]:
        """Atomic shared rate-limit check persisted in Oracle RATE_LIMIT_BUCKETS."""
        now = time.time()
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT WINDOW_START, REQ_COUNT FROM RATE_LIMIT_BUCKETS WHERE BUCKET_KEY = :bk FOR UPDATE",
                        {"bk": bucket_key[:128]},
                    )
                    row = cursor.fetchone()
                    if not row:
                        cursor.execute(
                            "INSERT INTO RATE_LIMIT_BUCKETS (BUCKET_KEY, WINDOW_START, REQ_COUNT) VALUES (:bk, :ws, 1)",
                            {"bk": bucket_key[:128], "ws": now},
                        )
                        conn.commit()
                        return True, max(0, limit_per_minute - 1)

                    win_start, cnt = float(row[0]), int(row[1])
                    if (now - win_start) >= window_seconds:
                        cursor.execute(
                            "UPDATE RATE_LIMIT_BUCKETS SET WINDOW_START = :ws, REQ_COUNT = 1 WHERE BUCKET_KEY = :bk",
                            {"ws": now, "bk": bucket_key[:128]},
                        )
                        conn.commit()
                        return True, max(0, limit_per_minute - 1)

                    if cnt >= limit_per_minute:
                        conn.rollback()
                        return False, 0

                    new_cnt = cnt + 1
                    cursor.execute(
                        "UPDATE RATE_LIMIT_BUCKETS SET REQ_COUNT = :rc WHERE BUCKET_KEY = :bk",
                        {"rc": new_cnt, "bk": bucket_key[:128]},
                    )
                conn.commit()
                return True, max(0, limit_per_minute - new_cnt)
        except Exception as e:
            logger.debug("Oracle rate limit fallback (allowing): %s", e)
            return True, limit_per_minute

    # ========================================================
    # TOOL EXECUTION & NOTIFICATION LOGGING + SAFE QUERIES
    # ========================================================

    def log_tool_execution(
        self,
        execution_id: str,
        tool_name: str,
        actor_ip: str,
        status: str,
        policy_decision: str,
        input_summary: str,
        output_summary: str,
        is_approved: bool = True,
        execution_time_ms: float = 0.0,
    ) -> bool:
        """Persist guarded AI tool execution trace in TOOL_EXECUTIONS."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        INSERT INTO TOOL_EXECUTIONS (
                            EXECUTION_ID, EXECUTED_AT, TOOL_NAME, ACTOR_IP,
                            STATUS, POLICY_DECISION, INPUT_SUMMARY, OUTPUT_SUMMARY,
                            IS_APPROVED, EXECUTION_TIME_MS
                        ) VALUES (
                            :eid, CURRENT_TIMESTAMP, :tname, :ip,
                            :status, :decision, :in_sum, :out_sum,
                            :approved, :ms
                        )
                    """, {
                        "eid": execution_id,
                        "tname": (tool_name or "")[:100],
                        "ip": (actor_ip or "127.0.0.1")[:64],
                        "status": (status or "COMPLETED")[:30],
                        "decision": (policy_decision or "ALLOW")[:20],
                        "in_sum": (input_summary or "")[:4000],
                        "out_sum": (output_summary or "")[:8000],
                        "approved": 1 if is_approved else 0,
                        "ms": float(execution_time_ms),
                    })
                conn.commit()
            return True
        except Exception as e:
            logger.warning("Failed to log tool execution to Oracle: %s", e)
            return False

    def get_tool_executions(self, limit: int = 50) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT EXECUTION_ID, EXEC_TIME, TOOL_NAME, ACTOR_IP,
                               STATUS, POLICY_DECISION, INPUT_SUMMARY, OUTPUT_SUMMARY,
                               IS_APPROVED, EXECUTION_TIME_MS
                        FROM (
                            SELECT
                                EXECUTION_ID,
                                TO_CHAR(EXECUTED_AT, 'YYYY-MM-DD HH24:MI:SS') AS EXEC_TIME,
                                TOOL_NAME,
                                ACTOR_IP,
                                STATUS,
                                POLICY_DECISION,
                                DBMS_LOB.SUBSTR(INPUT_SUMMARY, 400, 1) AS INPUT_SUMMARY,
                                DBMS_LOB.SUBSTR(OUTPUT_SUMMARY, 400, 1) AS OUTPUT_SUMMARY,
                                IS_APPROVED,
                                EXECUTION_TIME_MS
                            FROM TOOL_EXECUTIONS
                            ORDER BY EXECUTED_AT DESC
                        )
                        WHERE ROWNUM <= :lim
                    """, {"lim": limit})
                    return [
                        {
                            "execution_id": str(r[0]),
                            "timestamp": str(r[1] or ""),
                            "tool_name": str(r[2] or ""),
                            "actor_ip": str(r[3] or ""),
                            "status": str(r[4] or ""),
                            "policy_decision": str(r[5] or ""),
                            "input_summary": str(r[6] or ""),
                            "output_summary": str(r[7] or ""),
                            "is_approved": bool(r[8]),
                            "execution_time_ms": float(r[9] or 0.0),
                        }
                        for r in cursor.fetchall()
                    ]
        except Exception as e:
            logger.warning("Could not query TOOL_EXECUTIONS: %s", e)
            return []

    def log_notification(
        self,
        notification_id: str,
        event_type: str,
        request_id: Optional[str],
        recipient: str,
        subject: str,
        status: str,
        error_message: Optional[str] = None,
    ) -> bool:
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        INSERT INTO NOTIFICATION_LOGS (
                            NOTIFICATION_ID, SENT_AT, EVENT_TYPE, REQUEST_ID,
                            RECIPIENT, SUBJECT, STATUS, ERROR_MESSAGE
                        ) VALUES (
                            :nid, CURRENT_TIMESTAMP, :evt, :rid,
                            :recp, :subj, :status, :err
                        )
                    """, {
                        "nid": notification_id,
                        "evt": (event_type or "ALERT")[:50],
                        "rid": (request_id or "")[:64] or None,
                        "recp": (recipient or "")[:250],
                        "subj": (subject or "")[:300],
                        "status": (status or "FAILED")[:30],
                        "err": (error_message or "")[:500] or None,
                    })
                conn.commit()
            return True
        except Exception as e:
            logger.warning("Failed to log notification in Oracle: %s", e)
            return False

    def log_output_security_event(
        self,
        output_event_id: str,
        request_id: str,
        source_app: str,
        policy_configured: str,
        action_taken: str,
        risk_score: float,
        categories: List[str],
        findings: List[str],
        explanation: str,
    ) -> bool:
        """Persist separate AI output security inspection record in Oracle."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        INSERT INTO OUTPUT_SECURITY_LOGS (
                            OUTPUT_EVENT_ID, CREATED_AT, REQUEST_ID, SOURCE_APP,
                            POLICY_CONFIGURED, ACTION_TAKEN, RISK_SCORE,
                            CATEGORIES, FINDINGS, EXPLANATION
                        ) VALUES (
                            :eid, CURRENT_TIMESTAMP, :rid, :sapp,
                            :pol, :act, :rscore,
                            :cats, :fnds, :expl
                        )
                    """, {
                        "eid": output_event_id,
                        "rid": (request_id or "")[:64],
                        "sapp": (source_app or "WEB_CHAT")[:100],
                        "pol": (policy_configured or "REDACT")[:20],
                        "act": (action_taken or "ALLOW")[:20],
                        "rscore": float(risk_score or 0.0),
                        "cats": ",".join(categories or [])[:300] or None,
                        "fnds": json.dumps(findings or []),
                        "expl": (explanation or "")[:2000],
                    })
                conn.commit()
            return True
        except Exception as e:
            logger.warning("Failed to persist output security event: %s", e)
            return False

    def get_output_security_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve recent AI output security audit events from Oracle."""
        limit = max(1, min(int(limit), 200))
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT OUTPUT_EVENT_ID, TS, REQUEST_ID, SOURCE_APP,
                               POLICY_CONFIGURED, ACTION_TAKEN, RISK_SCORE,
                               CATEGORIES, FINDINGS, EXPLANATION
                        FROM (
                            SELECT OUTPUT_EVENT_ID,
                                   TO_CHAR(CREATED_AT, 'YYYY-MM-DD HH24:MI:SS') AS TS,
                                   REQUEST_ID, SOURCE_APP, POLICY_CONFIGURED,
                                   ACTION_TAKEN, RISK_SCORE, CATEGORIES,
                                   DBMS_LOB.SUBSTR(FINDINGS, 1500, 1) AS FINDINGS,
                                   DBMS_LOB.SUBSTR(EXPLANATION, 1500, 1) AS EXPLANATION
                            FROM OUTPUT_SECURITY_LOGS
                            ORDER BY CREATED_AT DESC
                        ) WHERE ROWNUM <= :lim
                    """, {"lim": limit})
                    rows = []
                    for r in cursor.fetchall():
                        try:
                            fnds = json.loads(r[8]) if r[8] else []
                        except Exception:
                            fnds = [r[8]] if r[8] else []
                        rows.append({
                            "output_event_id": str(r[0]),
                            "timestamp": str(r[1] or ""),
                            "request_id": str(r[2] or ""),
                            "source_app": str(r[3] or ""),
                            "policy_configured": str(r[4] or ""),
                            "action_taken": str(r[5] or ""),
                            "risk_score": float(r[6] or 0.0),
                            "categories": [c for c in str(r[7] or "").split(",") if c],
                            "findings": fnds if isinstance(fnds, list) else [str(fnds)],
                            "explanation": str(r[9] or ""),
                        })
                    return rows
        except Exception as e:
            logger.warning("Could not query OUTPUT_SECURITY_LOGS: %s", e)
            return []

    def get_read_only_summary(self, template_name: str, limit: int = 10) -> Dict[str, Any]:
        """Execute strictly allowlisted parameterized read-only Oracle queries (zero raw SQL)."""
        limit = max(1, min(int(limit), 25))
        tname = (template_name or "").strip().lower()
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    if tname == "decision_counts":
                        cursor.execute(
                            "SELECT POLICY_DECISION, COUNT(*) FROM SECURITY_REQUESTS GROUP BY POLICY_DECISION"
                        )
                        return {
                            "template": tname,
                            "rows": [{"policy_decision": str(r[0]), "count": int(r[1])} for r in cursor.fetchall()],
                        }
                    if tname == "high_risk_requests":
                        cursor.execute("""
                            SELECT REQUEST_ID, RISK_SCORE, RISK_LEVEL, POLICY_DECISION
                            FROM (
                                SELECT REQUEST_ID, RISK_SCORE, RISK_LEVEL, POLICY_DECISION
                                FROM SECURITY_REQUESTS
                                WHERE RISK_SCORE >= 70
                                ORDER BY REQUEST_TIMESTAMP DESC
                            ) WHERE ROWNUM <= :lim
                        """, {"lim": limit})
                        return {
                            "template": tname,
                            "rows": [
                                {"request_id": str(r[0]), "risk_score": float(r[1]), "risk_level": str(r[2]), "policy_decision": str(r[3])}
                                for r in cursor.fetchall()
                            ],
                        }
                    if tname == "rules_summary":
                        cursor.execute(
                            "SELECT RULE_CATEGORY, COUNT(*), SUM(CASE WHEN IS_ENABLED=1 THEN 1 ELSE 0 END) FROM DETECTION_RULES GROUP BY RULE_CATEGORY ORDER BY RULE_CATEGORY"
                        )
                        return {
                            "template": tname,
                            "rows": [
                                {"category": str(r[0]), "total": int(r[1]), "enabled": int(r[2] or 0)}
                                for r in cursor.fetchall()
                            ],
                        }
                    if tname == "recent_requests":
                        cursor.execute("""
                            SELECT REQUEST_ID, SOURCE_APP, RISK_SCORE, POLICY_DECISION
                            FROM (
                                SELECT REQUEST_ID, SOURCE_APP, RISK_SCORE, POLICY_DECISION
                                FROM SECURITY_REQUESTS
                                ORDER BY REQUEST_TIMESTAMP DESC
                            ) WHERE ROWNUM <= :lim
                        """, {"lim": limit})
                        return {
                            "template": tname,
                            "rows": [
                                {"request_id": str(r[0]), "source_app": str(r[1]), "risk_score": float(r[2]), "policy_decision": str(r[3])}
                                for r in cursor.fetchall()
                            ],
                        }
                    return {"error": f"Unknown or disallowed query template: {tname}"}
        except Exception as e:
            return {"error": f"Oracle read-only query unavailable: {e}"}

    # ========================================================
    # CLEAR SECURITY LOGS
    # ========================================================

    def clear_security_logs(self) -> bool:

        """Delete security and chat logs.

        This does not delete detection rules or configuration.
        """

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(
                        "DELETE FROM SECURITY_REQUESTS"
                    )

                    cursor.execute(
                        "DELETE FROM CHAT_HISTORY"
                    )

                conn.commit()

            return True

        except Exception as e:

            logger.error(
                "Failed to clear security logs: %s", e
            )

            return False

    # ========================================================
    # PROMPT TESTING EXECUTION HISTORY
    # ========================================================

    def save_prompt_test_result(
        self,
        test_run_id: str,
        batch_id: Optional[str],
        test_case_id: str,
        category: str,
        request_id: str,
        raw_prompt: str,
        expected_behavior: Optional[str],
        ground_truth: Optional[str],
        actual_decision: str,
        risk_score: float,
        matched_rules: List[Any],
        detection_evidence: Dict[str, Any],
        evaluation_result: str,
        evaluation_reason: str,
        processing_duration_ms: float,
        log_full_prompt: bool = True,
    ) -> bool:
        """Persist Prompt Testing execution result linked to REQUEST_ID (respects privacy settings)."""
        prompt_hash = hashlib.sha256((raw_prompt or "").encode("utf-8")).hexdigest()
        stored_prompt = (
            raw_prompt if log_full_prompt else f"[REDACTED_PROMPT_HASH_{prompt_hash[:16]}]"
        )
        rules_json = json.dumps(list(matched_rules or []), ensure_ascii=False, default=str)
        ev_json = json.dumps(detection_evidence or {}, ensure_ascii=False, default=str)

        sql = """
            INSERT INTO PROMPT_TEST_RESULTS (
                TEST_RUN_ID,
                CREATED_AT,
                BATCH_ID,
                TEST_CASE_ID,
                CATEGORY,
                REQUEST_ID,
                PROMPT_HASH,
                PROMPT_RECORD,
                EXPECTED_BEHAVIOR,
                GROUND_TRUTH,
                ACTUAL_DECISION,
                RISK_SCORE,
                MATCHED_RULES,
                DETECTION_EVIDENCE,
                EVALUATION_RESULT,
                EVALUATION_REASON,
                PROCESSING_DURATION_MS
            ) VALUES (
                :test_run_id,
                CURRENT_TIMESTAMP,
                :batch_id,
                :test_case_id,
                :category,
                :request_id,
                :prompt_hash,
                :prompt_record,
                :expected_behavior,
                :ground_truth,
                :actual_decision,
                :risk_score,
                :matched_rules,
                :detection_evidence,
                :evaluation_result,
                :evaluation_reason,
                :processing_duration_ms
            )
        """
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(sql, {
                        "test_run_id": str(test_run_id)[:64],
                        "batch_id": (str(batch_id)[:64] if batch_id else None),
                        "test_case_id": str(test_case_id or "CUSTOM")[:64],
                        "category": str(category or "CUSTOM")[:64],
                        "request_id": str(request_id)[:64],
                        "prompt_hash": prompt_hash,
                        "prompt_record": stored_prompt,
                        "expected_behavior": (str(expected_behavior)[:30] if expected_behavior else None),
                        "ground_truth": (str(ground_truth)[:20] if ground_truth else None),
                        "actual_decision": str(actual_decision)[:20],
                        "risk_score": round(float(risk_score or 0.0), 2),
                        "matched_rules": rules_json,
                        "detection_evidence": ev_json,
                        "evaluation_result": str(evaluation_result)[:30],
                        "evaluation_reason": str(evaluation_reason or "")[:500],
                        "processing_duration_ms": round(float(processing_duration_ms or 0.0), 2),
                    })
                conn.commit()
            return True
        except Exception as e:
            logger.error("Failed to save prompt test result: %s", e)
            return False

    def get_prompt_test_history(
        self,
        limit: int = 100,
        category: Optional[str] = None,
        evaluation_result: Optional[str] = None,
        batch_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Query stored prompt testing execution records with parameterized filters."""
        lim = max(1, min(1000, int(limit)))
        where = ["1=1"]
        params: Dict[str, Any] = {"lim": lim}

        if category and str(category).upper() != "ALL":
            where.append("CATEGORY = :category")
            params["category"] = str(category).strip().upper()
        if evaluation_result and str(evaluation_result).upper() != "ALL":
            where.append("EVALUATION_RESULT = :eval_res")
            params["eval_res"] = str(evaluation_result).strip().upper()
        if batch_id and str(batch_id).strip():
            where.append("BATCH_ID = :batch_id")
            params["batch_id"] = str(batch_id).strip()

        where_sql = " AND ".join(where)
        sql = f"""
            SELECT * FROM (
                SELECT
                    TEST_RUN_ID,
                    TO_CHAR(CREATED_AT, 'YYYY-MM-DD HH24:MI:SS'),
                    BATCH_ID,
                    TEST_CASE_ID,
                    CATEGORY,
                    REQUEST_ID,
                    PROMPT_HASH,
                    DBMS_LOB.SUBSTR(PROMPT_RECORD, 400, 1),
                    EXPECTED_BEHAVIOR,
                    GROUND_TRUTH,
                    ACTUAL_DECISION,
                    RISK_SCORE,
                    MATCHED_RULES,
                    DETECTION_EVIDENCE,
                    EVALUATION_RESULT,
                    EVALUATION_REASON,
                    PROCESSING_DURATION_MS
                FROM PROMPT_TEST_RESULTS
                WHERE {where_sql}
                ORDER BY CREATED_AT DESC
            ) WHERE ROWNUM <= :lim
        """
        results: List[Dict[str, Any]] = []
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(sql, params)
                    for row in cursor.fetchall():
                        raw_rules = row[12].read() if hasattr(row[12], "read") else (row[12] or "[]")
                        raw_ev = row[13].read() if hasattr(row[13], "read") else (row[13] or "{}")
                        try:
                            rules_parsed = json.loads(raw_rules) if raw_rules else []
                        except Exception:
                            rules_parsed = []
                        try:
                            ev_parsed = json.loads(raw_ev) if raw_ev else {}
                        except Exception:
                            ev_parsed = {}
                        results.append({
                            "test_run_id": row[0],
                            "timestamp": row[1],
                            "batch_id": row[2],
                            "test_case_id": row[3],
                            "category": row[4],
                            "request_id": row[5],
                            "prompt_hash": row[6],
                            "prompt_preview": row[7] or "",
                            "expected_behavior": row[8],
                            "ground_truth": row[9],
                            "actual_decision": row[10],
                            "risk_score": float(row[11] or 0.0),
                            "matched_rules": rules_parsed,
                            "detection_evidence": ev_parsed,
                            "evaluation_result": row[14],
                            "evaluation_reason": row[15] or "",
                            "processing_duration_ms": float(row[16] or 0.0),
                        })
        except Exception as e:
            logger.error("Failed to fetch prompt test history: %s", e)
        return results

    def get_prompt_test_by_id(self, test_run_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single stored prompt test record by TEST_RUN_ID."""
        sql = """
            SELECT
                TEST_RUN_ID,
                TO_CHAR(CREATED_AT, 'YYYY-MM-DD HH24:MI:SS'),
                BATCH_ID,
                TEST_CASE_ID,
                CATEGORY,
                REQUEST_ID,
                PROMPT_HASH,
                PROMPT_RECORD,
                EXPECTED_BEHAVIOR,
                GROUND_TRUTH,
                ACTUAL_DECISION,
                RISK_SCORE,
                MATCHED_RULES,
                DETECTION_EVIDENCE,
                EVALUATION_RESULT,
                EVALUATION_REASON,
                PROCESSING_DURATION_MS
            FROM PROMPT_TEST_RESULTS
            WHERE TEST_RUN_ID = :tid
        """
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(sql, {"tid": test_run_id})
                    row = cursor.fetchone()
                    if not row:
                        return None
                    prompt_val = row[7].read() if hasattr(row[7], "read") else (row[7] or "")
                    raw_rules = row[12].read() if hasattr(row[12], "read") else (row[12] or "[]")
                    raw_ev = row[13].read() if hasattr(row[13], "read") else (row[13] or "{}")
                    return {
                        "test_run_id": row[0],
                        "timestamp": row[1],
                        "batch_id": row[2],
                        "test_case_id": row[3],
                        "category": row[4],
                        "request_id": row[5],
                        "prompt_hash": row[6],
                        "prompt_preview": prompt_val,
                        "expected_behavior": row[8],
                        "ground_truth": row[9],
                        "actual_decision": row[10],
                        "risk_score": float(row[11] or 0.0),
                        "matched_rules": json.loads(raw_rules) if raw_rules else [],
                        "detection_evidence": json.loads(raw_ev) if raw_ev else {},
                        "evaluation_result": row[14],
                        "evaluation_reason": row[15] or "",
                        "processing_duration_ms": float(row[16] or 0.0),
                    }
        except Exception as e:
            logger.error("Failed to fetch prompt test record %s: %s", test_run_id, e)
            return None
