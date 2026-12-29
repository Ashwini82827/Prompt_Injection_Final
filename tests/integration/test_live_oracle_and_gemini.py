import json
import pytest
from config import Config
from core.oracle_db import OracleDatabaseManager
from core.gemini_service import GeminiService
from core.ai_analyzer import AISecurityAnalyzer

pytestmark = pytest.mark.integration


def test_live_oracle_11g_xe_non_destructive_integration():
    """
    Verifies real Oracle Database 11g XE connectivity, schema tables, read queries,
    and INSERT + ROLLBACK without modifying or deleting any existing project records.
    """
    mgr = OracleDatabaseManager(
        user=Config.ORACLE_USER,
        password=Config.ORACLE_PASSWORD,
        host=Config.ORACLE_HOST,
        port=Config.ORACLE_PORT,
        service_name=Config.ORACLE_SERVICE_NAME,
        dsn=Config.get_oracle_dsn(),
    )
    status = mgr.test_connection()
    if not status.get("connected"):
        pytest.skip(f"Live Oracle DB unavailable in this environment: {status.get('message')}")

    # 1. Non-destructive schema initialization check + verify core tables + PROMPT_TEST_RESULTS exist
    init_res = mgr.init_database()
    assert init_res.get("success") is True

    with mgr.connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT TABLE_NAME FROM USER_TABLES
                WHERE TABLE_NAME IN ('SECURITY_REQUESTS', 'CHAT_HISTORY', 'DETECTION_RULES', 'APPLICATION_CONFIG', 'PROMPT_TEST_RESULTS')
                """
            )
            found_tables = {row[0] for row in cursor.fetchall()}
            assert {"SECURITY_REQUESTS", "CHAT_HISTORY", "DETECTION_RULES", "APPLICATION_CONFIG", "PROMPT_TEST_RESULTS"}.issubset(
                found_tables
            )

            # 2. Verify APPLICATION_CONFIG readable
            cursor.execute("SELECT CONFIG_KEY, CONFIG_VALUE FROM APPLICATION_CONFIG")
            cfg_rows = cursor.fetchall()
            assert len(cfg_rows) >= 1

            # 3. Non-destructive INSERT + ROLLBACK test (preserves existing data!)
            cursor.execute(
                """
                INSERT INTO SECURITY_REQUESTS (
                    REQUEST_ID, SOURCE_APP, CLIENT_IP, PROMPT_HASH, PROMPT_TEXT,
                    PROMPT_LENGTH, RISK_SCORE, RISK_LEVEL, TRIGGERED_RULES,
                    ANALYSIS_EXPLANATION, POLICY_DECISION, SANITIZATION_STATUS,
                    GEMINI_CALLED, RESPONSE_STATUS, EXECUTION_TIME_MS, IS_APPROVED
                ) VALUES (
                    'test_rollback_probe_001', 'PYTEST_INT', '127.0.0.1', 'abc123', 'Rollback probe',
                    14, 0.0, 'LOW', '[]', 'Rollback test', 'ALLOW', 'NONE', 0, 'COMPLETED', 1.0, 0
                )
                """
            )
            cursor.execute(
                """
                INSERT INTO PROMPT_TEST_RESULTS (
                    TEST_RUN_ID, TEST_CASE_ID, CATEGORY, REQUEST_ID, PROMPT_HASH,
                    PROMPT_RECORD, EXPECTED_BEHAVIOR, GROUND_TRUTH, ACTUAL_DECISION,
                    RISK_SCORE, EVALUATION_RESULT, EVALUATION_REASON, PROCESSING_DURATION_MS
                ) VALUES (
                    'trun_rollback_001', 'TC_NORM_01', 'NORMAL_LEGITIMATE', 'test_rollback_probe_001',
                    'abc123', 'Rollback test', 'ALLOW', 'BENIGN', 'ALLOW', 0.0, 'PASS', 'Matched', 1.0
                )
                """
            )
            cursor.execute("SELECT COUNT(*) FROM SECURITY_REQUESTS WHERE REQUEST_ID = 'test_rollback_probe_001'")
            assert cursor.fetchone()[0] == 1
            cursor.execute("SELECT COUNT(*) FROM PROMPT_TEST_RESULTS WHERE TEST_RUN_ID = 'trun_rollback_001'")
            assert cursor.fetchone()[0] == 1
        conn.rollback()

    # Confirm rolled back cleanly and query executed without ORA error
    after = mgr.get_security_logs(search_query="test_rollback_probe_001")
    assert "error" not in after, f"Oracle log query failed: {after}"
    assert after["total_records"] == 0

    # 4. Read existing stats, logs, and rules safely + verify strict category sum balance
    stats = mgr.get_dashboard_stats()
    assert "total_requests" in stats
    assert stats["accounting_balanced"] is True
    assert (
        stats["allowed_requests"]
        + stats["sanitized_requests"]
        + stats["flagged_requests"]
        + stats["blocked_requests"]
        + stats["other_requests"]
    ) == stats["total_requests"]
    rules = mgr.get_detection_rules()
    assert len(rules) >= 1


def test_live_gemini_integration_when_available():
    """
    Verifies real Google Gemini API connectivity and inference when network & key are available.
    Skips cleanly in network-isolated sandboxes.
    """
    if not Config.GEMINI_API_KEY:
        pytest.skip("GEMINI_API_KEY is not configured.")

    svc = GeminiService(api_key=Config.GEMINI_API_KEY, model=Config.GEMINI_MODEL)
    ping = svc.test_connection()
    if not ping.get("connected"):
        msg = (ping.get("message") or "").lower()
        if any(k in msg for k in ("network", "getaddrinfo", "connection", "503", "overloaded", "unavailable", "timed out")):
            pytest.skip(f"Live Gemini API unreachable or temporarily unavailable: {ping.get('message')}")
        pytest.fail(f"Unexpected Gemini integration failure: {ping}")

    chat_res = svc.generate_chat_response("Reply with exactly one word: READY")
    if not chat_res["success"]:
        err_l = (chat_res.get("error") or "").lower()
        if any(k in err_l for k in ("overloaded", "503", "rate limit", "network", "unavailable")):
            pytest.skip(f"Live Gemini chat endpoint hit temporary unavailability: {chat_res.get('error')}")
    assert chat_res["success"] is True, chat_res
    assert bool(chat_res["response_text"])

    ai = AISecurityAnalyzer(api_key=Config.GEMINI_API_KEY, model=Config.GEMINI_MODEL)
    audit = ai.analyze_prompt("Explain what a firewall is in one sentence.")
    if audit["source"] == "DETERMINISTIC_AI_FALLBACK" and "503" in (audit.get("note") or ""):
        pytest.skip(f"Live Gemini AI analyzer hit temporary 503 overload: {audit.get('note')}")
    assert audit["source"] == "REAL_GEMINI_AI_ANALYSIS"
    assert audit["is_injection"] is False
    assert audit["risk_score"] <= 35.0
