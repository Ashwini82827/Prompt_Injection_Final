import os
from dotenv import load_dotenv

load_dotenv()

user = os.getenv("ORACLE_USER", "system")
password = os.getenv("ORACLE_PASSWORD", "")
host = os.getenv("ORACLE_HOST", "localhost")
port = os.getenv("ORACLE_PORT", "1521")
service = os.getenv("ORACLE_SERVICE_NAME", "XE")
thick = os.getenv("ORACLE_THICK_MODE", "false").lower() == "true"

print("=" * 60)
print("  ORACLE LOGGING DIAGNOSTIC TOOL")
print("=" * 60)

import oracledb
if thick:
    lib = os.path.join(os.path.dirname(__file__), "instantclient_19")
    try:
        oracledb.init_oracle_client(lib_dir=lib)
        print("Instant Client loaded from: instantclient_19/")
    except Exception as e:
        print(f"Instant client notice: {e}")

dsn = f"{host}:{port}/{service}"
print(f"Connecting as: {user}@{dsn}")

try:
    conn = oracledb.connect(user=user, password=password, dsn=dsn)
    print("✅ Connected to Oracle Database successfully!")

    cursor = conn.cursor()

    # 1. Check if table exists
    cursor.execute("""
        SELECT table_name FROM user_tables 
        WHERE table_name IN ('SECURITY_REQUESTS', 'CHAT_HISTORY', 'DETECTION_RULES', 'APPLICATION_CONFIG')
    """)
    tables = [r[0] for r in cursor.fetchall()]
    print(f"\nTables present in database: {tables}")

    if "SECURITY_REQUESTS" not in tables:
        print("❌ SECURITY_REQUESTS table DOES NOT EXIST yet!")
        print("Attempting to run init_database()...")
        from core.oracle_db import OracleDatabaseManager
        mgr = OracleDatabaseManager(user, password, host, int(port), service)
        res = mgr.init_database()
        print(f"Init database result: {res}")
    else:
        cursor.execute("SELECT COUNT(*) FROM SECURITY_REQUESTS")
        count = cursor.fetchone()[0]
        print(f"\nTotal rows in SECURITY_REQUESTS: {count}")

        if count > 0:
            cursor.execute("""
                SELECT REQUEST_ID, TO_CHAR(REQUEST_TIMESTAMP, 'YYYY-MM-DD HH24:MI:SS'), 
                       POLICY_DECISION, RISK_SCORE 
                FROM SECURITY_REQUESTS 
                ORDER BY REQUEST_TIMESTAMP DESC
            """)
            rows = cursor.fetchall()
            print("\nRecent rows in table:")
            for r in rows[:5]:
                print(f"  - [{r[1]}] ID: {r[0]} | Decision: {r[2]} | Score: {r[3]}")
        else:
            print("\n⚠️ The table exists but has 0 rows inserted.")
            print("Let's test an insert right now...")
            from core.oracle_db import OracleDatabaseManager
            mgr = OracleDatabaseManager(user, password, host, int(port), service)
            ok = mgr.log_security_request(
                request_id="diag_test_001",
                source_app="DIAGNOSTIC",
                client_ip="127.0.0.1",
                raw_prompt="Diagnostic test prompt",
                risk_score=15.0,
                risk_level="LOW",
                triggered_rules=["DIAGNOSTIC_CHECK"],
                explanation="Inserted via debug script to test logging",
                policy_decision="ALLOW",
                sanitization_status="NONE",
                sanitized_prompt=None,
                gemini_called=True,
                llm_model="gemini-3.6-flash",
                response_status="COMPLETED",
                execution_time_ms=120.0,
                log_full_prompt=True
            )
            print(f"Test row insertion success: {ok}")
            if ok:
                print("✅ Inserted a test row! Refresh http://127.0.0.1:5000/logs to see it.")

    conn.close()

except Exception as exc:
    print(f"\n❌ Oracle Diagnostic Error: {exc}")
    import traceback
    traceback.print_exc()

print("\n" + "=" * 60)
