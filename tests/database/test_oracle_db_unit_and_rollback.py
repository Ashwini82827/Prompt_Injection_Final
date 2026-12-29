import oracledb
import pytest
from core.oracle_db import OracleDatabaseManager

pytestmark = pytest.mark.database


def test_oracle_manager_connection_error_safety(monkeypatch):
    def broken_connect(*args, **kwargs):
        raise oracledb.DatabaseError("ORA-12541: TNS:no listener")

    monkeypatch.setattr(oracledb, "connect", broken_connect)
    mgr = OracleDatabaseManager(user="u", password="p", host="localhost", port=1521, service_name="XE")
    res = mgr.test_connection()
    assert res["connected"] is False
    assert "ORA-12541" in res["message"] or "Connection Failed" in res["message"]


def test_oracle_manager_crud_stats_and_rollback_safety(monkeypatch):
    state = {"committed": False, "closed": False, "queries": []}

    class FakeCursor:
        def __init__(self):
            self.rowcount = 1
            self._last_sql = ""

        def execute(self, sql, params=None):
            self._last_sql = sql
            state["queries"].append((sql.strip(), params))

        def fetchone(self):
            if "SELECT COUNT(*)" in self._last_sql and "NVL(AVG" not in self._last_sql:
                return (2,)
            if "NVL(AVG(RISK_SCORE)" in self._last_sql:
                return (2, 47.5, 1, 1, 0, 1, 0)
            return None

        def fetchall(self):
            if "GROUP BY RISK_LEVEL" in self._last_sql:
                return [("LOW", 1), ("CRITICAL", 1)]
            if "TO_CHAR" in self._last_sql and "HOUR_BLOCK" in self._last_sql:
                return [("2026-12-07 12:00", 2, 1, 0, 1)]
            if "FROM CHAT_HISTORY" in self._last_sql:
                return [
                    ("msg_1", "2026-12-07 12:00:00", "user", "Hello", 0.0, "ALLOW", "gemma"),
                    ("msg_2", "2026-12-07 12:00:01", "model", "Hi there!", 0.0, "ALLOW", "gemma"),
                ]
            if "FROM DETECTION_RULES" in self._last_sql:
                return [("R1", "Rule 1", "Desc", "OVERRIDE", "CRITICAL", 45.0, 1, "(?i)ignore")]
            if "FROM SECURITY_REQUESTS" in self._last_sql and "ORDER BY REQUEST_TIMESTAMP DESC" in self._last_sql:
                return [
                    ("req_1", "2026-12-07 12:00:00", "WEB_CHAT", "hash", "Hello", 0.0, "LOW", "ALLOW", "NONE", 1, "gemma", 12.0, 0, "[]", "Safe")
                ]
            return []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeConn:
        version = "11.2.0.2.0"

        def cursor(self):
            return FakeCursor()

        def commit(self):
            state["committed"] = True

        def close(self):
            state["closed"] = True

    mgr = OracleDatabaseManager(user="u", password="p", host="localhost", port=1521, service_name="XE")
    monkeypatch.setattr(mgr, "get_connection", lambda: FakeConn())

    assert mgr.log_security_request("req_1", "WEB_CHAT", "127.0.0.1", "Hello", 0.0, "LOW", [], "Safe", "ALLOW") is True
    assert state["committed"] is True
    assert state["closed"] is True

    msg_id = mgr.save_chat_message("conv_1", "user", "Hello", 0.0, "ALLOW", "gemma")
    assert isinstance(msg_id, str) and msg_id.startswith("msg_")
    hist = mgr.get_chat_history("conv_1")
    assert len(hist) == 2

    logs = mgr.get_security_logs(page=1, per_page=10, decision_filter="ALLOW", risk_level_filter="LOW", search_query="Hello")
    assert logs["total_records"] == 2
    assert logs["logs"][0]["request_id"] == "req_1"

    stats = mgr.get_dashboard_stats()
    assert stats["total_requests"] == 2
    assert stats["decision_distribution"]["ALLOW"] == 1
    assert stats["decision_distribution"]["BLOCK"] == 1

    rules = mgr.get_detection_rules()
    assert len(rules) == 1
    assert mgr.toggle_detection_rule("R1", False) is True
    assert mgr.approve_flagged_request("req_1") is True

    # Date-range filtering uses re.match safely and ignores invalid date strings
    dated_logs = mgr.get_security_logs(
        page=1,
        per_page=10,
        date_from="2026-01-01",
        date_to="2026-12-31",
    )
    assert dated_logs["total_records"] == 2
    assert any(
        "TO_DATE(:date_from, 'YYYY-MM-DD')" in q[0]
        and q[1].get("date_from") == "2026-01-01"
        and q[1].get("date_to") == "2026-12-31"
        for q in state["queries"]
    )
    state["queries"].clear()
    mgr.get_security_logs(page=1, per_page=10, date_from="invalid; DROP TABLE")
    assert not any("TO_DATE(:date_from" in q[0] for q in state["queries"])

    # Empty config value clears optional row instead of inserting Oracle NULL
    state["queries"].clear()
    assert mgr.update_config("SMTP_FROM_EMAIL", "") is True
    assert any("DELETE FROM APPLICATION_CONFIG" in q[0] for q in state["queries"])

    # Context manager rollback / cleanup on exception
    with pytest.raises(RuntimeError):
        with mgr.connection() as _:
            raise RuntimeError("Simulated mid-transaction failure")
    assert state["closed"] is True
