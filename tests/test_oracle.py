import pytest
from core.oracle_db import OracleDatabaseManager

def test_oracle_db_manager_init():
    mgr = OracleDatabaseManager(
        user="gateway_user",
        password="gateway_password",
        host="localhost",
        port=1521,
        service_name="FREEPDB1"
    )
    assert mgr.user == "gateway_user"
    assert mgr.dsn == "localhost:1521/FREEPDB1"

def test_oracle_test_connection_safe_failure(monkeypatch):
    # Test that when Oracle connection fails,
    # test_connection does NOT crash or raise unhandled exceptions;
    # it safely returns a structured dictionary with connected=False and a diagnostic message.
    import oracledb
    def mock_connect(*args, **kwargs):
        raise oracledb.DatabaseError("ORA-12541: TNS:no listener")

    monkeypatch.setattr(oracledb, "connect", mock_connect)

    mgr = OracleDatabaseManager(
        user="test_user",
        password="test_password",
        host="127.0.0.1",
        port=1521,
        service_name="NONEXISTENT"
    )
    status = mgr.test_connection()
    assert status["connected"] is False
    assert "Connection Failed" in status["message"] or "error" in status["message"].lower()

def test_oracle_thin_mode_driver():
    import oracledb
    # Verify python-oracledb driver status (supports both Thin and Thick Instant Client modes)
    assert hasattr(oracledb, "is_thin_mode")
    assert isinstance(oracledb.is_thin_mode(), bool)
