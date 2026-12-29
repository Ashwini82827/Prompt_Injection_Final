import pytest
from api.auth import _rate_limit_records

pytestmark = pytest.mark.security


def test_unauthorized_api_requests_rejected_401(isolated_client):
    endpoints = [
        ("POST", "/api/analyze", {"prompt": "hello"}),
        ("POST", "/api/gateway", {"prompt": "hello"}),
        ("GET", "/api/logs", None),
        ("GET", "/api/stats", None),
        ("GET", "/api/health", None),
        ("GET", "/api/rules", None),
        ("POST", "/api/rules/toggle", {"rule_id": "RULE_SYS_OVERRIDE_01", "is_enabled": True}),
        ("GET", "/api/export/logs/csv", None),
        ("GET", "/api/export/logs/json", None),
        ("POST", "/api/approve", {"request_id": "req_1"}),
        ("POST", "/api/logs/clear", {}),
        ("POST", "/api/test/oracle", {}),
        ("POST", "/api/test/gemini", {}),
    ]

    for method, url, body in endpoints:
        if method == "GET":
            res_missing = isolated_client.get(url, headers={"X-Force-Auth": "1"})
            res_invalid = isolated_client.get(
                url, headers={"X-Force-Auth": "1", "X-API-Key": "invalid_key"}
            )
        else:
            res_missing = isolated_client.post(url, json=body, headers={"X-Force-Auth": "1"})
            res_invalid = isolated_client.post(
                url, json=body, headers={"X-Force-Auth": "1", "X-API-Key": "invalid_key"}
            )
        assert res_missing.status_code == 401, f"Missing auth failed on {method} {url}"
        assert res_invalid.status_code == 401, f"Invalid auth failed on {method} {url}"


def test_secret_and_stacktrace_non_leakage(isolated_client, isolated_app):
    # Force an unexpected internal error in policy evaluation -> generic 503 message, no stack trace
    orig_eval = isolated_app.policy_engine.evaluate
    isolated_app.policy_engine.evaluate = lambda *a, **kw: (_ for _ in ()).throw(
        RuntimeError("internal secret db_pass=XYZ")
    )
    res = isolated_client.post("/api/gateway", json={"prompt": "Hello"})
    assert res.status_code == 503
    body = res.get_data(as_text=True)
    assert "db_pass=XYZ" not in body
    assert "Traceback" not in body
    isolated_app.policy_engine.evaluate = orig_eval

    # Check settings & health endpoints never leak raw passwords or keys
    isolated_app.config["ORACLE_PASSWORD"] = "SuperSecretOraclePwd123!"
    isolated_app.config["SECRET_KEY"] = "SuperSecretFlaskKey999!"
    isolated_app.config["GATEWAY_API_KEY"] = "SuperSecretGatewayKey777!"

    settings_html = isolated_client.get("/settings").get_data(as_text=True)
    health_txt = isolated_client.get("/api/health").get_data(as_text=True)
    for s in ("SuperSecretOraclePwd123!", "SuperSecretFlaskKey999!", "SuperSecretGatewayKey777!"):
        assert s not in settings_html
        assert s not in health_txt


def test_path_traversal_sanitized_in_upload(isolated_client):
    res = isolated_client.post(
        "/api/upload",
        data={"file": (pytest.importorskip("io").BytesIO(b"Safe report text."), "../../etc/passwd.txt")},
        content_type="multipart/form-data",
    )
    assert res.status_code == 200
    data = res.get_json()
    assert ".." not in data["filename"]
    assert "/" not in data["filename"]


def test_http_security_headers_cookie_flags_and_secret_hardening(isolated_client, isolated_app):
    from config import Config
    import wsgi

    assert Config.SECRET_KEY != "change-this-secret"
    assert len(Config.SECRET_KEY) >= 32
    assert isolated_app.config.get("SESSION_COOKIE_HTTPONLY") is True
    assert isolated_app.config.get("SESSION_COOKIE_SAMESITE") == "Lax"
    assert wsgi.application is not None

    resp = isolated_client.get("/dashboard")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "Permissions-Policy" in resp.headers
