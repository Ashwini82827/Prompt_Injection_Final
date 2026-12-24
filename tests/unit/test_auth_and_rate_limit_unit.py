import pytest
from flask import Flask, jsonify
from api.auth import require_api_key, require_admin, ensure_browser_session, rate_limit, _rate_limit_records
from api.routes import _csv_safe

pytestmark = pytest.mark.unit


def _make_auth_app():
    app = Flask("auth_unit_test")
    app.config["SECRET_KEY"] = "unit_test_secret_key_for_signed_cookies"
    app.config["GATEWAY_API_KEY"] = "secret_demo_key"
    app.config["ADMIN_API_KEY"] = "admin_secret_demo_key"
    app.config["PORT"] = 5000
    app.config["TESTING"] = False

    @app.route("/mint-session")
    def mint_session():
        return jsonify({"csrf_token": ensure_browser_session()})

    @app.route("/protected", methods=["GET", "POST"])
    @require_api_key
    def protected():
        return jsonify({"ok": True})

    @app.route("/admin-only", methods=["POST"])
    @require_api_key
    @require_admin
    def admin_only():
        return jsonify({"admin": True})

    @app.route("/limited")
    @rate_limit(2)
    def limited():
        return jsonify({"ok": True})

    return app


def test_require_api_key_headers_csrf_and_admin():
    app = _make_auth_app()
    with app.test_client() as c:
        # Missing key -> 401
        assert c.get("/protected").status_code == 401
        # Wrong key -> 401
        assert c.get("/protected", headers={"X-API-Key": "wrong"}).status_code == 401
        # Spoofed Sec-Fetch-Mode + Referer WITHOUT signed browser session & CSRF MUST fail (401)!
        assert (
            c.get(
                "/protected",
                headers={"Sec-Fetch-Mode": "cors", "Referer": "http://localhost/chat"},
            ).status_code
            == 401
        )
        # Valid X-API-Key -> 200
        assert c.get("/protected", headers={"X-API-Key": "secret_demo_key"}).status_code == 200
        # Valid Authorization Bearer -> 200
        assert c.get("/protected", headers={"Authorization": "Bearer secret_demo_key"}).status_code == 200

        # Real signed browser session + X-CSRF-Token works on state-changing POST
        csrf = c.get("/mint-session").get_json()["csrf_token"]
        assert c.post("/protected", headers={"Referer": "http://localhost/chat"}).status_code == 401
        assert (
            c.post(
                "/protected",
                headers={"Referer": "http://localhost/chat", "X-CSRF-Token": csrf},
            ).status_code
            == 200
        )

        # Admin endpoint rejects standard X-API-Key with 403, permits X-Admin-Key -> 200
        assert c.post("/admin-only", headers={"X-API-Key": "secret_demo_key"}).status_code == 403
        assert (
            c.post(
                "/admin-only",
                headers={"X-API-Key": "secret_demo_key", "X-Admin-Key": "admin_secret_demo_key"},
            ).status_code
            == 200
        )


def test_rate_limiter_enforces_429():
    app = _make_auth_app()
    _rate_limit_records.clear()
    with app.test_client() as c:
        r1 = c.get("/limited")
        assert r1.status_code == 200
        assert r1.headers.get("X-RateLimit-Limit") == "2"
        assert r1.headers.get("X-RateLimit-Remaining") == "1"
        assert c.get("/limited").status_code == 200
        res = c.get("/limited")
        assert res.status_code == 429
        assert res.headers.get("Retry-After") is not None
        assert "Rate limit exceeded" in res.get_json()["message"]
    _rate_limit_records.clear()


def test_csv_formula_injection_sanitization():
    assert _csv_safe("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert _csv_safe("+1+1") == "'+1+1"
    assert _csv_safe("-1+1") == "'-1+1"
    assert _csv_safe("@SUM(A1)") == "'@SUM(A1)"
    assert _csv_safe("safe text") == "safe text"
    assert _csv_safe(None) == ""
