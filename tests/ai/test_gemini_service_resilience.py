from types import SimpleNamespace
import pytest
from google.genai.errors import APIError
from core.gemini_service import GeminiService

pytestmark = pytest.mark.ai


def test_gemini_missing_credentials_safe_failure():
    svc = GeminiService(api_key="", model="gemma-4-26b-a4b-it")
    conn = svc.test_connection()
    assert conn["connected"] is False
    assert "not configured" in conn["message"].lower()

    chat = svc.generate_chat_response("Hello")
    assert chat["success"] is False
    assert "not configured" in chat["error"].lower()


def test_gemini_empty_prompt_and_empty_response():
    svc = GeminiService(api_key="fake_key_123", model="gemma-4-26b-a4b-it")
    assert svc.generate_chat_response("   ")["success"] is False

    svc.client = SimpleNamespace(
        models=SimpleNamespace(generate_content=lambda **kw: SimpleNamespace(text="", candidates=[]))
    )
    res = svc.generate_chat_response("Explain Python.")
    assert res["success"] is False
    assert "empty response" in res["error"].lower()


def test_gemini_retries_transient_503_and_timeout_and_recovers(monkeypatch):
    monkeypatch.setattr("core.gemini_service.time.sleep", lambda s: None)
    svc = GeminiService(api_key="fake_key_123", model="gemma-4-26b-a4b-it")

    attempts = {"n": 0}

    def flaky_generate(**kwargs):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise TimeoutError("Timed out")
        if attempts["n"] == 2:
            err = APIError(503, {"error": {"code": 503, "message": "Overloaded"}}, None)
            raise err
        return SimpleNamespace(
            text="Recovered Gemini output",
            candidates=[SimpleNamespace(finish_reason="STOP")],
        )

    svc.client = SimpleNamespace(models=SimpleNamespace(generate_content=flaky_generate))
    res = svc.generate_chat_response("Say hi", conversation_history=[{"role": "user", "content": "prev"}, {"bad": 1}])
    assert res["success"] is True
    assert res["response_text"] == "Recovered Gemini output"
    assert attempts["n"] == 3


def test_gemini_formats_401_404_429_503_and_network_errors(monkeypatch):
    monkeypatch.setattr("core.gemini_service.time.sleep", lambda s: None)
    svc = GeminiService(api_key="fake_key_123", model="bad-model")

    for code, expected_substr in [
        (401, "authentication"),
        (404, "not found"),
        (429, "rate limit"),
        (503, "overloaded"),
    ]:
        err = APIError(code, {"error": {"code": code, "message": "err"}}, None)
        svc.client = SimpleNamespace(
            models=SimpleNamespace(generate_content=lambda **kw: (_ for _ in ()).throw(err))
        )
        res = svc.generate_chat_response("Hello")
        assert res["success"] is False
        assert expected_substr in res["error"].lower()

    # Network ConnectionError after exhausting retries
    svc.client = SimpleNamespace(
        models=SimpleNamespace(
            generate_content=lambda **kw: (_ for _ in ()).throw(ConnectionError("DNS error"))
        )
    )
    net_res = svc.generate_chat_response("Hello")
    assert net_res["success"] is False
    assert "network connection" in net_res["error"].lower()
