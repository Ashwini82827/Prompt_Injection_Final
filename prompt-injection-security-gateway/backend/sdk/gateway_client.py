"""
Secondary Sidecar / Analysis-Only Python SDK for the Prompt Injection Security Gateway.

IMPORTANT SECURITY NOTE:
    `analyze()` calls `/api/v1/analyze` and does NOT forward prompts to any LLM.
    Because this is an analysis-only integration mode, YOUR application MUST enforce
    the returned `policy_decision` (ALLOW / FLAG / BLOCK / SANITIZE). If you ignore
    the decision, the gateway cannot stop unsafe forwarding.

    For mandatory inline protection, route prompts directly through `call_gateway()`
    (`/api/v1/gateway`).
"""
from typing import Any, Dict, Optional
import httpx


class PromptGatewayClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8000", api_key: str = "", timeout: float = 30.0):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def _headers(self) -> Dict[str, str]:
        return {"X-API-Key": self.api_key, "Content-Type": "application/json"}

    def analyze(
        self,
        prompt: str,
        source_type: str = "UNTRUSTED_USER",
        allow_sanitization: bool = True,
    ) -> Dict[str, Any]:
        """Analysis-only mode: returns risk score, findings, policy decision, and sanitized text."""
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.base_url}/api/v1/analyze",
                headers=self._headers(),
                json={
                    "prompt": prompt,
                    "source_type": source_type,
                    "allow_sanitization": allow_sanitization,
                },
            )
            resp.raise_for_status()
            return resp.json()

    def call_gateway(
        self,
        prompt: str,
        source_type: str = "UNTRUSTED_USER",
        allow_sanitization: bool = True,
        system_instruction: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Primary inline proxy mode: gateway enforces policy and forwards permitted text only."""
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.base_url}/api/v1/gateway",
                headers=self._headers(),
                json={
                    "prompt": prompt,
                    "source_type": source_type,
                    "allow_sanitization": allow_sanitization,
                    "system_instruction": system_instruction,
                },
            )
            resp.raise_for_status()
            return resp.json()
