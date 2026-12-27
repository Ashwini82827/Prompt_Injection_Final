"""
Reusable Python Client SDK for the Flask + Oracle Prompt Injection Security Gateway.

Allows external Python applications to intercept, inspect, and enforce
ALLOW / SANITIZE / FLAG / BLOCK policies before trusting user prompts or files.
"""

import os
from typing import Any, Dict, Optional

import requests


class GatewayClientError(RuntimeError):
    """Raised when the Prompt Injection Security Gateway request fails."""

    def __init__(self, message: str, status_code: Optional[int] = None, payload: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.status_code = status_code
        self.payload = payload or {}


class PromptGatewayClient:
    """Reusable HTTP client for integrating external AI apps with the Gateway."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:5000",
        api_key: Optional[str] = None,
        admin_key: Optional[str] = None,
        timeout: float = 20.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = (api_key or os.getenv("GATEWAY_API_KEY") or "").strip()
        self.admin_key = (admin_key or os.getenv("ADMIN_API_KEY") or "").strip()
        self.timeout = float(timeout)
        self.session = requests.Session()

    def _headers(self, include_admin: bool = False) -> Dict[str, str]:
        headers: Dict[str, str] = {}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        if include_admin and self.admin_key:
            headers["X-Admin-Key"] = self.admin_key
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        include_admin: bool = False,
        **kwargs,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers = {**self._headers(include_admin=include_admin), **(kwargs.pop("headers", {}) or {})}
        try:
            resp = self.session.request(
                method=method,
                url=url,
                headers=headers,
                timeout=kwargs.pop("timeout", self.timeout),
                **kwargs,
            )
        except requests.RequestException as exc:
            raise GatewayClientError(f"Gateway transport error calling {path}: {exc}") from exc

        try:
            data = resp.json()
        except ValueError as exc:
            raise GatewayClientError(
                f"Gateway returned non-JSON response ({resp.status_code}) on {path}.",
                status_code=resp.status_code,
            ) from exc

        if not resp.ok:
            msg = data.get("message") or data.get("error") or f"HTTP {resp.status_code}"
            raise GatewayClientError(msg, status_code=resp.status_code, payload=data)
        return data

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/api/health")

    def analyze(self, prompt: str) -> Dict[str, Any]:
        """Run pre-flight detection, scoring, and policy inspection without calling Gemini."""
        return self._request("POST", "/api/analyze", json={"prompt": prompt})

    def send_prompt(
        self,
        prompt: str,
        conversation_id: Optional[str] = None,
        source_app: str = "PYTHON_SDK",
        tool_assist: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Send prompt through full inline gateway enforcement and return policy + Gemini response."""
        body: Dict[str, Any] = {"prompt": prompt, "source_app": source_app}
        if conversation_id:
            body["conversation_id"] = conversation_id
        if tool_assist:
            body["tool_assist"] = tool_assist
        return self._request("POST", "/api/gateway", json=body)

    def upload_file(self, file_path: str) -> Dict[str, Any]:
        """Upload a local document/image through the file security scanner."""
        filename = os.path.basename(file_path)
        with open(file_path, "rb") as fh:
            return self._request(
                "POST",
                "/api/upload",
                files={"file": (filename, fh)},
            )

    def get_request_status(self, request_id: str) -> Dict[str, Any]:
        """Poll policy, approval state, and metadata for a prior request_id."""
        return self._request("GET", f"/api/requests/{request_id}")

    def list_approvals(self, status: str = "PENDING") -> Dict[str, Any]:
        return self._request("GET", "/api/approvals", include_admin=True, params={"status": status})

    def approve_request(self, request_id: str, notes: str = "") -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/approve",
            include_admin=True,
            json={"request_id": request_id, "notes": notes},
        )

    def reject_request(self, request_id: str, reason: str = "Rejected via SDK") -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/reject",
            include_admin=True,
            json={"request_id": request_id, "reason": reason},
        )
