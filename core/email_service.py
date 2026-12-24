import html
import logging
import re
import smtplib
import threading
import time
import uuid
from email.message import EmailMessage
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class EmailNotificationService:
    """
    SMTP email & security event notification dispatcher.

    Features:
      - Configuration & email format validation
      - Live SMTP connection testing (TLS / SSL / plain)
      - Duplicate alert prevention per (event_type, request_id)
      - Credential & secret protection (never logs or embeds secrets)
      - Graceful non-fatal failure logging to NOTIFICATION_LOGS
    """

    DEDUP_TTL_SECONDS = 300.0

    def __init__(self, oracle_db, config_getter):
        self.oracle_db = oracle_db
        self._config_getter = config_getter
        self._lock = threading.Lock()
        self._dedup_cache: Dict[tuple, float] = {}
        self._history: List[Dict[str, Any]] = []

    def _cfg(self, key: str, default: Any = None) -> Any:
        cfg = self._config_getter() if callable(self._config_getter) else {}
        return cfg.get(key, default)

    @staticmethod
    def validate_email_address(address: str) -> bool:
        return bool(isinstance(address, str) and _EMAIL_RE.match(address.strip()))

    def parse_recipients(self, raw: Optional[str] = None) -> tuple[List[str], List[str]]:
        source = raw if raw is not None else str(self._cfg("ALERT_RECIPIENTS", "") or "")
        valid: List[str] = []
        invalid: List[str] = []
        for token in source.split(","):
            addr = token.strip()
            if not addr:
                continue
            if self.validate_email_address(addr):
                if addr not in valid:
                    valid.append(addr)
            else:
                invalid.append(addr)
        return valid, invalid

    def validate_configuration(self) -> Dict[str, Any]:
        host = str(self._cfg("SMTP_HOST", "") or "").strip()
        port = int(self._cfg("SMTP_PORT", 587) or 587)
        from_email = str(self._cfg("SMTP_FROM_EMAIL", "") or "").strip() or str(self._cfg("SMTP_USERNAME", "") or "").strip()
        valid_recp, invalid_recp = self.parse_recipients()

        errors: List[str] = []
        if not host:
            errors.append("SMTP_HOST is not configured.")
        if not (1 <= port <= 65535):
            errors.append("SMTP_PORT must be between 1 and 65535.")
        if from_email and not self.validate_email_address(from_email):
            errors.append("SMTP_FROM_EMAIL is invalid.")
        if invalid_recp:
            errors.append(f"Invalid recipient email address(es): {', '.join(invalid_recp)}")

        return {
            "valid": len(errors) == 0,
            "enabled": bool(self._cfg("NOTIFICATIONS_ENABLED", False)),
            "smtp_host": host,
            "smtp_port": port,
            "smtp_use_tls": bool(self._cfg("SMTP_USE_TLS", True)),
            "smtp_use_ssl": bool(self._cfg("SMTP_USE_SSL", False)),
            "from_email": from_email,
            "recipients_count": len(valid_recp),
            "invalid_recipients": invalid_recp,
            "errors": errors,
        }

    def _open_smtp_client(self):
        host = str(self._cfg("SMTP_HOST", "") or "").strip()
        port = int(self._cfg("SMTP_PORT", 587) or 587)
        use_ssl = bool(self._cfg("SMTP_USE_SSL", False))
        use_tls = bool(self._cfg("SMTP_USE_TLS", True))
        username = str(self._cfg("SMTP_USERNAME", "") or "").strip()
        password = str(self._cfg("SMTP_PASSWORD", "") or "")

        if use_ssl:
            client = smtplib.SMTP_SSL(host=host, port=port, timeout=10)
        else:
            client = smtplib.SMTP(host=host, port=port, timeout=10)
            client.ehlo()
            if use_tls:
                client.starttls()
                client.ehlo()

        if username and password:
            client.login(username, password)
        return client

    def test_connection(self) -> Dict[str, Any]:
        validation = self.validate_configuration()
        if not validation["valid"] and validation["errors"]:
            return {
                "connected": False,
                "message": "; ".join(validation["errors"]),
            }

        try:
            with self._open_smtp_client() as client:
                code, msg = client.noop()
            return {
                "connected": True,
                "smtp_host": validation["smtp_host"],
                "smtp_port": validation["smtp_port"],
                "message": f"SMTP connection verified (code={code}).",
            }
        except Exception as exc:
            logger.warning("SMTP connection test failed: %s", exc)
            return {
                "connected": False,
                "smtp_host": validation["smtp_host"],
                "smtp_port": validation["smtp_port"],
                "message": f"SMTP connection failed: {type(exc).__name__}: {exc}",
            }

    @staticmethod
    def build_alert_template(
        event_type: str,
        request_id: str,
        risk_score: float,
        policy_decision: str,
        prompt_preview: str,
        triggered_rules: Optional[List[str]] = None,
    ) -> tuple[str, str, str]:
        """Build HTML-escaped, secret-free subject + plain text + HTML alert bodies."""
        safe_event = html.escape(str(event_type or "SECURITY_ALERT"))
        safe_req = html.escape(str(request_id or "N/A"))
        safe_dec = html.escape(str(policy_decision or "UNKNOWN"))
        safe_rules = ", ".join(html.escape(str(r)) for r in (triggered_rules or [])[:8]) or "None"
        clean_preview = str(prompt_preview or "")[:160]
        safe_preview = html.escape(clean_preview)

        subject = f"[Prompt Injection Gateway] {event_type}: {policy_decision} (Risk {float(risk_score):.1f}/100)"
        plain_body = (
            f"Prompt Injection Security Gateway Alert\n"
            f"Event: {event_type}\n"
            f"Request ID: {request_id}\n"
            f"Policy Decision: {policy_decision}\n"
            f"Risk Score: {float(risk_score):.2f}/100\n"
            f"Triggered Rules: {', '.join(str(r) for r in (triggered_rules or [])[:8]) or 'None'}\n"
            f"Prompt Preview: {clean_preview}\n"
        )
        html_body = (
            f"<html><body>"
            f"<h3>Prompt Injection Security Gateway Alert</h3>"
            f"<ul>"
            f"<li><strong>Event:</strong> {safe_event}</li>"
            f"<li><strong>Request ID:</strong> <code>{safe_req}</code></li>"
            f"<li><strong>Policy Decision:</strong> {safe_dec}</li>"
            f"<li><strong>Risk Score:</strong> {float(risk_score):.2f}/100</li>"
            f"<li><strong>Triggered Rules:</strong> {safe_rules}</li>"
            f"</ul>"
            f"<p><strong>Prompt Preview:</strong><br><pre>{safe_preview}</pre></p>"
            f"</body></html>"
        )
        return subject, plain_body, html_body

    def _is_duplicate(self, event_type: str, request_id: str) -> bool:
        now = time.time()
        key = (str(event_type).upper(), str(request_id or ""))
        with self._lock:
            expired = [k for k, ts in self._dedup_cache.items() if (now - ts) > self.DEDUP_TTL_SECONDS]
            for k in expired:
                self._dedup_cache.pop(k, None)
            if key in self._dedup_cache:
                return True
            self._dedup_cache[key] = now
            return False

    def _record_attempt(
        self,
        notification_id: str,
        event_type: str,
        request_id: Optional[str],
        recipient: str,
        subject: str,
        status: str,
        error_message: Optional[str] = None,
    ) -> None:
        item = {
            "notification_id": notification_id,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "event_type": event_type,
            "request_id": request_id or "",
            "recipient": recipient,
            "subject": subject,
            "status": status,
            "error_message": error_message or "",
        }
        with self._lock:
            self._history.insert(0, item)
            self._history = self._history[:200]
        try:
            self.oracle_db.log_notification(
                notification_id=notification_id,
                event_type=event_type,
                request_id=request_id,
                recipient=recipient,
                subject=subject,
                status=status,
                error_message=error_message,
            )
        except Exception:
            pass

    def get_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._lock:
            return list(self._history[:limit])

    def _send_email_message(self, recipients: List[str], subject: str, plain_body: str, html_body: str) -> None:
        from_email = str(self._cfg("SMTP_FROM_EMAIL", "") or "").strip() or str(self._cfg("SMTP_USERNAME", "") or "").strip() or "gateway-alerts@localhost"
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = from_email
        msg["To"] = ", ".join(recipients)
        msg.set_content(plain_body)
        msg.add_alternative(html_body, subtype="html")
        with self._open_smtp_client() as client:
            client.send_message(msg)

    def notify_security_event(
        self,
        event_type: str,
        request_id: str,
        risk_score: float,
        policy_decision: str,
        prompt_preview: str,
        triggered_rules: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Dispatch alert when enabled and configured, preventing duplicate alerts."""
        nid = f"notif_{uuid.uuid4().hex[:14]}"
        evt = str(event_type or "").upper()

        if not bool(self._cfg("NOTIFICATIONS_ENABLED", False)):
            return {"sent": False, "status": "DISABLED", "notification_id": nid}

        if evt == "BLOCKED_REQUEST" and not bool(self._cfg("NOTIFY_ON_BLOCK", True)):
            return {"sent": False, "status": "EVENT_DISABLED", "notification_id": nid}
        if evt == "FLAGGED_REQUEST" and not bool(self._cfg("NOTIFY_ON_FLAG", True)):
            return {"sent": False, "status": "EVENT_DISABLED", "notification_id": nid}
        if evt in ("APPROVAL_APPROVED", "APPROVAL_REJECTED") and not bool(self._cfg("NOTIFY_ON_APPROVAL", True)):
            return {"sent": False, "status": "EVENT_DISABLED", "notification_id": nid}

        if self._is_duplicate(evt, request_id):
            self._record_attempt(nid, evt, request_id, "dedup", evt, "SKIPPED_DUPLICATE", "Duplicate notification suppressed.")
            return {"sent": False, "status": "SKIPPED_DUPLICATE", "notification_id": nid}

        recipients, invalid = self.parse_recipients()
        if invalid:
            err = f"Invalid recipient email address(es): {', '.join(invalid)}"
            self._record_attempt(nid, evt, request_id, ", ".join(invalid), evt, "VALIDATION_ERROR", err)
            return {"sent": False, "status": "VALIDATION_ERROR", "error": err, "notification_id": nid}

        if not recipients:
            err = "No alert recipients configured."
            self._record_attempt(nid, evt, request_id, "none", evt, "VALIDATION_ERROR", err)
            return {"sent": False, "status": "VALIDATION_ERROR", "error": err, "notification_id": nid}

        privacy_full = bool(self._cfg("PRIVACY_LOG_FULL_PROMPT", True))
        safe_preview = prompt_preview if privacy_full else "[REDACTED_BY_PRIVACY_POLICY]"
        subject, plain_body, html_body = self.build_alert_template(
            event_type=evt,
            request_id=request_id,
            risk_score=risk_score,
            policy_decision=policy_decision,
            prompt_preview=safe_preview,
            triggered_rules=triggered_rules,
        )

        validation = self.validate_configuration()
        if not validation["valid"]:
            err = "; ".join(validation["errors"])
            self._record_attempt(nid, evt, request_id, ", ".join(recipients), subject, "FAILED", err)
            return {"sent": False, "status": "FAILED", "error": err, "notification_id": nid}

        try:
            self._send_email_message(recipients, subject, plain_body, html_body)
            self._record_attempt(nid, evt, request_id, ", ".join(recipients), subject, "SENT", None)
            return {"sent": True, "status": "SENT", "recipients": recipients, "notification_id": nid}
        except Exception as exc:
            err = f"SMTP delivery failed: {type(exc).__name__}: {exc}"
            logger.warning(err)
            self._record_attempt(nid, evt, request_id, ", ".join(recipients), subject, "FAILED", err)
            return {"sent": False, "status": "FAILED", "error": err, "notification_id": nid}

    def send_test_email(self, recipient: Optional[str] = None) -> Dict[str, Any]:
        nid = f"notif_{uuid.uuid4().hex[:14]}"
        if recipient:
            if not self.validate_email_address(recipient):
                return {"sent": False, "status": "VALIDATION_ERROR", "error": f"Invalid email address: {recipient}"}
            recipients = [recipient.strip()]
        else:
            recipients, invalid = self.parse_recipients()
            if invalid:
                return {"sent": False, "status": "VALIDATION_ERROR", "error": f"Invalid recipient address(es): {', '.join(invalid)}"}
            if not recipients:
                return {"sent": False, "status": "VALIDATION_ERROR", "error": "No valid recipient specified or configured."}

        validation = self.validate_configuration()
        if not validation["valid"]:
            return {"sent": False, "status": "FAILED", "error": "; ".join(validation["errors"])}

        subject, plain_body, html_body = self.build_alert_template(
            event_type="TEST_ALERT",
            request_id="test_connection_001",
            risk_score=0.0,
            policy_decision="INFO",
            prompt_preview="Administrative SMTP alert verification test.",
            triggered_rules=[],
        )
        try:
            self._send_email_message(recipients, subject, plain_body, html_body)
            self._record_attempt(nid, "TEST_ALERT", "test_connection_001", ", ".join(recipients), subject, "SENT", None)
            return {"sent": True, "status": "SENT", "recipients": recipients, "message": "Test notification email delivered."}
        except Exception as exc:
            err = f"SMTP delivery failed: {type(exc).__name__}: {exc}"
            self._record_attempt(nid, "TEST_ALERT", "test_connection_001", ", ".join(recipients), subject, "FAILED", err)
            return {"sent": False, "status": "FAILED", "error": err}
