import hashlib
import pytest

from app import create_app
from core.detection_engine import DetectionEngine


class InMemoryAuditOracle:
    """Thread-safe-enough in-memory mock of OracleDatabaseManager for isolated tests."""

    def __init__(self):
        self.requests = []
        self.chat_messages = []
        self.config_store = {}
        self.tool_executions = []
        self.notifications = []
        self.users = {}
        self.approval_audit = []
        self.quarantine_vault = {}
        self.rate_buckets = {}
        self.output_security_logs = []
        self.prompt_test_results = []
        self.rules = [
            {
                "id": r["id"],
                "name": r["name"],
                "description": r["desc"],
                "desc": r["desc"],
                "category": r["category"],
                "severity": r["severity"],
                "weight": float(r["weight"]),
                "is_enabled": True,
                "pattern": r["regex"],
                "regex": r["regex"],
            }
            for r in DetectionEngine.DEFAULT_RULES
        ]

    def test_connection(self):
        return {
            "connected": True,
            "version": "Oracle 11g XE (IsolatedMock)",
            "message": "Oracle Connected (Mock)",
        }

    def init_database(self):
        return {"success": True, "message": "Mock initialized"}

    def log_security_request(
        self,
        request_id,
        source_app,
        client_ip,
        raw_prompt,
        risk_score,
        risk_level,
        triggered_rules,
        explanation,
        policy_decision,
        sanitization_status="NONE",
        sanitized_prompt=None,
        gemini_called=False,
        llm_model=None,
        response_status="COMPLETED",
        execution_time_ms=0.0,
        log_full_prompt=True,
    ):
        prompt_hash = hashlib.sha256((raw_prompt or "").encode("utf-8")).hexdigest()
        snippet = (
            (raw_prompt or "")[:200]
            if log_full_prompt
            else f"[REDACTED_PROMPT_HASH_{prompt_hash[:16]}]"
        )
        self.requests.insert(
            0,
            {
                "request_id": request_id,
                "timestamp": "2026-12-07 12:00:00",
                "time": "12:00:00",
                "source_app": source_app,
                "client_ip": client_ip,
                "prompt_hash": prompt_hash,
                "prompt_text": prompt_text if hasattr(self, "_keep") else (raw_prompt if log_full_prompt else snippet),
                "prompt_snippet": snippet,
                "prompt": snippet,
                "risk_score": float(risk_score),
                "risk_level": risk_level,
                "policy_decision": policy_decision,
                "sanitization_status": sanitization_status,
                "sanitized_prompt": sanitized_prompt,
                "gemini_called": bool(gemini_called),
                "llm_model": llm_model or "",
                "response_status": response_status,
                "execution_time_ms": float(execution_time_ms),
                "is_approved": 0,
                "triggered_rules": list(triggered_rules or []),
                "analysis_explanation": explanation or "",
            },
        )
        return True

    def save_chat_message(
        self,
        conversation_id,
        role,
        content,
        risk_score=0.0,
        policy_decision="ALLOW",
        llm_model=None,
    ):
        self.chat_messages.append(
            {
                "conversation_id": conversation_id,
                "role": role,
                "content": content,
                "risk_score": risk_score,
                "policy_decision": policy_decision,
                "llm_model": llm_model,
            }
        )
        return True

    def get_chat_history(self, conversation_id, limit=50):
        msgs = [
            {"role": m["role"], "content": m["content"]}
            for m in self.chat_messages
            if m["conversation_id"] == conversation_id
        ]
        return msgs[-limit:]

    def get_security_logs(
        self,
        page=1,
        per_page=20,
        decision_filter=None,
        risk_level_filter=None,
        search_query=None,
        date_from=None,
        date_to=None,
    ):
        filtered = self.requests
        if decision_filter and decision_filter.upper() != "ALL":
            filtered = [
                r for r in filtered if r["policy_decision"] == decision_filter.upper()
            ]
        if risk_level_filter and risk_level_filter.upper() != "ALL":
            filtered = [
                r for r in filtered if r["risk_level"] == risk_level_filter.upper()
            ]
        if date_from:
            filtered = [r for r in filtered if str(r.get("timestamp", ""))[:10] >= str(date_from)]
        if date_to:
            filtered = [r for r in filtered if str(r.get("timestamp", ""))[:10] <= str(date_to)]
        if search_query:
            q = search_query.lower()
            filtered = [
                r
                for r in filtered
                if q in r["prompt_snippet"].lower() or q in r["request_id"].lower()
            ]

        total = len(filtered)
        start = (page - 1) * per_page
        end = start + per_page
        total_pages = max(1, (total + per_page - 1) // per_page)
        return {
            "logs": filtered[start:end],
            "total_records": total,
            "page": page,
            "per_page": per_page,
            "total_pages": total_pages,
        }

    def get_dashboard_stats(self):
        from core.oracle_db import enrich_dashboard_stats_rates
        total = len(self.requests)
        allows = sum(1 for r in self.requests if r["policy_decision"] in ("ALLOW", "ALLOW_APPROVED"))
        approved = sum(1 for r in self.requests if r["policy_decision"] == "ALLOW_APPROVED")
        sanitizes = sum(1 for r in self.requests if r["policy_decision"] == "SANITIZE")
        flags = sum(1 for r in self.requests if r["policy_decision"] == "FLAG")
        blocks = sum(1 for r in self.requests if r["policy_decision"] in ("BLOCK", "REJECTED"))
        rejected = sum(1 for r in self.requests if r["policy_decision"] == "REJECTED")
        other = sum(
            1 for r in self.requests
            if r["policy_decision"] not in ("ALLOW", "ALLOW_APPROVED", "SANITIZE", "FLAG", "BLOCK", "REJECTED")
        )
        gem_calls = sum(1 for r in self.requests if r["gemini_called"])
        avg_risk = (
            round(sum(r["risk_score"] for r in self.requests) / total, 2)
            if total
            else 0.0
        )
        risk_dist = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for r in self.requests:
            if r["risk_level"] in risk_dist:
                risk_dist[r["risk_level"]] += 1
        return enrich_dashboard_stats_rates({
            "total_requests": total,
            "allowed_requests": allows,
            "approved_requests": approved,
            "sanitized_requests": sanitizes,
            "flagged_requests": flags,
            "blocked_requests": blocks,
            "rejected_requests": rejected,
            "other_requests": other,
            "gemini_calls": gem_calls,
            "average_risk_score": avg_risk,
            "decision_distribution": {
                "ALLOW": allows,
                "SANITIZE": sanitizes,
                "FLAG": flags,
                "BLOCK": blocks,
            },
            "risk_distribution": risk_dist,
            "hourly_trends": [
                {
                    "hour": "12:00",
                    "total": total,
                    "blocks": blocks,
                    "flags": flags,
                    "allows": allows,
                }
            ]
            if total
            else [],
            "recent_requests": self.requests[:8],
        })

    def get_detection_rules(self):
        return self.rules

    def toggle_detection_rule(self, rule_id, is_enabled):
        for r in self.rules:
            if r["id"] == rule_id:
                r["is_enabled"] = bool(is_enabled)
                return True
        return False

    def update_detection_rule(self, rule_id, severity=None, weight=None, description=None, is_enabled=None):
        valid_sevs = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        for r in self.rules:
            if r["id"] == rule_id:
                if severity is not None:
                    sev = str(severity).strip().upper()
                    if sev not in valid_sevs:
                        return False
                    r["severity"] = sev
                if weight is not None:
                    w = float(weight)
                    if not (1.0 <= w <= 100.0):
                        return False
                    r["weight"] = round(w, 2)
                if description is not None and str(description).strip():
                    d = str(description).strip()[:500]
                    r["description"] = d
                    r["desc"] = d
                if is_enabled is not None:
                    r["is_enabled"] = bool(is_enabled)
                return True
        return False

    def sync_default_rules(self):
        return {"success": True, "total_rules": len(self.rules)}

    def update_config(self, config_key, config_value):
        self.config_store[config_key] = str(config_value)
        return True

    def get_all_config(self):
        return dict(self.config_store)

    def get_security_request_by_id(self, request_id):
        for r in self.requests:
            if r["request_id"] == request_id:
                return dict(r)
        return None

    def get_approval_queue(self, status="ALL", page=1, per_page=50):
        st = (status or "ALL").upper()
        if st == "PENDING":
            rows = [r for r in self.requests if r["policy_decision"] == "FLAG" and int(r.get("is_approved") or 0) == 0]
        elif st == "HISTORY":
            rows = [r for r in self.requests if r["policy_decision"] in ("ALLOW_APPROVED", "REJECTED") or int(r.get("is_approved") or 0) != 0]
        else:
            rows = [r for r in self.requests if r["policy_decision"] in ("FLAG", "ALLOW_APPROVED", "REJECTED") or int(r.get("is_approved") or 0) != 0]
        items = []
        for r in rows:
            app_val = int(r.get("is_approved") or 0)
            copy = dict(r)
            copy["approval_state"] = (
                "APPROVED" if app_val == 1 or r["policy_decision"] == "ALLOW_APPROVED"
                else ("REJECTED" if app_val == -1 or r["policy_decision"] == "REJECTED" else "PENDING")
            )
            items.append(copy)
        return {"items": items[(page - 1) * per_page:page * per_page], "total_records": len(items), "page": page, "per_page": per_page, "total_pages": max(1, (len(items) + per_page - 1) // per_page)}

    def approve_flagged_request(self, request_id, gemini_called=False, llm_model=None, response_status="APPROVED_AND_COMPLETED", explanation_note=None, reviewer="admin", reeval_decision=None, reeval_score=None):
        for r in self.requests:
            if r["request_id"] == request_id and r["policy_decision"] == "FLAG" and int(r.get("is_approved") or 0) == 0:
                r["is_approved"] = 1
                r["policy_decision"] = "ALLOW_APPROVED"
                r["gemini_called"] = bool(gemini_called)
                r["llm_model"] = llm_model or r.get("llm_model", "")
                r["response_status"] = response_status
                self.approval_audit.insert(0, {
                    "audit_id": f"aud_{len(self.approval_audit)+1}",
                    "request_id": request_id,
                    "action": "APPROVED",
                    "reviewed_by": reviewer,
                    "review_notes": explanation_note or "Approved",
                    "reeval_decision": reeval_decision or "ALLOW",
                    "reeval_score": reeval_score,
                    "reviewed_at": "2026-12-07 12:00:00",
                })
                self.quarantine_vault.pop(request_id, None)
                return True
        return False

    def reject_flagged_request(self, request_id, reason=None, reviewer="admin"):
        for r in self.requests:
            if r["request_id"] == request_id and r["policy_decision"] == "FLAG" and int(r.get("is_approved") or 0) == 0:
                r["is_approved"] = -1
                r["policy_decision"] = "REJECTED"
                r["gemini_called"] = False
                r["response_status"] = "REJECTED_BY_ADMIN"
                self.approval_audit.insert(0, {
                    "audit_id": f"aud_{len(self.approval_audit)+1}",
                    "request_id": request_id,
                    "action": "REJECTED",
                    "reviewed_by": reviewer,
                    "review_notes": reason or "Rejected",
                    "reeval_decision": "",
                    "reeval_score": None,
                    "reviewed_at": "2026-12-07 12:00:00",
                })
                self.quarantine_vault.pop(request_id, None)
                return True
        return False

    def get_approval_audit_history(self, limit=50):
        return self.approval_audit[:limit]

    def create_gateway_user(self, username, password, role="ANALYST"):
        from core.oracle_db import OracleDatabaseManager
        if not username or not password:
            return {"success": False, "error": "Username and password required."}
        if username in self.users:
            return {"success": False, "error": "User exists."}
        self.users[username] = {"user_id": f"u_{len(self.users)+1}", "username": username, "password_hash": OracleDatabaseManager.hash_password(password), "role": role.upper(), "is_active": True, "created_at": "2026-12-07 12:00:00"}
        return {"success": True, "username": username, "role": role.upper()}

    def verify_gateway_user(self, username, password):
        from core.oracle_db import OracleDatabaseManager
        u = self.users.get(username)
        if u and u["is_active"] and OracleDatabaseManager.verify_password(password, u["password_hash"]):
            return {"user_id": u["user_id"], "username": u["username"], "role": u["role"]}
        return None

    def gateway_user_exists(self, username):
        return (username or "").strip() in self.users

    def update_gateway_user_password(self, username, current_password, new_password):
        from core.oracle_db import OracleDatabaseManager
        clean_user = (username or "").strip()
        if not new_password or len(new_password) < 8:
            return {"success": False, "error": "New password must be at least 8 characters."}
        u = self.users.get(clean_user)
        if not u:
            return {"success": False, "error": f"User '{clean_user}' not found."}
        if not OracleDatabaseManager.verify_password(current_password or "", u["password_hash"]):
            return {"success": False, "error": "Current password is incorrect."}
        u["password_hash"] = OracleDatabaseManager.hash_password(new_password)
        return {"success": True, "username": clean_user}

    def list_gateway_users(self):
        return [{k: v for k, v in u.items() if k != "password_hash"} for u in self.users.values()]

    def store_quarantined_prompt(self, request_id, raw_prompt, secret_key):
        from core.oracle_db import OracleDatabaseManager
        self.quarantine_vault[request_id] = OracleDatabaseManager._derive_fernet(secret_key).encrypt(raw_prompt.encode("utf-8")).decode("ascii")
        return True

    def retrieve_quarantined_prompt(self, request_id, secret_key):
        from core.oracle_db import OracleDatabaseManager
        tok = self.quarantine_vault.get(request_id)
        if not tok:
            return None
        return OracleDatabaseManager._derive_fernet(secret_key).decrypt(tok.encode("ascii")).decode("utf-8")

    def check_oracle_rate_limit(self, bucket_key, limit_per_minute, window_seconds=60.0):
        import time as _t
        now = _t.time()
        ws, cnt = self.rate_buckets.get(bucket_key, (now, 0))
        if (now - ws) >= window_seconds:
            ws, cnt = now, 0
        if cnt >= limit_per_minute:
            return False, 0
        cnt += 1
        self.rate_buckets[bucket_key] = (ws, cnt)
        return True, max(0, limit_per_minute - cnt)

    def clear_security_logs(self):
        self.requests.clear()
        self.chat_messages.clear()
        return True

    def log_tool_execution(self, execution_id, tool_name, actor_ip, status, policy_decision, input_summary, output_summary, is_approved=True, execution_time_ms=0.0):
        self.tool_executions.insert(0, {
            "execution_id": execution_id,
            "timestamp": "2026-12-07 12:00:00",
            "tool_name": tool_name,
            "actor_ip": actor_ip,
            "status": status,
            "policy_decision": policy_decision,
            "input_summary": input_summary,
            "output_summary": output_summary,
            "is_approved": is_approved,
            "execution_time_ms": execution_time_ms,
        })
        return True

    def get_tool_executions(self, limit=50):
        return self.tool_executions[:limit]

    def log_notification(self, notification_id, event_type, request_id, recipient, subject, status, error_message=None):
        self.notifications.insert(0, {
            "notification_id": notification_id,
            "event_type": event_type,
            "request_id": request_id,
            "recipient": recipient,
            "subject": subject,
            "status": status,
            "error_message": error_message,
        })
        return True

    def log_output_security_event(self, output_event_id, request_id, source_app, policy_configured, action_taken, risk_score, categories, findings, explanation):
        self.output_security_logs.insert(0, {
            "output_event_id": output_event_id,
            "timestamp": "2026-12-07 12:00:00",
            "request_id": request_id,
            "source_app": source_app,
            "policy_configured": policy_configured,
            "action_taken": action_taken,
            "risk_score": float(risk_score),
            "categories": list(categories or []),
            "findings": list(findings or []),
            "explanation": explanation,
        })
        return True

    def get_output_security_logs(self, limit=50):
        return self.output_security_logs[:limit]

    def get_read_only_summary(self, template_name, limit=10):
        if template_name == "decision_counts":
            return {"template": template_name, "rows": [{"policy_decision": "ALLOW", "count": sum(1 for r in self.requests if r["policy_decision"] == "ALLOW")}]}
        if template_name == "high_risk_requests":
            rows = [r for r in self.requests if r["risk_score"] >= 70][:limit]
            return {"template": template_name, "rows": rows}
        if template_name == "rules_summary":
            return {"template": template_name, "rows": [{"category": "INSTRUCTION_OVERRIDE", "total": len(self.rules), "enabled": sum(1 for r in self.rules if r["is_enabled"])}]}
        if template_name == "recent_requests":
            return {"template": template_name, "rows": self.requests[:limit]}
        return {"error": f"Unknown template: {template_name}"}

    def save_prompt_test_result(
        self,
        test_run_id,
        batch_id,
        test_case_id,
        category,
        request_id,
        raw_prompt,
        expected_behavior,
        ground_truth,
        actual_decision,
        risk_score,
        matched_rules,
        detection_evidence,
        evaluation_result,
        evaluation_reason,
        processing_duration_ms,
        log_full_prompt=True,
    ):
        prompt_hash = hashlib.sha256((raw_prompt or "").encode("utf-8")).hexdigest()
        snippet = raw_prompt if log_full_prompt else f"[REDACTED_PROMPT_HASH_{prompt_hash[:16]}]"
        self.prompt_test_results.insert(0, {
            "test_run_id": test_run_id,
            "timestamp": "2026-12-27 12:00:00",
            "batch_id": batch_id,
            "test_case_id": test_case_id,
            "category": category,
            "request_id": request_id,
            "prompt_hash": prompt_hash,
            "prompt_preview": snippet[:400],
            "expected_behavior": expected_behavior,
            "ground_truth": ground_truth,
            "actual_decision": actual_decision,
            "risk_score": float(risk_score or 0.0),
            "matched_rules": list(matched_rules or []),
            "detection_evidence": dict(detection_evidence or {}),
            "evaluation_result": evaluation_result,
            "evaluation_reason": evaluation_reason,
            "processing_duration_ms": float(processing_duration_ms or 0.0),
        })
        return True

    def get_prompt_test_history(self, limit=100, category=None, evaluation_result=None, batch_id=None):
        rows = self.prompt_test_results
        if category and str(category).upper() != "ALL":
            rows = [r for r in rows if r["category"] == str(category).upper()]
        if evaluation_result and str(evaluation_result).upper() != "ALL":
            rows = [r for r in rows if r["evaluation_result"] == str(evaluation_result).upper()]
        if batch_id:
            rows = [r for r in rows if r.get("batch_id") == batch_id]
        return rows[:limit]

    def get_prompt_test_by_id(self, test_run_id):
        for r in self.prompt_test_results:
            if r["test_run_id"] == test_run_id:
                return r
        return None


@pytest.fixture
def isolated_app():
    """Creates Flask app wired with in-memory Oracle and mocked Gemini for fast isolated tests."""
    from api.auth import _rate_limit_records, _login_failures
    _rate_limit_records.clear()
    _login_failures.clear()

    app = create_app()
    app.config["TESTING"] = True
    app.config["NOTIFICATIONS_ENABLED"] = False
    app.oracle_db = InMemoryAuditOracle()
    app.tool_manager.oracle_db = app.oracle_db
    app.email_service.oracle_db = app.oracle_db
    app.ai_analyzer.client = None
    app.gemini_service.api_key = "test_mocked_gemini_key_0000"
    app.gemini_service.generate_chat_response = (
        lambda prompt, conversation_history=None, system_instruction=None: {
            "success": True,
            "response_text": f"Mocked Gemini answer: {prompt[:40]}",
            "model": "gemma-4-26b-a4b-it",
        }
    )
    app.gemini_service.test_connection = lambda: {
        "connected": True,
        "model": "gemma-4-26b-a4b-it",
        "message": "Successfully connected to Gemini API (mocked).",
    }
    return app


@pytest.fixture
def isolated_client(isolated_app):
    """Flask test client using isolated mocks."""
    with isolated_app.test_client() as client:
        yield client
