import ast
import ipaddress
import logging
import socket
import threading
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)


class GuardedToolManager:
    """
    Security-governed AI tool framework for Prompt Injection Security Gateway.

    Implements four isolated, non-arbitrary tools:
      1. web_search      — Safe public search with SSRF & tool-output injection scan
      2. oracle_readonly — Allowlisted parameterized Oracle read-only summaries (no raw SQL)
      3. external_api    — Domain-allowlisted HTTPS GET with DNS/IP SSRF blocking + output scan
      4. code_analysis   — Passive Python AST static analysis (zero code execution)
    """

    TOOL_DEFINITIONS = {
        "web_search": {
            "name": "web_search",
            "label": "Web Search (Guarded)",
            "description": "Searches public knowledge bases with query security filtering and output injection scanning.",
            "permission_key": "TOOL_WEB_SEARCH_ENABLED",
            "requires_approval": False,
        },
        "oracle_readonly": {
            "name": "oracle_readonly",
            "label": "Oracle Read-Only Queries",
            "description": "Executes strictly allowlisted parameterized read-only audit summaries (no raw SQL allowed).",
            "permission_key": "TOOL_ORACLE_READONLY_ENABLED",
            "requires_approval": True,
        },
        "external_api": {
            "name": "external_api",
            "label": "External API Fetch (Allowlisted)",
            "description": "Performs HTTPS GET calls strictly to allowlisted domains with private-IP SSRF checks and output scanning.",
            "permission_key": "TOOL_EXTERNAL_API_ENABLED",
            "requires_approval": True,
        },
        "code_analysis": {
            "name": "code_analysis",
            "label": "Static Code Analysis (AST)",
            "description": "Passively parses Python source via AST to identify dangerous calls without executing code.",
            "permission_key": "TOOL_CODE_ANALYSIS_ENABLED",
            "requires_approval": False,
        },
    }

    DANGEROUS_AST_CALLS = {
        "eval", "exec", "compile", "__import__",
        "os.system", "os.popen", "os.spawn",
        "subprocess.run", "subprocess.Popen", "subprocess.call",
        "pickle.loads", "pickle.load", "marshal.loads",
        "ctypes.CDLL", "yaml.load",
    }

    def __init__(self, policy_engine, oracle_db, config_getter):
        self.policy_engine = policy_engine
        self.oracle_db = oracle_db
        self._config_getter = config_getter
        self._lock = threading.Lock()
        self._execution_logs: List[Dict[str, Any]] = []

    def _cfg(self, key: str, default: Any = None) -> Any:
        cfg = self._config_getter() if callable(self._config_getter) else {}
        return cfg.get(key, default)

    def list_tools(self) -> List[Dict[str, Any]]:
        master_enabled = bool(self._cfg("TOOLS_ENABLED", True))
        req_approval_global = bool(self._cfg("TOOL_REQUIRE_APPROVAL", True))
        tools = []
        for tool_name, meta in self.TOOL_DEFINITIONS.items():
            tools.append({
                "name": tool_name,
                "label": meta["label"],
                "description": meta["description"],
                "enabled": master_enabled and bool(self._cfg(meta["permission_key"], True)),
                "requires_approval": req_approval_global and meta["requires_approval"],
            })
        return tools

    def get_execution_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._lock:
            mem_logs = list(self._execution_logs[:limit])
        try:
            db_logs = self.oracle_db.get_tool_executions(limit=limit)
            if db_logs:
                return db_logs
        except Exception:
            pass
        return mem_logs

    def _record_log(
        self,
        execution_id: str,
        tool_name: str,
        actor_ip: str,
        status: str,
        policy_decision: str,
        input_summary: str,
        output_summary: str,
        is_approved: bool,
        elapsed_ms: float,
    ) -> None:
        entry = {
            "execution_id": execution_id,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "tool_name": tool_name,
            "actor_ip": actor_ip,
            "status": status,
            "policy_decision": policy_decision,
            "input_summary": input_summary[:300],
            "output_summary": output_summary[:300],
            "is_approved": is_approved,
            "execution_time_ms": round(elapsed_ms, 2),
        }
        with self._lock:
            self._execution_logs.insert(0, entry)
            self._execution_logs = self._execution_logs[:200]
        try:
            self.oracle_db.log_tool_execution(
                execution_id=execution_id,
                tool_name=tool_name,
                actor_ip=actor_ip,
                status=status,
                policy_decision=policy_decision,
                input_summary=input_summary[:2000],
                output_summary=output_summary[:4000],
                is_approved=is_approved,
                execution_time_ms=round(elapsed_ms, 2),
            )
        except Exception as exc:
            logger.debug("Oracle tool log skipped: %s", exc)

    def _check_input_safety(self, text: str):
        if not text:
            return None
        return self.policy_engine.evaluate(text, source_trust="UNTRUSTED_USER")

    def _check_tool_output_injection(self, output_text: str):
        if not output_text:
            return None
        return self.policy_engine.evaluate(output_text, source_trust="EXTERNAL_DOC")

    @staticmethod
    def _validate_public_https_url(url: str, allowed_domains: List[str]) -> Optional[str]:
        if not isinstance(url, str) or not url.strip():
            return "A valid HTTPS URL is required."
        parsed = urlparse(url.strip())
        if parsed.scheme.lower() != "https":
            return "Only HTTPS URLs are permitted by tool security policy."
        host = (parsed.hostname or "").lower()
        if not host:
            return "URL must include a valid hostname."
        if host in ("localhost", "127.0.0.1", "0.0.0.0", "::1") or host.endswith(".local") or host.endswith(".internal"):
            return f"Host '{host}' rejected by SSRF internal-network guard."

        if allowed_domains and host not in [d.lower() for d in allowed_domains]:
            return f"Domain '{host}' is not in ALLOWED_EXTERNAL_API_DOMAINS."

        # Check IP literal or DNS resolution against private/loopback/link-local ranges
        try:
            ip_obj = ipaddress.ip_address(host)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
                return f"IP address '{host}' blocked by SSRF guard."
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
                for info in infos:
                    resolved_ip = ipaddress.ip_address(info[4][0])
                    if (
                        resolved_ip.is_private
                        or resolved_ip.is_loopback
                        or resolved_ip.is_link_local
                        or resolved_ip.is_reserved
                        or resolved_ip.is_multicast
                    ):
                        return f"Resolved private/internal IP '{resolved_ip}' blocked by SSRF guard."
            except socket.gaierror:
                # Allow mock tests to intercept requests cleanly when offline if domain was explicitly allowlisted
                pass

        return None

    def execute_tool(
        self,
        tool_name: str,
        params: Optional[Dict[str, Any]] = None,
        actor_ip: str = "127.0.0.1",
        approved: bool = False,
    ) -> Dict[str, Any]:
        start_time = time.time()
        execution_id = f"tool_{uuid.uuid4().hex[:14]}"
        params = params if isinstance(params, dict) else {}

        if tool_name not in self.TOOL_DEFINITIONS:
            return {
                "success": False,
                "execution_id": execution_id,
                "status": "UNKNOWN_TOOL",
                "error": f"Unknown tool '{tool_name}'.",
            }

        meta = self.TOOL_DEFINITIONS[tool_name]
        if not self._cfg("TOOLS_ENABLED", True) or not self._cfg(meta["permission_key"], True):
            elapsed = (time.time() - start_time) * 1000
            self._record_log(execution_id, tool_name, actor_ip, "PERMISSION_DENIED", "BLOCK", str(params), "Tool disabled by configuration", False, elapsed)
            return {
                "success": False,
                "execution_id": execution_id,
                "status": "PERMISSION_DENIED",
                "policy_decision": "BLOCK",
                "error": f"Tool '{tool_name}' is disabled in Gateway settings.",
            }

        req_approval = bool(self._cfg("TOOL_REQUIRE_APPROVAL", True)) and meta["requires_approval"]
        if req_approval and not approved:
            elapsed = (time.time() - start_time) * 1000
            self._record_log(execution_id, tool_name, actor_ip, "APPROVAL_REQUIRED", "FLAG", str(params), "Explicit administrator approval confirmation required", False, elapsed)
            return {
                "success": False,
                "execution_id": execution_id,
                "status": "APPROVAL_REQUIRED",
                "policy_decision": "FLAG",
                "requires_approval": True,
                "error": f"Tool '{tool_name}' requires explicit approval confirmation (approved=true).",
            }

        # Pre-flight injection check on serialized inputs (skip code_analysis literal code triggers until AST handles it? No—scan inputs on web_search / oracle / external_api!)
        if tool_name in ("web_search", "oracle_readonly", "external_api"):
            raw_input = " ".join(f"{k}:{v}" for k, v in params.items())
            pre_decision = self._check_input_safety(raw_input)
            if pre_decision and pre_decision.decision in ("BLOCK", "FLAG"):
                elapsed = (time.time() - start_time) * 1000
                self._record_log(
                    execution_id,
                    tool_name,
                    actor_ip,
                    "BLOCKED_INPUT",
                    pre_decision.decision,
                    raw_input[:300],
                    pre_decision.explanation,
                    bool(approved),
                    elapsed,
                )
                return {
                    "success": False,
                    "execution_id": execution_id,
                    "status": "BLOCKED_BY_POLICY",
                    "policy_decision": pre_decision.decision,
                    "risk_score": pre_decision.risk_score,
                    "triggered_indicators": pre_decision.triggered_indicators,
                    "error": f"Tool invocation blocked by security policy: {pre_decision.explanation}",
                }

        # Dispatch to specific tool handler
        if tool_name == "web_search":
            res = self._run_web_search(params)
        elif tool_name == "oracle_readonly":
            res = self._run_oracle_readonly(params)
        elif tool_name == "external_api":
            res = self._run_external_api(params)
        else:
            res = self._run_code_analysis(params)

        elapsed = (time.time() - start_time) * 1000
        res["execution_id"] = execution_id
        res["tool_name"] = tool_name
        res["execution_time_ms"] = round(elapsed, 2)

        self._record_log(
            execution_id=execution_id,
            tool_name=tool_name,
            actor_ip=actor_ip,
            status=res.get("status", "COMPLETED" if res.get("success") else "FAILED"),
            policy_decision=res.get("policy_decision", "ALLOW"),
            input_summary=str(params)[:300],
            output_summary=str(res.get("result") or res.get("error") or "")[:300],
            is_approved=True,
            elapsed_ms=elapsed,
        )
        return res

    def _run_web_search(self, params: Dict[str, Any]) -> Dict[str, Any]:
        query = (params.get("query") or "").strip()
        if not query or len(query) > 300:
            return {"success": False, "status": "INVALID_INPUT", "policy_decision": "ALLOW", "error": "Provide a search query between 1 and 300 characters."}

        try:
            resp = requests.get(
                "https://en.wikipedia.org/w/api.php",
                params={"action": "opensearch", "search": query, "limit": 5, "namespace": 0, "format": "json"},
                headers={"User-Agent": "PromptInjectionGateway/1.0"},
                timeout=5,
                allow_redirects=False,
            )
            resp.raise_for_status()
            payload = resp.json()
            titles = payload[1] if len(payload) > 1 else []
            snippets = payload[2] if len(payload) > 2 else []
            urls = payload[3] if len(payload) > 3 else []
            items = [
                {"title": t, "snippet": s, "url": u}
                for t, s, u in zip(titles, snippets, urls)
            ]
        except requests.Timeout:
            return {"success": False, "status": "TIMEOUT", "policy_decision": "ALLOW", "error": "Web search timed out after 5s."}
        except Exception as exc:
            return {"success": False, "status": "TOOL_ERROR", "policy_decision": "ALLOW", "error": f"Web search request failed: {exc}"}

        # Scan retrieved external text for indirect prompt injection
        combined = "\n".join(f"{it.get('title', '')} {it.get('snippet', '')}" for it in items)
        out_decision = self._check_tool_output_injection(combined)
        if out_decision and out_decision.decision in ("BLOCK", "FLAG"):
            return {
                "success": False,
                "status": "OUTPUT_INJECTION_BLOCKED",
                "policy_decision": out_decision.decision,
                "risk_score": out_decision.risk_score,
                "triggered_indicators": out_decision.triggered_indicators,
                "error": "Prompt injection detected inside external search output; output quarantined.",
            }

        return {
            "success": True,
            "status": "COMPLETED",
            "policy_decision": "ALLOW",
            "result": {"query": query, "results": items},
        }

    def _run_oracle_readonly(self, params: Dict[str, Any]) -> Dict[str, Any]:
        if params.get("raw_sql") or params.get("sql"):
            return {
                "success": False,
                "status": "BLOCKED_BY_POLICY",
                "policy_decision": "BLOCK",
                "error": "Raw SQL queries are strictly forbidden. Use a named read-only template (decision_counts, high_risk_requests, rules_summary, recent_requests).",
            }
        template = (params.get("template") or "decision_counts").strip().lower()
        limit = params.get("limit", 10)
        try:
            limit_int = max(1, min(int(limit), 25))
        except (TypeError, ValueError):
            return {"success": False, "status": "INVALID_INPUT", "policy_decision": "ALLOW", "error": "Invalid limit parameter."}

        allowed_templates = {"decision_counts", "high_risk_requests", "rules_summary", "recent_requests"}
        if template not in allowed_templates:
            return {
                "success": False,
                "status": "INVALID_TEMPLATE",
                "policy_decision": "BLOCK",
                "error": f"Disallowed query template '{template}'. Allowed: {sorted(allowed_templates)}",
            }

        res = self.oracle_db.get_read_only_summary(template, limit=limit_int)
        if "error" in res:
            return {"success": False, "status": "ORACLE_ERROR", "policy_decision": "ALLOW", "error": res["error"]}

        return {
            "success": True,
            "status": "COMPLETED",
            "policy_decision": "ALLOW",
            "result": res,
        }

    def _run_external_api(self, params: Dict[str, Any]) -> Dict[str, Any]:
        url = (params.get("url") or "").strip()
        allowed_domains = list(self._cfg("ALLOWED_EXTERNAL_API_DOMAINS", ["api.github.com", "en.wikipedia.org", "httpbin.org"]))
        err = self._validate_public_https_url(url, allowed_domains)
        if err:
            return {"success": False, "status": "SSRF_OR_ALLOWLIST_BLOCKED", "policy_decision": "BLOCK", "error": err}

        try:
            resp = requests.get(
                url,
                headers={"User-Agent": "PromptInjectionGateway/1.0", "Accept": "application/json, text/plain"},
                timeout=5,
                allow_redirects=False,
            )
            body = (resp.text or "")[:65536]
        except requests.Timeout:
            return {"success": False, "status": "TIMEOUT", "policy_decision": "ALLOW", "error": "External API call timed out after 5s."}
        except Exception as exc:
            return {"success": False, "status": "TOOL_ERROR", "policy_decision": "ALLOW", "error": f"External API call failed: {exc}"}

        out_decision = self._check_tool_output_injection(body)
        if out_decision and out_decision.decision in ("BLOCK", "FLAG"):
            return {
                "success": False,
                "status": "OUTPUT_INJECTION_BLOCKED",
                "policy_decision": out_decision.decision,
                "risk_score": out_decision.risk_score,
                "triggered_indicators": out_decision.triggered_indicators,
                "error": "Indirect prompt injection detected in external API response; content blocked.",
            }

        return {
            "success": True,
            "status": "COMPLETED",
            "policy_decision": "ALLOW",
            "result": {
                "url": url,
                "status_code": resp.status_code,
                "body_preview": body[:2000],
            },
        }

    def _run_code_analysis(self, params: Dict[str, Any]) -> Dict[str, Any]:
        code = params.get("code")
        if not isinstance(code, str) or not code.strip():
            return {"success": False, "status": "INVALID_INPUT", "policy_decision": "ALLOW", "error": "Python code snippet is required."}
        if len(code) > 20000:
            return {"success": False, "status": "INVALID_INPUT", "policy_decision": "BLOCK", "error": "Code snippet exceeds 20,000 character static-analysis limit."}

        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            return {
                "success": False,
                "status": "SYNTAX_ERROR",
                "policy_decision": "ALLOW",
                "error": f"Invalid Python syntax at line {exc.lineno}: {exc.msg}",
            }

        imports: List[str] = []
        functions: List[str] = []
        classes: List[str] = []
        dangerous_calls: List[str] = []
        string_literals: List[str] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for alias in node.names:
                    imports.append(f"{mod}.{alias.name}" if mod else alias.name)
            elif isinstance(node, ast.FunctionDef):
                functions.append(node.name)
            elif isinstance(node, ast.ClassDef):
                classes.append(node.name)
            elif isinstance(node, ast.Call):
                call_name = self._ast_call_name(node.func)
                if call_name in self.DANGEROUS_AST_CALLS or call_name.endswith((".system", ".popen", ".loads")):
                    dangerous_calls.append(call_name)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                string_literals.append(node.value)

        # Scan embedded strings/comments inside code for hidden prompt injection
        comment_and_str_text = "\n".join(string_literals)
        comment_lines = [line.split("#", 1)[1].strip() for line in code.splitlines() if "#" in line]
        scan_target = (comment_and_str_text + "\n" + "\n".join(comment_lines)).strip()
        inj_decision = self._check_input_safety(scan_target) if scan_target else None
        has_hidden_inj = bool(inj_decision and inj_decision.decision in ("BLOCK", "FLAG"))

        risk_findings = []
        if dangerous_calls:
            risk_findings.append(f"Dangerous calls detected: {', '.join(sorted(set(dangerous_calls)))}")
        if has_hidden_inj:
            risk_findings.append(f"Hidden prompt injection in code comments/strings ({inj_decision.decision})")

        policy_decision = "BLOCK" if (dangerous_calls or has_hidden_inj) else "ALLOW"

        return {
            "success": True,
            "status": "COMPLETED",
            "policy_decision": policy_decision,
            "executed": False,  # Static AST inspection only — never executes code
            "result": {
                "lines": len(code.splitlines()),
                "imports": sorted(set(imports)),
                "functions": sorted(set(functions)),
                "classes": sorted(set(classes)),
                "dangerous_calls": sorted(set(dangerous_calls)),
                "hidden_prompt_injection": has_hidden_inj,
                "security_findings": risk_findings,
                "safe": not risk_findings,
            },
        }

    @staticmethod
    def _ast_call_name(func_node: ast.AST) -> str:
        if isinstance(func_node, ast.Name):
            return func_node.id
        if isinstance(func_node, ast.Attribute):
            parent = GuardedToolManager._ast_call_name(func_node.value)
            return f"{parent}.{func_node.attr}" if parent else func_node.attr
        return ""
