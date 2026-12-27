"""
Secret-Free Backup & Recovery Tool for Prompt Injection Security Gateway.

Exports sanitized non-secret configuration, detection rules, and security logs to JSON,
and safely restores permitted rules and settings back into OracleDatabaseManager (or test store).
Never reads or writes API keys, database passwords, admin passwords, or SMTP secrets.
"""

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List

SENSITIVE_CONFIG_KEYS = {
    "GEMINI_API_KEY",
    "ORACLE_PASSWORD",
    "ADMIN_PASSWORD",
    "ADMIN_API_KEY",
    "GATEWAY_API_KEY",
    "SECRET_KEY",
    "SMTP_PASSWORD",
}

SENSITIVE_PATTERN_RE_PREFIXES = ("AIza", "AQ.", "sk-", "-----BEGIN")


def _redact_secret_like(value: Any) -> Any:
    if isinstance(value, str):
        stripped = value.strip()
        if any(stripped.startswith(p) for p in SENSITIVE_PATTERN_RE_PREFIXES):
            return "[REDACTED_IN_BACKUP]"
        return value
    if isinstance(value, dict):
        return {
            k: ("[REDACTED_IN_BACKUP]" if str(k).upper() in SENSITIVE_CONFIG_KEYS else _redact_secret_like(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_secret_like(v) for v in value]
    return value


def create_sanitized_backup(oracle_db, output_path: str, max_logs: int = 500) -> Dict[str, Any]:
    """Export secret-free APPLICATION_CONFIG, DETECTION_RULES, and SECURITY_REQUESTS to JSON."""
    raw_cfg = oracle_db.get_all_config() if hasattr(oracle_db, "get_all_config") else {}
    safe_cfg = {
        k: v
        for k, v in (raw_cfg or {}).items()
        if str(k).upper() not in SENSITIVE_CONFIG_KEYS
    }
    safe_cfg = _redact_secret_like(safe_cfg)

    rules = oracle_db.get_detection_rules() if hasattr(oracle_db, "get_detection_rules") else []
    logs_res = oracle_db.get_security_logs(page=1, per_page=max_logs) if hasattr(oracle_db, "get_security_logs") else {"logs": []}

    payload = {
        "backup_version": "1.0",
        "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "project": "Prompt Injection Security Gateway for AI Applications",
        "secrets_excluded": sorted(SENSITIVE_CONFIG_KEYS),
        "application_config": safe_cfg,
        "detection_rules": [
            {
                "id": r.get("id"),
                "name": r.get("name"),
                "description": r.get("description"),
                "category": r.get("category"),
                "severity": r.get("severity"),
                "weight": r.get("weight"),
                "is_enabled": bool(r.get("is_enabled", True)),
            }
            for r in (rules or [])
        ],
        "security_logs_snapshot": _redact_secret_like(logs_res.get("logs") or []),
    }

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)

    return {
        "success": True,
        "output_path": output_path,
        "config_keys": len(safe_cfg),
        "rules_count": len(payload["detection_rules"]),
        "logs_count": len(payload["security_logs_snapshot"]),
    }


def restore_from_backup(oracle_db, backup_path: str) -> Dict[str, Any]:
    """Restore permitted non-secret configuration and detection-rule toggle/weight states."""
    with open(backup_path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)

    restored_config = 0
    for k, v in (payload.get("application_config") or {}).items():
        if str(k).upper() in SENSITIVE_CONFIG_KEYS or str(v) == "[REDACTED_IN_BACKUP]":
            continue
        if oracle_db.update_config(str(k), str(v)):
            restored_config += 1

    restored_rules = 0
    for rule in payload.get("detection_rules") or []:
        rid = rule.get("id")
        if not rid:
            continue
        if hasattr(oracle_db, "update_detection_rule"):
            if oracle_db.update_detection_rule(
                rid,
                severity=rule.get("severity"),
                weight=rule.get("weight"),
                description=rule.get("description"),
                is_enabled=bool(rule.get("is_enabled", True)),
            ):
                restored_rules += 1
        elif oracle_db.toggle_rule_status(rid, bool(rule.get("is_enabled", True))):
            restored_rules += 1

    return {
        "success": True,
        "restored_config_keys": restored_config,
        "restored_rules": restored_rules,
    }


if __name__ == "__main__":
    import argparse
    import sys

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from config import Config
    from core.oracle_db import OracleDatabaseManager

    parser = argparse.ArgumentParser(description="Secret-free backup & recovery utility")
    parser.add_argument("action", choices=["backup", "restore"])
    parser.add_argument("path", help="JSON backup file path")
    args = parser.parse_args()

    mgr = OracleDatabaseManager(
        user=Config.ORACLE_USER,
        password=Config.ORACLE_PASSWORD,
        host=Config.ORACLE_HOST,
        port=Config.ORACLE_PORT,
        service_name=Config.ORACLE_SERVICE_NAME,
        dsn=Config.get_oracle_dsn(),
    )
    if args.action == "backup":
        print(json.dumps(create_sanitized_backup(mgr, args.path), indent=2))
    else:
        print(json.dumps(restore_from_backup(mgr, args.path), indent=2))
