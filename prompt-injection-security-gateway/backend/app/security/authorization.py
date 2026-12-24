from typing import Set

ROLE_ADMIN = "ADMIN"
ROLE_ANALYST = "ANALYST"
ROLE_VIEWER = "VIEWER"

VALID_ROLES: Set[str] = {ROLE_ADMIN, ROLE_ANALYST, ROLE_VIEWER}

# Explicit RBAC permission check helpers (always enforced server-side!)
def can_manage_applications(role: str) -> bool:
    return role.upper() == ROLE_ADMIN


def can_manage_settings(role: str) -> bool:
    return role.upper() == ROLE_ADMIN


def can_manage_users(role: str) -> bool:
    return role.upper() == ROLE_ADMIN


def can_approve_or_reject(role: str) -> bool:
    return role.upper() in {ROLE_ADMIN, ROLE_ANALYST}


def can_analyze_and_scan(role: str) -> bool:
    return role.upper() in {ROLE_ADMIN, ROLE_ANALYST}


def can_view_raw_content(role: str) -> bool:
    return role.upper() in {ROLE_ADMIN, ROLE_ANALYST}


def can_submit_feedback(role: str) -> bool:
    return role.upper() in {ROLE_ADMIN, ROLE_ANALYST}


def can_read_dashboard(role: str) -> bool:
    return role.upper() in VALID_ROLES
