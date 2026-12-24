from flask import Blueprint, render_template, current_app

web_bp = Blueprint("web", __name__)

@web_bp.route("/")
@web_bp.route("/dashboard")
def dashboard_view():
    """Renders main cybersecurity operations dashboard."""
    return render_template(
        "dashboard.html",
        active_page="dashboard",
        config=current_app.config
    )

@web_bp.route("/chat")
def chat_view():
    """Renders AI Chat and side-by-side prompt security inspector."""
    return render_template(
        "chat.html",
        active_page="chat",
        config=current_app.config
    )

@web_bp.route("/logs")
def logs_view():
    """Renders security audit logs viewer with filters and detail inspection."""
    return render_template(
        "logs.html",
        active_page="logs",
        config=current_app.config
    )

@web_bp.route("/rules")
def rules_view():
    """Renders detection rules management page."""
    return render_template(
        "rules.html",
        active_page="rules",
        config=current_app.config
    )

@web_bp.route("/approvals")
def approvals_view():
    """Renders administrator review queue & history for flagged requests."""
    return render_template(
        "approvals.html",
        active_page="approvals",
        config=current_app.config
    )

@web_bp.route("/tools")
def tools_view():
    """Renders guarded AI tools workbench & execution logs."""
    return render_template(
        "tools.html",
        active_page="tools",
        config=current_app.config
    )

@web_bp.route("/settings")
def settings_view():
    """Renders configuration, SMTP notifications, and connection tests page."""
    from config import Config
    safe_config = Config.get_safe_config(current_app.config)
    return render_template(
        "settings.html",
        active_page="settings",
        config=current_app.config,
        safe_config=safe_config
    )

@web_bp.route("/demo")
def demo_view():
    """Renders interactive test playground with preloaded injection scenarios."""
    return render_template(
        "demo.html",
        active_page="demo",
        config=current_app.config
    )
