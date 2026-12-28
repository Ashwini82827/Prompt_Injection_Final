import os
import shutil
import subprocess
import pytest
from config import BASE_DIR

pytestmark = pytest.mark.ui


def test_all_web_pages_navigation_responsive_and_404(isolated_client):
    routes = ["/", "/dashboard", "/chat", "/logs", "/rules", "/approvals", "/tools", "/demo", "/settings"]
    nav_targets = ["/dashboard", "/chat", "/logs", "/approvals", "/tools", "/demo", "/settings"]

    for route in routes:
        res = isolated_client.get(route)
        assert res.status_code == 200, f"Route {route} returned {res.status_code}"
        html = res.get_data(as_text=True)
        assert '<html lang="en">' in html
        assert 'name="viewport"' in html
        assert 'name="csrf-token"' in html
        assert "navbar-expand-lg" in html
        assert "gatewayToast" in html
        assert "adminLoginModal" in html
        for nav in nav_targets:
            assert nav in html

    # Custom 404 handler
    r_404 = isolated_client.get("/nonexistent-page-xyz")
    assert r_404.status_code == 404
    assert "404 - Page Not Found" in r_404.get_data(as_text=True)


def test_all_buttons_forms_modals_tables_and_charts_present(isolated_client):
    # Dashboard (operational metrics only; no duplicate detection rules management)
    dash = isolated_client.get("/dashboard").get_data(as_text=True)
    for token in (
        "refreshDashboardStats()",
        "decisionChart",
        "riskDistributionChart",
        "trendChart",
        "recentRequestsBody",
        "View Full Logs",
        "kpiTotal",
        "kpiAllow",
        "kpiSanitize",
        "kpiFlag",
        "kpiBlock",
        "dashGatewayStatus",
        "dashOracleStatus",
        "dashGeminiStatus",
        "Test Playground",
    ):
        assert token in dash
    assert "rulesTableBody" not in dash
    assert "Detection Rules" not in dash

    # Chat (Dual-Panel Real-Time Execution Tracker + Verification; no Detection Rules widget)
    chat = isolated_client.get("/chat").get_data(as_text=True)
    for token in (
        "chatForm",
        "promptInput",
        "btnSend",
        "btnAnalyzePrompt",
        "btnUploadFile",
        "fileUploadInput",
        "clearChat()",
        "testPromptsModal",
        "telemetryRiskMeter",
        "executionTrackerPanel",
        "liveExecutionTimeline",
        "securityVerificationPanel",
        "leftPanelReqId",
        "rightPanelReqId",
        "previousTracesSelect",
        "verL1MatchesList",
        "verL3ModelStatus",
        "verDecisionReason",
    ):
        assert token in chat
    assert "rulesTableBody" not in chat

    # Logs
    logs = isolated_client.get("/logs").get_data(as_text=True)
    for token in (
        "logSearchInput",
        "policyFilter",
        "riskFilter",
        "logsTableBody",
        "logDetailModal",
        "confirmClearLogs()",
        "/api/export/logs/csv",
        "/api/export/logs/json",
    ):
        assert token in logs

    # Rules
    rules = isolated_client.get("/rules").get_data(as_text=True)
    for token in ("loadRules()", "rulesTableBody", "rulesCountBadge"):
        assert token in rules

    # Demo (Real SSE Execution Tracker + 10-Category Prompt Testing + Analytics + Export)
    demo = isolated_client.get("/demo").get_data(as_text=True)
    for token in (
        "wfPipelineSvg",
        "wfAbovePanel",
        "wfBelowPanel",
        "wfOutputGuardGate",
        "stepOutputGuard",
        "Stage 1 / 9",
        "verifyPromptInput",
        "runVerifyOnly()",
        "testCasesList",
        "btnRunTest",
        "btnRunSuite",
        "btnClearTest",
        "runSelectedTest()",
        "runCompleteSuite()",
        "demoLiveTimeline",
        "demoLeftPanel",
        "demoRightPanel",
        "suiteAnalyticsPanel",
        "testHistoryTableBody",
        "/api/prompt-tests/export/csv",
        "/api/prompt-tests/export/json",
        "resDecision",
        "resEvaluation",
    ):
        assert token in demo
    assert "rulesTableBody" not in demo

    # Settings
    settings = isolated_client.get("/settings").get_data(as_text=True)
    for token in ("testOracleConnection()", "testGeminiConnection()", "saveGatewaySettings()", "testSmtpConnection()", "autoApproveCheck", "privacyLogCheck"):
        assert token in settings

    # Approvals & Tools pages
    approvals = isolated_client.get("/approvals").get_data(as_text=True)
    for token in ("loadApprovals()", "approvalsTableBody", "approvalStatusFilter"):
        assert token in approvals

    tools = isolated_client.get("/tools").get_data(as_text=True)
    for token in ("runSelectedTool()", "toolSelect", "toolLogsBody", "registeredToolsBody"):
        assert token in tools


def test_static_js_css_served_no_hardcoded_api_keys_and_valid_js_syntax(isolated_client):
    assets = [
        "/static/css/style.css",
        "/static/js/chat.js",
        "/static/js/dashboard.js",
        "/static/js/demo.js",
        "/static/js/logs.js",
    ]
    for a in assets:
        r = isolated_client.get(a)
        assert r.status_code == 200
        # Ensure zero hardcoded demo API keys remain in client JS
        assert "gw_sec_key_demo_2026" not in r.get_data(as_text=True)

    node_bin = shutil.which("node")
    if node_bin:
        for rel in ("chat.js", "dashboard.js", "demo.js", "logs.js"):
            js_path = os.path.join(BASE_DIR, "static", "js", rel)
            proc = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True)
            assert proc.returncode == 0, f"JS syntax error in {rel}: {proc.stderr}"
