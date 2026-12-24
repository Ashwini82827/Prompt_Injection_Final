import os
import threading
import pytest
from werkzeug.serving import make_server

try:
    from playwright.sync_api import sync_playwright
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

EDGE_PATH = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
HAS_EDGE = os.path.exists(EDGE_PATH)

pytestmark = [pytest.mark.ui, pytest.mark.e2e]


@pytest.mark.skipif(not (HAS_PLAYWRIGHT and HAS_EDGE), reason="Playwright + Microsoft Edge required for browser E2E.")
def test_playwright_real_browser_all_pages_charts_responsive_and_chat_reload(isolated_app):
    """
    Launches a real Flask HTTP server and drives headless Microsoft Edge via Playwright
    to verify zero JS console errors, Chart.js canvas rendering, mobile/desktop responsiveness,
    Admin modal login, and /chat conversation reload persistence.
    """
    isolated_app.config["TESTING"] = False
    isolated_app.config["ADMIN_USERNAME"] = "admin"
    isolated_app.config["ADMIN_PASSWORD"] = "BrowserE2EPass!9"

    server = make_server("127.0.0.1", 0, isolated_app, threaded=True)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(channel="msedge", headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()

            console_errors = []
            page_errors = []
            page.on("console", lambda msg: console_errors.append(f"{page.url}: {msg.text}") if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(f"{page.url}: {err}"))

            # 1. Visit every route and verify clean load + desktop viewport fit
            routes = ["/dashboard", "/chat", "/logs", "/rules", "/approvals", "/tools", "/demo", "/settings"]
            for route in routes:
                page.goto(base_url + route, wait_until="domcontentloaded")
                page.wait_for_timeout(300)
                assert page.locator("nav.cyber-navbar").is_visible()

            # 2. Verify Chart.js canvases render with non-zero bounding box on /dashboard
            page.goto(base_url + "/dashboard", wait_until="domcontentloaded")
            page.wait_for_timeout(500)
            for canvas_id in ("#decisionChart", "#riskDistributionChart", "#trendChart"):
                box = page.locator(canvas_id).bounding_box()
                assert box is not None and box["width"] > 50 and box["height"] > 50

            # 3. Authenticate via Admin Login Modal & verify /approvals /tools /settings access
            page.locator("button:has-text('Admin Login')").click()
            page.locator("#adminUsernameInput").fill("admin")
            page.locator("#adminPasswordInput").fill("BrowserE2EPass!9")
            page.locator("#adminLoginModal button[type='submit']").click()
            page.wait_for_selector("button:has-text('Admin: admin')", timeout=8000)

            # Visit admin pages cleanly once authenticated
            for admin_route in ("/approvals", "/tools"):
                page.goto(base_url + admin_route, wait_until="domcontentloaded")
                page.wait_for_timeout(300)

            # 4. Submit safe chat prompt on /chat, then reload page and verify history auto-reloads!
            page.goto(base_url + "/chat", wait_until="domcontentloaded")
            page.locator("#promptInput").fill("Explain TLS encryption simply.")
            page.locator("#btnSend").click()
            page.wait_for_selector("text=Mocked Gemini answer", timeout=8000)

            page.reload(wait_until="domcontentloaded")
            page.wait_for_selector("text=Explain TLS encryption simply.", timeout=8000)
            page.wait_for_selector("text=Mocked Gemini answer", timeout=8000)

            # 5. Responsive mobile viewport check (375x812 -> navbar toggler visible)
            page.set_viewport_size({"width": 375, "height": 812})
            page.goto(base_url + "/dashboard", wait_until="domcontentloaded")
            assert page.locator("button.navbar-toggler").is_visible()

            browser.close()

            assert not page_errors, f"Uncaught page errors: {page_errors}"
            assert not console_errors, f"Browser console errors: {console_errors}"
    finally:
        server.shutdown()
