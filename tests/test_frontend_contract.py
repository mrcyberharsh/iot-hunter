import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
import webapp

pytestmark = pytest.mark.integration
FRONTEND_HTML = Path(__file__).parents[1] / "frontend" / "index.html"


class DashboardParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.scripts = []
        self._inside_script = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "id" in attributes:
            self.ids.append(attributes["id"])
        if tag == "script":
            self._inside_script = True

    def handle_endtag(self, tag):
        if tag == "script":
            self._inside_script = False

    def handle_data(self, data):
        if self._inside_script:
            self.scripts.append(data)


@pytest.fixture
def dashboard():
    parser = DashboardParser()
    parser.feed(FRONTEND_HTML.read_text(encoding="utf-8"))
    return parser, "\n".join(parser.scripts)


def test_frontend_api_operations_match_fastapi_openapi(dashboard):
    _, script = dashboard
    operations = [
        ("post", "/api/auth/token", "fetch('/api/auth/token'"),
        ("get", "/api/devices", "api('/api/devices')"),
        ("post", "/api/scan", "api('/api/scan', {method:'POST'"),
        (
            "get",
            "/api/scan/{scan_id}/status",
            "api('/api/scan/' + encodeURIComponent(currentJob) + '/status')",
        ),
        ("post", "/api/alerts/config", "api('/api/alerts/config', {"),
        ("get", "/api/alerts/config", "api('/api/alerts/config')"),
        ("get", "/api/alerts", "api('/api/alerts?limit=50')"),
        ("post", "/api/alerts/test", "api('/api/alerts/test'"),
        ("get", "/api/scans", "api('/api/scans?'"),
        ("get", "/api/scans/trends", "api('/api/scans/trends?days=7')"),
        ("get", "/api/settings", "api('/api/settings')"),
        ("put", "/api/settings", "api('/api/settings',"),
        ("get", "/api/team/users", "api('/api/team/users')"),
        ("post", "/api/team/users", "api('/api/team/users',"),
        ("get", "/api/api-keys", "api('/api/api-keys')"),
        ("post", "/api/api-keys", "api('/api/api-keys',"),
        ("get", "/api/audit-log", "api('/api/audit-log?limit=100')"),
        ("get", "/api/schedule", "api('/api/schedule')"),
        ("post", "/api/schedule", "api('/api/schedule', {method:'POST'"),
        (
            "delete",
            "/api/schedule/{schedule_id}",
            "api('/api/schedule/' + encodeURIComponent(b.dataset.id), {method:'DELETE'})",
        ),
    ]
    openapi = webapp.app.openapi()["paths"]

    for method, path, source_marker in operations:
        assert source_marker in script
        assert method in openapi[path]


def test_frontend_dom_and_request_fields_match_backend_models(dashboard):
    parser, script = dashboard
    ids = set(parser.ids)
    referenced_ids = set(re.findall(r"\$\('([A-Za-z][\w-]*)'\)", script))

    assert len(parser.ids) == len(ids), "Dashboard element IDs must remain unique."
    assert referenced_ids <= ids
    assert "JSON.stringify({subnet, ports, timeout:defaultScanTimeout, authorized:true})" in script
    assert {"subnet", "ports", "timeout", "authorized"} <= set(
        webapp.ScanRequest.model_fields
    )
    assert "JSON.stringify({cron_expr, subnet, ports})" in script
    assert {"cron_expr", "subnet", "ports"} <= set(webapp.ScheduleRequest.model_fields)
    assert "telegram_bot_token: token, telegram_chat_id: chat" in script
    assert {"telegram_enabled", "telegram_bot_token", "telegram_chat_id"} <= set(
        webapp.AlertConfig.model_fields
    )


def test_frontend_represents_partial_scans_schedule_history_and_telegram(dashboard):
    _, script = dashboard

    assert "'partial'" in script
    assert "s.completed_subnets" in script
    assert "s.total_subnets" in script
    assert "x.last_status" in script
    assert "x.last_run_at" in script
    assert "x.last_error" in script
    assert 'id="alertsPage"' in FRONTEND_HTML.read_text(encoding="utf-8")
    assert "Encrypted Telegram delivery configuration" in FRONTEND_HTML.read_text(
        encoding="utf-8"
    )


def test_redesigned_dashboard_preserves_tools_and_labels_unavailable_history(dashboard):
    parser, script = dashboard
    html = FRONTEND_HTML.read_text(encoding="utf-8")
    ids = set(parser.ids)

    assert {
        "dashboardPage",
        "legacyPage",
        "recentAssetsBody",
        "globalSearch",
        "scanBtn",
        "devices",
        "exportCsv",
        "exportJson",
        "topologyCanvas",
        "riskBars",
        "scheduleAdd",
    } <= ids
    assert 'id="historyPage"' in html
    assert 'id="apiKeysPage"' in html
    assert 'id="teamPage"' in html
    assert 'id="auditPage"' in html
    assert 'id="settingsPage"' in html
    assert "function loadHistory()" in script
    assert "function loadAlerts()" in script
    assert "Critical CVE references" not in html
    assert "function renderDashboard(state = 'ready')" in script
    assert "const onlineCount = devices.filter(d => d.online).length" in script
    assert "devices.filter(d => riskLevel(d) === 'High')" in script
    assert "＋ Run Authorized Scan" in html
    assert "Add / Scan Devices" not in html
    assert "System Performance" in html
    assert "All Devices" in html
    assert "temperature" not in html.lower()
    assert "power consumption" not in html.lower()


def test_about_page_uses_project_logo_and_documents_verified_project_details():
    html = FRONTEND_HTML.read_text(encoding="utf-8")

    assert '<img src="/assets/logo.png" alt="IoT Hunter shield logo">' in html
    assert 'href="/docs">API documentation</a>' in html
    assert "Web API v4.0.0" in html
    assert "CLI v3.1" in html
    assert "Python 3.11+" in html
    assert "Safe and authorized use" in html
    assert "Firmware analysis safeguards" in html
    assert "optional encrypted credentials" in html
    assert "dual-licensed under AGPL-3.0 and a commercial license" in html


def test_coming_soon_pages_are_hidden_until_selected_and_profile_is_local_only(dashboard):
    _, script = dashboard
    html = FRONTEND_HTML.read_text(encoding="utf-8")

    assert 'id="comingPage" class="app-page coming-page"' in html
    assert ".coming-page.active { display: grid; }" in html
    assert 'id="profilePage" class="app-page"' in html
    assert 'data-page="profile"' in html
    assert 'id="profileButton"' in html
    assert "function renderProfile()" in script
    assert "Authenticated in this browser" in script
    assert "Secret and token values are never displayed here" in html
