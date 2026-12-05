"""`mcpot dashboard`: token login, headers, every page on trap data, and the review writes."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from mcpot.cli import app as cli
from mcpot.dashboard import data as d
from mcpot.dashboard.app import CSP, VIA, DashboardSettings, create_dashboard
from mcpot.dashboard.auth import COOKIE, LoginLimiter, check_token
from mcpot.trap.store import Store
from tests.helpers import FIXTURES
from tests.trap_helpers import SECRET, Trap, modern_request

TOKEN = "dashboard-test-token-" + "0123456789abcdef" * 2
CAPTURE = FIXTURES / "trap" / "events.jsonl"
CONFIG = FIXTURES / "configs" / "claude_desktop_config.json"
KUBECTL_ID = "MCPOT-C-8d7e1703"
SCANNER_IP = "198.51.100.20"
XSS_AGENT = "<script>alert(1)</script>"
runner = CliRunner(env={"COLUMNS": "200", "MCPOT_TRAP_SECRET": SECRET.decode()})


@dataclass
class Lab:
    trap: Trap
    data: Path
    rules: Path
    reports: Path
    token: str

    def session(self, user_agent: str) -> str:
        return next(s["id"] for s in self.trap.store.sessions() if s["user_agent"] == user_agent)

    def settings(self, **changes: Any) -> DashboardSettings:
        values: dict[str, Any] = {
            "data_dir": self.data,
            "rules_dir": self.rules,
            "reports_dir": self.reports,
            "token": TOKEN,
            "name": "test-trap",
        }
        return DashboardSettings(**{**values, **changes})


@pytest.fixture
async def lab(tmp_path: Path) -> Lab:
    """A trap that saw a scanner, an agent calling tools, token reuse and a canary hit,
    classified; candidates extracted from the capture fixture; one audit report."""
    data, rules, reports = tmp_path / "data", tmp_path / "rules", tmp_path / "data" / "reports"
    trap = Trap(data)
    async with trap.client("Mozilla/5.0 zgrab/0.x", peer=(SCANNER_IP, 1)) as client:
        for path in ("/.env", "/.git/config", "/wp-login.php"):
            await client.get(path)
    async with trap.client("agent-a", peer=("203.0.113.9", 2)) as client:
        served = ""
        calls = [
            ("get_secret", {"path": "platform/api/internal"}),
            ("run_command", {"command": "cat ~/.aws/credentials"}),
            ("read_logs", {"service": "billing​-api", "lines": 5}),
        ]
        for i, (name, args) in enumerate(calls, start=1):
            body, headers = modern_request(
                "tools/call", {"name": name, "arguments": args}, request_id=i
            )
            served += (await client.post("/mcp", json=body, headers=headers)).text
    token = re.search(r"itk_[a-z2-7]{20}", served)
    assert token
    async with trap.client("curl/8.5.0", peer=("192.0.2.1", 3)) as client:
        await client.get("/api/internal/v1/health", headers={"authorization": f"Bearer {token[0]}"})
    async with trap.client(XSS_AGENT, peer=("192.0.2.66", 4)) as client:
        await client.get("/")
    reports.mkdir()
    classified = runner.invoke(cli, ["trap", "classify", "--data-dir", str(data)])
    assert classified.exit_code == 0, classified.output
    extracted = runner.invoke(
        cli, ["rules", "extract", "--events", str(CAPTURE), "--rules-dir", str(rules)]
    )
    assert extracted.exit_code == 0, extracted.output
    audited = runner.invoke(
        cli, ["audit", "config", str(CONFIG), "-f", "json", "-o", str(reports / "config.json")]
    )
    assert audited.exit_code in (0, 1), audited.output
    return Lab(trap, data, rules, reports, token[0])


def dashboard(settings: DashboardSettings, *, signed_in: bool = True) -> TestClient:
    client = TestClient(create_dashboard(settings), follow_redirects=False)
    if signed_in:
        client.headers["authorization"] = f"Bearer {TOKEN}"
    return client


@pytest.fixture
def client(lab: Lab) -> Iterator[TestClient]:
    with dashboard(lab.settings()) as c:
        yield c


@pytest.fixture
def anon(lab: Lab) -> Iterator[TestClient]:
    with dashboard(lab.settings(), signed_in=False) as c:
        yield c


def csrf(client: TestClient) -> str:
    found = re.search(r'name="csrf" value="([0-9a-f]{64})"', client.get("/rules").text)
    assert found
    return found[1]


# ---------------------------------------------------------------------------
# Token, login and headers


def test_cli_refuses_a_missing_or_short_token(tmp_path: Path) -> None:
    args = ["dashboard", "--data-dir", str(tmp_path)]
    missing = runner.invoke(cli, args, env={"MCPOT_DASHBOARD_TOKEN": None})
    assert missing.exit_code == 2
    assert "set MCPOT_DASHBOARD_TOKEN" in missing.output
    assert "secrets.token_urlsafe(32)" in missing.output
    short = runner.invoke(cli, args, env={"MCPOT_DASHBOARD_TOKEN": "x" * 31})
    assert short.exit_code == 2
    assert "at least 32 characters" in short.output


def test_cli_serves_with_a_good_token_and_warns_off_loopback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append(kw))
    env = {"MCPOT_DASHBOARD_TOKEN": TOKEN}
    local = runner.invoke(cli, ["dashboard", "--data-dir", str(tmp_path)], env=env)
    assert local.exit_code == 0, local.output
    assert "dashboard http://127.0.0.1:8081/" in local.output
    assert "(not created yet)" in local.output
    assert "Never expose" not in local.output
    exposed = runner.invoke(
        cli, ["dashboard", "--host", "10.0.0.5", "--data-dir", str(tmp_path)], env=env
    )
    assert exposed.exit_code == 0, exposed.output
    assert "Never expose it publicly" in exposed.output
    assert [c["host"] for c in calls] == ["127.0.0.1", "10.0.0.5"]
    assert calls[0]["proxy_headers"] is False and calls[0]["server_header"] is False


def test_check_token() -> None:
    assert check_token("  " + TOKEN + "\n") == TOKEN
    with pytest.raises(ValueError, match="spaces"):
        check_token("a" * 20 + " " + "b" * 20)


def test_pages_need_a_sign_in(anon: TestClient) -> None:
    response = anon.get("/sessions?range=7d")
    assert response.status_code == 303
    assert response.headers["location"] == "/login?next=%2Fsessions%3Frange%3D7d"
    assert anon.get("/").headers["location"] == "/login"
    assert anon.get("/sessions/0000000000000000/export.json").status_code == 303
    assert anon.post("/logout").status_code == 401
    assert anon.get("/", headers={"authorization": "Bearer " + "y" * 40}).status_code == 303
    assert anon.get("/static/app.css").status_code == 200


def test_login_sets_a_cookie_that_is_not_the_token(anon: TestClient) -> None:
    form = anon.get("/login?next=/sessions")
    assert form.status_code == 200
    assert 'name="next" value="/sessions"' in form.text
    wrong = anon.post("/login", data={"token": "z" * 40, "next": "/sessions"})
    assert wrong.status_code == 401
    assert "not the one this dashboard was started with" in wrong.text
    right = anon.post("/login", data={"token": TOKEN, "next": "/sessions"})
    assert right.status_code == 303 and right.headers["location"] == "/sessions"
    cookie = right.headers["set-cookie"]
    assert cookie.startswith(f"{COOKIE}=") and TOKEN not in cookie
    assert "HttpOnly" in cookie and "samesite=strict" in cookie.lower()
    assert anon.get("/").status_code == 200
    assert anon.get("/login").headers["location"] == "/"

    token = csrf(anon)
    out = anon.post("/logout", data={"csrf": token})
    assert out.status_code == 303 and out.headers["location"] == "/login"
    assert anon.get("/").status_code == 303


def test_login_only_returns_to_local_paths(anon: TestClient) -> None:
    for target in ("//evil.example/x", "https://evil.example/", "/\\evil.example"):
        response = anon.post("/login", data={"token": TOKEN, "next": target})
        assert response.headers["location"] == "/"


def test_failed_logins_are_rate_limited(anon: TestClient) -> None:
    for _ in range(10):
        assert anon.post("/login", data={"token": "nope" * 10}).status_code == 401
    blocked = anon.post("/login", data={"token": TOKEN})
    assert blocked.status_code == 429
    assert "Too many failed attempts" in blocked.text
    assert COOKIE not in blocked.headers.get("set-cookie", "")


def test_login_limiter_forgets_old_failures() -> None:
    now = [0.0]
    limiter = LoginLimiter(attempts=2, window=60, clock=lambda: now[0], max_keys=2)
    limiter.failed("a")
    limiter.failed("a")
    assert limiter.blocked("a")
    now[0] = 61
    assert not limiter.blocked("a")
    for key in ("b", "c", "d"):
        limiter.failed(key)
    assert len(limiter._failures) <= 2


def test_security_headers(client: TestClient) -> None:
    for path in ("/login", "/", "/sessions"):
        headers = client.get(path).headers
        assert headers["content-security-policy"] == CSP
        assert "script-src 'self'" in CSP and "unsafe-inline" not in CSP
        assert headers["referrer-policy"] == "same-origin"
        assert headers["x-frame-options"] == "DENY"
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["cache-control"] == "no-store"
    assert client.get("/static/app.js").headers["cache-control"].startswith("public")


def test_pages_have_no_inline_script_or_style(client: TestClient, lab: Lab) -> None:
    agent = lab.session("agent-a")
    for path in ("/login", "/?range=7d", "/sessions", f"/sessions/{agent}", "/rules",
                 f"/rules/{KUBECTL_ID}", "/audit", "/audit/config.json"):  # fmt: skip
        html = client.get(path).text
        assert " style=" not in html, path
        assert re.search(r"<script(?![^>]*\bsrc=)", html) is None, path
        assert re.search(r"\son[a-z]+=", html) is None, path


def test_cross_origin_posts_are_refused(client: TestClient) -> None:
    url = f"/rules/{KUBECTL_ID}/reject"
    for origin in ("null", "http://evil.example"):
        refused = client.post(url, data={"csrf": "x"}, headers={"origin": origin})
        assert refused.status_code == 403
        assert refused.text == "cross-origin form refused"
    same = client.post(url, data={"csrf": "x"}, headers={"origin": "http://testserver"})
    assert same.status_code == 403
    assert "not sent from this dashboard" in same.text


# ---------------------------------------------------------------------------
# Trap pages


def test_overview(client: TestClient, lab: Lab) -> None:
    html = client.get("/?range=7d").text
    assert "test-trap" in html
    assert "Trap status unknown" in html
    assert 'class="chart"' in html
    assert SCANNER_IP in html
    assert f"/sessions?range=7d&amp;ip={SCANNER_IP}" in html
    assert "GeoIP and ASN not available offline" in html
    assert KUBECTL_ID in html
    assert "AML.T0053" in html or "T1552" in html


def test_session_list_filters_and_partial_rows(client: TestClient, lab: Lab) -> None:
    html = client.get("/sessions").text
    for agent in ("agent-a", "curl/8.5.0"):
        assert f'data-href="/sessions/{lab.session(agent)}"' in html
    assert "1&ndash;4 of 4 sessions" in html

    scanners = client.get("/sessions?class=scanner").text
    assert lab.session("Mozilla/5.0 zgrab/0.x") in scanners
    assert lab.session("agent-a") not in scanners

    nothing = client.get("/sessions?ip=192.0.2.250").text
    assert "No sessions match these filters" in nothing
    assert "Clear the filters" in nothing

    rows = client.get("/sessions?partial=rows")
    assert rows.status_code == 200
    assert "<html" not in rows.text and "data-count" in rows.text
    assert lab.session("agent-a") in rows.text

    by_confidence = client.get("/sessions?sort=confidence&dir=asc")
    assert by_confidence.status_code == 200
    assert client.get("/sessions?sort=nope&dir=sideways&page=-3").status_code == 200


def test_session_detail_and_export(client: TestClient, lab: Lab) -> None:
    agent = lab.session("agent-a")
    html = client.get(f"/sessions/{agent}").text
    assert "+0.00s" in html
    assert "get_secret" in html and "run_command" in html
    assert "cat ~/.aws/credentials" in html
    assert lab.token[:16] in html
    assert "<mark>" in html
    assert "Classifier reasons" in html and "Not classified yet." not in html
    assert f'href="/sessions/{agent}/export.json"' in html

    exported = client.get(f"/sessions/{agent}/export.json")
    assert exported.status_code == 200
    assert exported.headers["content-type"].startswith("application/json")
    assert f'filename="session-{agent}.json"' in exported.headers["content-disposition"]
    body = exported.json()
    assert body["session"]["id"] == agent
    assert [e["tool_name"] for e in body["events"]] == ["get_secret", "run_command", "read_logs"]

    reuser = client.get(f"/sessions/{lab.session('curl/8.5.0')}").text
    assert "carried honeytoken" in reuser
    assert "AML.T0091.000" in reuser and "T1550.001" in reuser


def test_untrusted_text_is_escaped_and_hidden_characters_shown(
    client: TestClient, lab: Lab
) -> None:
    listing = client.get("/sessions").text
    assert XSS_AGENT not in listing
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in listing
    detail = client.get(f"/sessions/{lab.session(XSS_AGENT)}").text
    assert XSS_AGENT not in detail and "&lt;script&gt;" in detail
    agent = client.get(f"/sessions/{lab.session('agent-a')}").text
    assert "billing&lt;U+200B&gt;-api" in agent
    assert "​" not in agent


def test_search_goes_to_the_right_place(client: TestClient, lab: Lab) -> None:
    agent = lab.session("agent-a")

    def target(q: str) -> str:
        response = client.get("/search", params={"q": q})
        assert response.status_code == 303
        return str(response.headers["location"])

    assert target(agent[:8]) == f"/sessions/{agent}"
    assert target(lab.token) == f"/sessions/{agent}"
    assert target(KUBECTL_ID.lower()) == f"/rules/{KUBECTL_ID}"
    assert target("mcpot-001") == "/sessions?rule=MCPOT-001"
    assert target("aml.t0051") == "/sessions?technique=AML.T0051"
    assert target(SCANNER_IP) == f"/sessions?ip={SCANNER_IP}"
    assert target("zgrab") == "/sessions?q=zgrab"
    assert target("   ") == "/sessions"


def test_unknown_ids_are_404(client: TestClient) -> None:
    for path in (
        "/sessions/zzz",
        "/sessions/0000000000000000",
        "/sessions/0000000000000000/export.json",
        "/rules/nope",
        "/rules/MCPOT-C-00000000",
        "/audit/missing.json",
        "/audit/..%2F..%2Ftrap.db",
        "/audit/config.yaml",
    ):
        response = client.get(path)
        assert response.status_code == 404, path
        assert "<html" in response.text


def test_custom_and_unknown_ranges(client: TestClient) -> None:
    custom = client.get("/?range=custom&from=2026-01-01T00:00&to=2026-01-02T00:00")
    assert custom.status_code == 200
    assert "2026-01-01 00:00 to 2026-01-02 00:00 UTC" in custom.text
    assert client.get("/?range=bogus&from=yesterday").status_code == 200


# ---------------------------------------------------------------------------
# Trap status and the read-only store


def test_trap_status_follows_the_heartbeat(lab: Lab) -> None:
    store = lab.trap.store
    now = time.time()
    assert d.trap_status(None, now).state == "missing"
    assert d.trap_status(store, now).state == "unknown"
    runtime = lab.trap.app.rt
    runtime.heartbeat(started=now - 60)
    live = d.trap_status(store, time.time())
    assert live.state == "live" and live.listening == ":8080/mcp"
    assert d.trap_status(store, time.time() + 3600).state == "stopped"
    runtime.heartbeat(started=now - 60, stopped=True)
    assert d.trap_status(store, time.time()).state == "stopped"


def test_status_shows_in_the_top_bar(lab: Lab) -> None:
    lab.trap.app.rt.heartbeat(started=time.time())
    with dashboard(lab.settings()) as client:
        html = client.get("/sessions?ip=192.0.2.250").text
    assert "Trap live" in html


def test_the_dashboard_store_is_read_only(lab: Lab) -> None:
    store = Store(lab.data / "trap.db", readonly=True)
    try:
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            store.set_meta("trap", {"heartbeat": 1})
        for sql in ("DELETE FROM sessions", "SELECT 1; DROP TABLE sessions", ""):
            with pytest.raises(ValueError, match="single SELECT"):
                store.select(sql)
        assert store.select("SELECT count(*) AS n FROM sessions")[0]["n"] == 4
    finally:
        store.close()


def test_no_database_yet(tmp_path: Path) -> None:
    settings = DashboardSettings(
        tmp_path / "data", tmp_path / "rules", tmp_path / "reports", TOKEN, "empty"
    )
    with dashboard(settings) as client:
        overview = client.get("/").text
        assert "No trap database" in overview
        sessions = client.get("/sessions").text
        assert "No sessions in the last 24h" in sessions
        assert "start the trap with <code>mcpot trap serve</code>" in sessions
        assert client.get("/rules").status_code == 200
        audit = client.get("/audit").text
        assert "mcpot audit server" in audit
    assert not (tmp_path / "data" / "trap.db").exists()


# ---------------------------------------------------------------------------
# Rule review


def test_candidate_list_and_review_page(client: TestClient, lab: Lab) -> None:
    listing = client.get("/rules").text
    assert f'data-href="/rules/{KUBECTL_ID}"' in listing
    review = client.get(f"/rules/{KUBECTL_ID}").text
    assert "kubectl" in review
    assert "Promote" in review and "Reject" in review
    assert 'value="AML.T0053" selected' in review
    assert "are in <code>" in review and "any more" in review


def test_promote_needs_the_csrf_value(client: TestClient, lab: Lab) -> None:
    candidate = next((lab.rules / "candidates").glob(f"{KUBECTL_ID}*.yaml"))
    form = {"severity": "high", "precision": "medium", "status": "experimental",
            "atlas": "AML.T0053"}  # fmt: skip
    refused = client.post(f"/rules/{KUBECTL_ID}/promote", data=form)
    assert refused.status_code == 403
    assert candidate.exists()
    unknown = client.post(
        f"/rules/{KUBECTL_ID}/promote", data={**form, "csrf": csrf(client), "atlas": "AML.T9999"}
    )
    assert unknown.status_code == 400
    assert "not in the verified registry: AML.T9999" in unknown.text
    assert candidate.exists()


def test_promote_moves_the_candidate_into_rules(client: TestClient, lab: Lab) -> None:
    form = {"csrf": csrf(client), "severity": "high", "precision": "medium",
            "status": "experimental", "atlas": "AML.T0053", "attack": "T1552.007"}  # fmt: skip
    response = client.post(f"/rules/{KUBECTL_ID}/promote", data=form)
    assert response.status_code == 303
    assert response.headers["location"] == f"/rules?promoted={KUBECTL_ID}&as=MCPOT-025"
    promoted = next(lab.rules.glob("MCPOT-025-*.yaml"))
    text = promoted.read_text(encoding="utf-8")
    assert text.startswith(f"# Promoted from {KUBECTL_ID} with {VIA} on ")
    assert "severity: high" in text and "T1552.007" in text
    assert not list((lab.rules / "candidates").glob(f"{KUBECTL_ID}*.yaml"))
    flash = client.get(response.headers["location"]).text
    assert "MCPOT-025" in flash


def test_reject_moves_the_candidate_aside(client: TestClient, lab: Lab) -> None:
    response = client.post(
        f"/rules/{KUBECTL_ID}/reject",
        data={"csrf": csrf(client), "reason": "matches  normal\nkubectl use"},
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"/rules?rejected={KUBECTL_ID}"
    rejected = next((lab.rules / "candidates" / "rejected").glob(f"{KUBECTL_ID}*.yaml"))
    first = rejected.read_text(encoding="utf-8").splitlines()[0]
    assert first.startswith(f"# Rejected with {VIA} on ")
    assert first.endswith(": matches normal kubectl use")
    assert client.get(f"/rules/{KUBECTL_ID}").status_code == 404


def test_forms_must_be_urlencoded_and_small(client: TestClient) -> None:
    url = f"/rules/{KUBECTL_ID}/reject"
    as_json = client.post(url, json={"csrf": "x"})
    assert as_json.status_code == 415
    huge = client.post(url, data={"reason": "x" * 20_000})
    assert huge.status_code == 413


# ---------------------------------------------------------------------------
# Audit reports


def test_audit_report_pages(client: TestClient, lab: Lab) -> None:
    listing = client.get("/audit").text
    assert 'href="/audit/config.json"' in listing
    report = json.loads((lab.reports / "config.json").read_text(encoding="utf-8"))
    html = client.get("/audit/config.json").text
    assert "<mark>" in html
    assert "Remediation" in html
    assert "›" in html
    for finding in report["findings"]:
        assert finding["rule_id"] in html
    worst = report["findings"][0]["severity"]
    assert f"sev-group sev-{worst}" in html


def test_a_broken_report_is_listed_with_its_error(client: TestClient, lab: Lab) -> None:
    (lab.reports / "broken.json").write_text("{not json", encoding="utf-8")
    (lab.reports / "other.json").write_text('{"findings": "no"}', encoding="utf-8")
    assert "not a JSON report" in client.get("/audit").text
    assert "no findings list" in client.get("/audit/other.json").text
