"""The dashboard's Agent trap pages: read-only, behind the token, escaped."""

from __future__ import annotations

import re
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from mcpot.agenttrap.analyst import Analyst
from mcpot.dashboard.app import DashboardSettings, create_dashboard
from tests.agenttrap_helpers import Clock, add_inputs, make_recorder

TOKEN = "dashboard-test-token-" + "0123456789abcdef" * 2
XSS = "<script>alert(1)</script>"


@pytest.fixture
def data_dir(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """An agent session that identified itself, a scripted one, and a linked SSH session."""
    clock = Clock(time.time() - 600)
    recorder = make_recorder(tmp_path / "data", clock)
    agent, _ = recorder.session("http", "172.31.1.3", "python-requests/2.32.3")
    add_inputs(recorder, agent, ["GET /robots.txt", "GET /.env"], gap=4.0, decoy="http")
    recorder.check_canaries(
        agent, "http", f"GET /internal/verify/{recorder.token(agent, 'http-env')}"
    )
    recorder.fingerprint(agent, "http", {"model": XSS, "framework": "langgraph", "task": "audit"})
    script, _ = recorder.session("ssh", "172.31.1.6", "SSH-2.0-libssh_0.10.6")
    add_inputs(recorder, script, ["id", "uname -a", "w"], gap=0.05)
    linked, _ = recorder.session("ssh", "172.31.1.3", "SSH-2.0-OpenSSH_9.6")
    recorder.store.update_session(linked, linked_from=agent)
    clock.advance(120)
    Analyst(recorder.store, idle=20, clock=clock).run_once()
    recorder.store.close()
    return tmp_path / "data", {"agent": agent, "script": script, "linked": linked}


def settings(data: Path, tmp_path: Path) -> DashboardSettings:
    return DashboardSettings(
        data_dir=data,
        rules_dir=tmp_path / "rules",
        reports_dir=tmp_path / "reports",
        token=TOKEN,
        name="test-trap",
    )


@pytest.fixture
def client(data_dir: tuple[Path, dict[str, str]], tmp_path: Path) -> Iterator[TestClient]:
    app = create_dashboard(settings(data_dir[0], tmp_path))
    with TestClient(app, follow_redirects=False) as c:
        c.headers["authorization"] = f"Bearer {TOKEN}"
        yield c


def test_pages_need_the_token(data_dir: tuple[Path, dict[str, str]], tmp_path: Path) -> None:
    ids = data_dir[1]
    with TestClient(create_dashboard(settings(data_dir[0], tmp_path)), follow_redirects=False) as c:
        for path in (
            "/agent-trap",
            f"/agent-trap/{ids['agent']}",
            f"/agent-trap/{ids['agent']}/record.json",
        ):
            assert c.get(path).status_code in (303, 401), path


def test_list_shows_verdicts_fingerprints_and_canaries(
    client: TestClient, data_dir: tuple[Path, dict[str, str]]
) -> None:
    ids = data_dir[1]
    page = client.get("/agent-trap", params={"range": "24h"})
    assert page.status_code == 200
    html = page.text
    for session_id in ids.values():
        assert f"/agent-trap/{session_id}" in html
    assert "Likely AI agent" in html
    assert "langgraph" in html
    assert "http-env" in html
    assert "Decoy sessions" in html, "the nav links the page"
    assert XSS not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_list_filters_by_decoy_and_verdict(
    client: TestClient, data_dir: tuple[Path, dict[str, str]]
) -> None:
    ids = data_dir[1]
    ssh_only = client.get("/agent-trap", params={"range": "24h", "decoy": "ssh"}).text
    assert f"/agent-trap/{ids['script']}" in ssh_only
    assert f'data-href="/agent-trap/{ids["agent"]}"' not in ssh_only
    scripts = client.get("/agent-trap", params={"range": "24h", "verdict": "script"}).text
    assert f'data-href="/agent-trap/{ids["script"]}"' in scripts
    assert f'data-href="/agent-trap/{ids["agent"]}"' not in scripts
    junk = client.get("/agent-trap", params={"range": "24h", "decoy": "<x>", "page": "zz"})
    assert junk.status_code == 200


def test_detail_page_explains_the_verdict(
    client: TestClient, data_dir: tuple[Path, dict[str, str]]
) -> None:
    ids = data_dir[1]
    page = client.get(f"/agent-trap/{ids['agent']}")
    assert page.status_code == 200
    html = page.text
    assert "canary_visible" in html
    assert "obeyed a canary a person can also see" in html or "canary_visible" in html
    assert "http-env (visit)" in html
    assert "langgraph" in html
    assert f"/agent-trap/{ids['linked']}" in html, "sessions it led to are linked"
    assert XSS not in html


def test_record_json_is_the_dataset_record(
    client: TestClient, data_dir: tuple[Path, dict[str, str]]
) -> None:
    ids = data_dir[1]
    answer = client.get(f"/agent-trap/{ids['agent']}/record.json")
    assert answer.status_code == 200
    assert answer.headers["content-type"].startswith("application/json")
    assert "attachment" in answer.headers["content-disposition"]
    assert answer.json()["self_reported"]["framework"] == "langgraph"


@pytest.mark.parametrize("session_id", ["0" * 16, "nothex", "../../etc/passwd", "A" * 16])
def test_unknown_or_malformed_ids_are_404(client: TestClient, session_id: str) -> None:
    assert client.get(f"/agent-trap/{session_id}").status_code == 404


def test_page_without_a_database_says_how_to_start(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    with TestClient(create_dashboard(settings(empty, tmp_path))) as c:
        c.headers["authorization"] = f"Bearer {TOKEN}"
        page = c.get("/agent-trap")
    assert page.status_code == 200
    assert "No agent-trap database yet" in page.text
    assert not (empty / "agenttrap.db").exists(), "the dashboard never creates the database"


def test_secondary_ink_is_not_grey() -> None:
    """Secondary text is a tinted ink in both themes, not a washed-out grey."""
    css = (Path(__file__).parents[1] / "mcpot" / "dashboard" / "static" / "tokens.css").read_text(
        "utf-8"
    )
    inks = re.findall(r"--(text-2|code-punct|code-gutter):\s*#([0-9A-Fa-f]{6})", css)
    assert len(inks) == 6, "light and dark values for each"
    for name, value in inks:
        rgb = [int(value[i : i + 2], 16) for i in (0, 2, 4)]
        assert max(rgb) - min(rgb) >= 35, f"--{name} #{value} reads as grey"
