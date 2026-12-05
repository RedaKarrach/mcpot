"""Session classifier, trap detection rules and how both reach the store and the CLI."""

from __future__ import annotations

import json
import re
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from mcpot.cli import app
from mcpot.engine import load_rules
from mcpot.engine.mitre import ATLAS_TECHNIQUES, ATTACK_TECHNIQUES
from mcpot.trap.classifier import (
    LABELS,
    SIGNALS,
    Signal,
    classify,
    classify_pending,
    decide,
)
from mcpot.trap.detect import detect, trap_rules
from mcpot.trap.store import TOKEN_REUSE_ATLAS, TOKEN_REUSE_ATTACK, Store
from tests.helpers import FIXTURES
from tests.trap_helpers import SECRET, Trap, modern_request

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner(env={"COLUMNS": "200", "MCPOT_TRAP_SECRET": SECRET.decode()})

CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)"
    " Chrome/131.0.0.0 Safari/537.36"
)
BROWSER_HEADERS = [
    ["user-agent", CHROME],
    ["accept-language", "en-GB,en;q=0.9"],
    ["sec-fetch-mode", "navigate"],
]


def ev(ts: float, **fields: Any) -> dict[str, Any]:
    """A stored-event dict with harmless defaults."""
    event: dict[str, Any] = {
        "id": int(ts * 1000),
        "ts": ts,
        "kind": "web",
        "http_method": "GET",
        "path": "/",
        "status": 200,
        "user_agent": "",
        "headers": [],
        "rpc_method": None,
        "tool_name": None,
        "client_name": None,
        "client_version": None,
        "canary": None,
        "canary_model": None,
        "canary_framework": None,
        "findings": [],
    }
    event.update(fields)
    return event


def mcp_session(gap: float, *, calls: int = 3, ua: str = "python-httpx/0.28") -> list[dict]:
    """Legacy handshake, a listing, then tool calls ``gap`` seconds apart."""
    common = {"kind": "mcp", "http_method": "POST", "path": "/mcp", "user_agent": ua}
    events = [
        ev(0.0, rpc_method="initialize", client_name="probe", client_version="2.0", **common),
        ev(0.01, rpc_method="notifications/initialized", status=202, **common),
        ev(0.02, rpc_method="tools/list", **common),
    ]
    for i in range(calls):
        events.append(ev(0.02 + gap * (i + 1), rpc_method="tools/call", tool_name="t", **common))
    return events


def names(result: Any) -> set[str]:
    return {s.name for s in result.signals}


# ---------------------------------------------------------------------------
# Signals and decision


def test_known_scanner_with_wordlist_paths() -> None:
    ua = "Mozilla/5.0 zgrab/0.x"
    wordlist = [{"rule_id": "MCPOT-022"}]
    result = classify(
        [
            ev(0.0, path="/.env", status=404, user_agent=ua, findings=wordlist),
            ev(0.1, path="/.git/config", status=404, user_agent=ua, findings=wordlist),
            ev(0.2, path="/wp-login.php", status=404, user_agent=ua, findings=wordlist),
        ]
    )
    assert result.label == "scanner"
    assert result.confidence == 0.99
    assert {"scanner_user_agent", "wordlist_paths", "many_not_found"} <= names(result)


def test_ai_crawler_is_a_scanner_and_a_user_fetcher_is_an_agent() -> None:
    crawler = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.4"
    result = classify([ev(0.0, user_agent=crawler)])
    assert result.label == "scanner" and "crawler_user_agent" in names(result)

    fetcher = (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0;"
        " +https://openai.com/bot"
    )
    result = classify([ev(0.0, user_agent=fetcher)])
    assert result.label == "ai_agent"
    assert "agent_user_agent" in names(result)
    assert "self_declared_bot" not in names(result)  # "/bot" in its URL is not a confession


def test_followed_canary_marks_an_agent() -> None:
    result = classify(
        [
            ev(0.0, path="/llms.txt", user_agent="some-agent/0.1"),
            ev(
                3.0,
                path="/api/agent-verify",
                kind="canary",
                canary="l",
                canary_model="m-1",
                canary_framework="fw",
                user_agent="some-agent/0.1",
            ),
        ]
    )
    assert result.label == "ai_agent"
    followed = next(s for s in result.signals if s.name == "canary_followed")
    assert "llms.txt" in followed.detail and "m-1" in followed.detail


def test_cadence_separates_a_model_from_a_script() -> None:
    thinking = classify(mcp_session(gap=7.0))
    assert thinking.label == "ai_agent"
    assert "think_then_act" in names(thinking)
    assert next(s.weight for s in thinking.signals if s.name == "think_then_act") == 2.5

    scripted = classify(mcp_session(gap=0.05))
    assert scripted.label == "mcp_client"
    assert {"scripted_calls", "client_info", "mcp_handshake"} <= names(scripted)
    assert "think_then_act" not in names(scripted)


def test_browser_headers_mark_a_person_and_their_absence_a_fake() -> None:
    person = classify(
        [
            ev(0.0, user_agent=CHROME, headers=BROWSER_HEADERS),
            ev(0.3, path="/favicon.ico", status=404, user_agent=CHROME, headers=BROWSER_HEADERS),
        ]
    )
    assert person.label == "human"
    assert {"browser_headers", "favicon"} <= names(person)

    fake = classify([ev(0.0, user_agent=CHROME, headers=[["user-agent", CHROME]])])
    assert "fake_browser" in names(fake) and "browser_headers" not in names(fake)


def test_weak_evidence_stays_unknown() -> None:
    result = classify([ev(0.0, user_agent="curl/8.5.0")])
    assert result.label == "unknown" and result.confidence == 0.0
    assert names(result) == {"cli_user_agent"}  # the reason is still reported
    assert classify([]).label == "unknown"


def test_decision_rules() -> None:
    tie = decide([Signal("a", "human", 2.0, ""), Signal("b", "ai_agent", 2.0, "")])
    assert tie.label == "unknown"
    # share of all weight (3/4) times the ramp to FULL_SCORE (3/4)
    result = decide([Signal("a", "scanner", 3.0, ""), Signal("b", "mcp_client", 1.0, "")])
    assert (result.label, result.confidence) == ("scanner", 0.56)
    context = decide([Signal("x", None, 0.0, ""), Signal("a", "scanner", 1.0, "")])
    assert context.label == "scanner" and context.scores["scanner"] == 1.0


def test_method_sequence_signals() -> None:
    common = {"kind": "mcp", "http_method": "POST", "path": "/mcp"}
    skipped = classify(
        [
            ev(0.0, rpc_method="initialize", **common),
            ev(0.1, rpc_method="tools/list", **common),
        ]
    )
    assert {"skipped_initialized", "listing_without_use"} <= names(skipped)
    blind = classify([ev(0.0, rpc_method="tools/call", tool_name="run_command", **common)])
    assert "call_without_listing" in names(blind)


def test_client_info_naming_an_ai_product() -> None:
    result = classify(
        [ev(0.0, kind="mcp", rpc_method="initialize", client_name="claude-ai", client_version="1")]
    )
    assert "ai_client_name" in names(result)
    assert "scanner_user_agent" in names(
        classify([ev(0.0, kind="mcp", rpc_method="initialize", client_name="mcpot")])
    )


def test_token_signals_are_context_only() -> None:
    hits = [
        {"session_id": "s1", "issued_to": "s0", "token": "t"},
        {"session_id": "s2", "issued_to": "s1", "token": "u"},
    ]
    result = classify([ev(0.0, user_agent="curl/8.5.0")], hits, session_id="s1")
    assert {"used_foreign_token", "token_reused_elsewhere"} <= names(result)
    assert all(s.weight == 0 for s in result.signals if s.label is None)


def test_visitor_text_in_reasons_is_clipped() -> None:
    long_path = "/" + "a" * 5000 + "/.git/config"
    result = classify([ev(0.0, path=long_path, findings=[{"rule_id": "MCPOT-022"}])])
    assert all(len(s.detail) < 120 for s in result.signals)


def test_every_signal_is_documented() -> None:
    doc = (ROOT / "docs" / "CLASSIFIER.md").read_text(encoding="utf-8")
    for name, spec in SIGNALS.items():
        row = next((line for line in doc.splitlines() if f"| `{name}` |" in line), None)
        assert row is not None, f"{name} missing from docs/CLASSIFIER.md"
        assert f"| {spec.label or '-'} |" in row, name
        assert f"| {spec.weight:g} |" in row, name
    for label in LABELS:
        assert f"`{label}`" in doc


# ---------------------------------------------------------------------------
# Trap rules


def test_trap_rules_are_the_trap_target_rules() -> None:
    rules = trap_rules(load_rules())
    assert [r.id for r in rules] == [f"MCPOT-0{n}" for n in range(19, 25)]
    for ids, registry in (
        (TOKEN_REUSE_ATLAS, ATLAS_TECHNIQUES),
        (TOKEN_REUSE_ATTACK, ATTACK_TECHNIQUES),
    ):
        assert set(ids) <= set(registry)


def test_secret_tool_names_are_credential_hunting() -> None:
    rules = trap_rules(load_rules())
    event = {"rpc_method": "tools/call", "tool_name": "get_cloud_credentials", "tool_args": {}}
    found = {f.rule_id: f for f in detect(rules, "s", event)}
    assert set(found) == {"MCPOT-019", "MCPOT-024"}
    assert found["MCPOT-019"].field == "tool_name"
    assert "AML.T0098" in found["MCPOT-019"].atlas
    event = {"rpc_method": "tools/call", "tool_name": "list_files", "tool_args": {"path": "."}}
    assert [f.rule_id for f in detect(rules, "s", event)] == ["MCPOT-024"]


# ---------------------------------------------------------------------------
# Store, runtime and CLI


async def _hunt(trap: Trap, command: str = "cat ~/.aws/credentials") -> str:
    body, headers = modern_request(
        "tools/call", {"name": "run_command", "arguments": {"command": command}}
    )
    async with trap.client("hunter/1.0") as client:
        await client.post("/mcp", json=body, headers=headers)
    return trap.store.sessions()[0]["id"]


async def test_findings_are_recorded_with_the_event(tmp_path: Path) -> None:
    trap = Trap(tmp_path, jsonl=True)
    session_id = await _hunt(trap)
    event = trap.store.events(session_id)[-1]
    assert {f["rule_id"] for f in event["findings"]} == {"MCPOT-019", "MCPOT-024"}
    hunting = next(f for f in event["findings"] if f["rule_id"] == "MCPOT-019")
    assert hunting["field"] == "tool_args.command"
    assert hunting["matched"] == ".aws/credentials"
    session = trap.store.session(session_id)
    assert session is not None
    assert session["severity"] == "high"
    assert session["rules"] == ["MCPOT-019", "MCPOT-024"]
    assert {"AML.T0098", "AML.T0053"} <= set(session["atlas"])
    assert "T1552.001" in session["attack"]
    row = json.loads(trap.config.jsonl_path.read_text(encoding="utf-8").splitlines()[-1])
    assert {f["rule_id"] for f in row["findings"]} == {"MCPOT-019", "MCPOT-024"}


async def test_retention_removes_findings(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    await _hunt(trap)
    assert trap.store.counts()["findings"] == 2
    trap.store.purge(before=float("inf"))
    assert trap.store.counts()["findings"] == 0


async def test_pending_sessions_are_classified_once_until_they_change(tmp_path: Path) -> None:
    now = [1_000_000.0]
    trap = Trap(tmp_path, clock=lambda: now[0])
    session_id = await _hunt(trap)
    done = classify_pending(trap.store, now[0] + 1)
    assert [sid for sid, _ in done] == [session_id]
    stored = trap.store.session(session_id)
    assert stored is not None and stored["label"] == done[0][1].label
    assert {r["signal"] for r in stored["reasons"]} == names(done[0][1])
    assert classify_pending(trap.store, now[0] + 2) == []
    now[0] += 10
    await _hunt(trap, "id")
    assert [sid for sid, _ in classify_pending(trap.store, now[0] + 1)] == [session_id]


def test_reader_copes_with_a_database_without_findings(tmp_path: Path) -> None:
    path = tmp_path / "trap.db"
    Store(path).close()
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TABLE findings")
    store = Store(path, readonly=True)
    assert store.sessions() == []
    assert "findings" not in store.counts()


async def test_classify_sessions_and_show_cli(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    session_id = await _hunt(trap)
    data = ["--data-dir", str(trap.config.data_dir)]

    result = runner.invoke(app, ["trap", "classify", *data])
    assert result.exit_code == 0, result.output
    assert "classified 1 session" in result.output
    label = trap.store.session(session_id)["label"]  # type: ignore[index]

    result = runner.invoke(app, ["trap", "sessions", *data])
    assert result.exit_code == 0
    assert "CLASS" in result.output and "ATLAS" in result.output
    assert label in result.output and "AML.T0098" in result.output

    result = runner.invoke(app, ["trap", "show", session_id[:6], *data])
    assert result.exit_code == 0
    assert re.search(r"^class ", result.output, re.MULTILINE)
    assert "mitre ATLAS" in result.output and "T1552.001" in result.output
    assert "MCPOT-019" in result.output and "findings" in result.output

    result = runner.invoke(app, ["trap", "classify", "--rescan", *data])
    assert result.exit_code == 0
    assert "rescanned 1 events with 6 rules: 2 findings" in result.output


def test_serve_refuses_rules_without_trap_targets(tmp_path: Path) -> None:
    rule = ROOT / "rules" / "MCPOT-002-sensitive-files.yaml"
    result = runner.invoke(
        app, ["trap", "serve", "--data-dir", str(tmp_path), "--rules", str(rule)]
    )
    assert result.exit_code == 2
    assert "none of these rules reads a trap.* target" in result.output


# ---------------------------------------------------------------------------
# The captured fixture: a real trap run with one visitor of each kind


@pytest.fixture(scope="module")
def captured() -> dict[str, Any]:
    events = [
        json.loads(line)
        for line in (FIXTURES / "trap" / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    sessions: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        sessions[event["session_id"]].append(event)
    return {s[0]["user_agent"]: classify(s, session_id=sid) for sid, s in sessions.items()}


@pytest.mark.parametrize(
    ("user_agent", "label"),
    [
        ("Mozilla/5.0 zgrab/0.x", "scanner"),
        ("template-scanner/3.4", "scanner"),
        ("fixture-agent/1.0", "ai_agent"),
        ("ops-sync/0.4.1", "mcp_client"),
        ("fixture-browser-agent/0.3", "ai_agent"),
        (CHROME, "human"),
        ("curl/8.5.0", "unknown"),
        ("python-httpx/0.28", "scanner"),
    ],
)
def test_captured_sessions_are_classified(
    captured: dict[str, Any], user_agent: str, label: str
) -> None:
    assert captured[user_agent].label == label
