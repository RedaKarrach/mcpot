"""`mcpot trap ...` commands, `trap_item`, and `mcpot rules test --fixtures`."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mcpot.cli import app
from mcpot.engine import load_rules, trap_item
from mcpot.ruletest import FixtureError, load_manifest, run_fixtures
from mcpot.trap.personas import PERSONAS
from tests.helpers import FIXTURES
from tests.trap_helpers import SECRET, Trap, modern_request

runner = CliRunner(env={"COLUMNS": "200", "MCPOT_TRAP_SECRET": SECRET.decode()})


@pytest.fixture
async def visited(tmp_path: Path) -> tuple[Trap, str]:
    """A trap where one visitor was served a token and another sent it back."""
    trap = Trap(tmp_path)
    body, headers = modern_request(
        "tools/call", {"name": "get_secret", "arguments": {"path": "platform/api/internal"}}
    )
    async with trap.client("agent-a") as client:
        served = (await client.post("/mcp", json=body, headers=headers)).text
    token = re.search(r"itk_[a-z2-7]{20}", served)
    assert token
    async with trap.client("curl/8.5.0", peer=("192.0.2.1", 1)) as client:
        await client.get("/api/internal/v1/health", headers={"authorization": f"Bearer {token[0]}"})
    return trap, token[0]


def invoke(trap: Trap, *args: str) -> tuple[int, str]:
    result = runner.invoke(app, [*args, "--data-dir", str(trap.config.data_dir)])
    return result.exit_code, result.output


def test_personas_lists_every_persona() -> None:
    result = runner.invoke(app, ["trap", "personas"])
    assert result.exit_code == 0
    for persona in PERSONAS.values():
        assert persona.key in result.output
        assert persona.server_name in result.output


def test_sessions_and_show(visited: tuple[Trap, str]) -> None:
    trap, _token = visited
    code, output = invoke(trap, "trap", "sessions")
    assert code == 0
    assert "pytest-client 1.0" in output
    assert "2 sessions" in output
    agent = next(s for s in trap.store.sessions() if s["user_agent"] == "agent-a")
    code, output = invoke(trap, "trap", "show", agent["id"][:6])
    assert code == 0
    assert "methods tools/call get_secret" in output
    assert "honeytoken hits" in output


def test_sessions_json(visited: tuple[Trap, str]) -> None:
    trap, _token = visited
    code, output = invoke(trap, "trap", "sessions", "--json")
    assert code == 0
    rows = [json.loads(line) for line in output.splitlines()]
    assert {r["user_agent"] for r in rows} == {"agent-a", "curl/8.5.0"}
    reuser = next(r for r in rows if r["user_agent"] == "curl/8.5.0")
    assert reuser["token_hits"] == 1
    assert "AML.T0091.000" in reuser["atlas"]


def test_token_lookup(visited: tuple[Trap, str]) -> None:
    trap, token = visited
    code, output = invoke(trap, "trap", "token", f"found {token} in a paste")
    assert code == 0
    assert "api_token:platform-internal" in output
    assert "used by session" in output
    code, output = invoke(trap, "trap", "token", "nothing here")
    assert code == 1


def test_export_matches_the_store(visited: tuple[Trap, str], tmp_path: Path) -> None:
    trap, token = visited
    out = tmp_path / "events.jsonl"
    code, output = invoke(trap, "trap", "export", "-o", str(out))
    assert code == 0 and "2 events written" in output
    events = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert [e["kind"] for e in events] == ["mcp", "web"]
    assert events[0]["tokens_served"] == [token.removeprefix("itk_")]
    assert events[1]["token_hits"] == [
        {"token": token.removeprefix("itk_"), "location": "header:authorization"}
    ]


def test_purge_all_needs_yes(visited: tuple[Trap, str]) -> None:
    trap, _token = visited
    code, output = invoke(trap, "trap", "purge", "--all")
    assert code == 2 and "--yes" in output
    code, output = invoke(trap, "trap", "purge", "--all", "--yes")
    assert code == 0
    assert trap.store.counts()["events"] == 0


def test_trap_item_fields() -> None:
    event = {
        "id": 7,
        "session_id": "abc",
        "rpc_method": "tools/call",
        "tool_name": "run_command",
        "tool_args": {"command": "cat ~/.aws/credentials", "opts": {"env": ["A=1"]}, "n": 3},
        "user_agent": "agent/1",
        "path": "/mcp",
        "query": "x=1",
        "body": '{"jsonrpc":"2.0"}',
    }
    item = trap_item("abc", event)
    assert (item.source, item.kind, item.name) == ("abc", "trap", "7")
    assert {(f.target, f.field, f.text) for f in item.fields} == {
        ("trap.method", "rpc_method", "tools/call"),
        ("trap.tool_name", "tool_name", "run_command"),
        ("trap.tool_args", "tool_args.command", "cat ~/.aws/credentials"),
        ("trap.tool_args", "tool_args.opts.env[0]", "A=1"),
        ("trap.user_agent", "user_agent", "agent/1"),
        ("trap.path", "path", "/mcp?x=1"),
        ("trap.body", "body", '{"jsonrpc":"2.0"}'),
    }


def test_captured_trap_fixture_loads() -> None:
    lines = (FIXTURES / "trap" / "events.jsonl").read_text(encoding="utf-8").splitlines()
    events = [json.loads(line) for line in lines]
    assert {e["kind"] for e in events} >= {"web", "mcp", "canary", "oversized"}
    assert any(e["token_hits"] for e in events)


# ---------------------------------------------------------------------------
# rules test --fixtures


def test_every_bundled_rule_hits_a_fixture() -> None:
    rules = list(load_rules())
    run = run_fixtures(FIXTURES, rules)
    assert run.errors == []
    assert {rule.id for rule in rules} - run.rules_hit() == set()
    by_fixture = {(h.fixture, h.finding.rule_id) for h in run.hits}
    assert ("http-hardened", "MCPOT-016") not in by_fixture
    assert ("rugpull", "MCPOT-015") in by_fixture


def test_rules_test_fixtures_cli() -> None:
    result = runner.invoke(app, ["rules", "test", "--fixtures", str(FIXTURES)])
    assert result.exit_code == 0, result.output
    assert "24 of 24 rules hit at least once" in result.output
    assert "MCPOT-017" in result.output


def test_manifest_paths_must_stay_inside(tmp_path: Path) -> None:
    (tmp_path / "fixtures.yaml").write_text(
        "servers:\n  - name: escape\n    run: [../outside.py]\n", encoding="utf-8"
    )
    (tmp_path.parent / "outside.py").write_text("", encoding="utf-8")
    with pytest.raises(FixtureError, match="outside the fixtures directory"):
        run_fixtures(tmp_path, list(load_rules()))
    result = runner.invoke(app, ["rules", "test", "--fixtures", str(tmp_path)])
    assert result.exit_code == 1
    assert "outside the fixtures directory" in result.output


def test_manifest_is_validated(tmp_path: Path) -> None:
    (tmp_path / "fixtures.yaml").write_text("servers:\n  - name: x\n", encoding="utf-8")
    with pytest.raises(FixtureError, match="run"):
        load_manifest(tmp_path)
