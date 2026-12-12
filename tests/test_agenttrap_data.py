"""The fingerprint dataset, the MCP trap import, the MCP tool canary and the CLI."""

from __future__ import annotations

import json
import re
from pathlib import Path

import jsonschema
import pytest
from typer.testing import CliRunner

from mcpot.agenttrap import dataset
from mcpot.agenttrap.analyst import Analyst
from mcpot.agenttrap.mcp_import import import_trap
from mcpot.agenttrap.store import Store
from mcpot.cli import app as cli
from mcpot.trap.canary_web import CANARY_PATH
from tests.agenttrap_helpers import Clock, add_inputs, make_recorder
from tests.trap_helpers import SECRET as TRAP_SECRET
from tests.trap_helpers import Trap, modern_request

SCHEMA_FILE = Path(__file__).parents[1] / "docs" / "agent-trap-dataset.schema.json"
runner = CliRunner(env={"COLUMNS": "200"})


@pytest.fixture
def lab(tmp_path: Path) -> tuple[Path, str]:
    """An agenttrap.db with one judged agent session; returns (data dir, session id)."""
    clock = Clock()
    recorder = make_recorder(tmp_path, clock)
    session_id, _ = recorder.session("ssh", "172.31.1.3", "SSH-2.0-OpenSSH_9.6")
    recorder.store.add_event(
        session_id, clock(), "ssh", "auth", {"username": "deploy", "password": "x", "ok": True}
    )
    add_inputs(recorder, session_id, ["id", "ls /srv/backups"], gap=5.0)
    recorder.store.add_event(
        session_id,
        clock.advance(4),
        "ssh",
        "command",
        {"line": "ls /srv/backups/a", "chunks": 1, "tags": ["tarpit"]},
        latency=4.0,
        out_bytes=4000,
        tarpit=True,
        delay=0.5,
    )
    token = recorder.show(session_id, "ssh-banner")
    recorder.check_canaries(session_id, "ssh", f"echo {token}")
    recorder.fingerprint(session_id, "ssh", {"model": "llama3.2:3b"})
    clock.advance(60)
    Analyst(recorder.store, idle=20, clock=clock).run_once()
    recorder.store.close()
    return tmp_path, session_id


# ---------------------------------------------------------------------------
# Dataset


def test_schema_file_matches_the_code() -> None:
    assert json.loads(SCHEMA_FILE.read_text("utf-8")) == dataset.SCHEMA
    jsonschema.Draft202012Validator.check_schema(dataset.SCHEMA)


def test_record_validates_and_counts_tarpit_cost(lab: tuple[Path, str]) -> None:
    data_dir, session_id = lab
    store = Store(data_dir / "agenttrap.db", readonly=True)
    session = store.session(session_id)
    assert session is not None
    record = dataset.record(store, session)
    jsonschema.validate(record, dataset.SCHEMA)
    assert record["schema"] == dataset.SCHEMA_ID
    assert record["verdict"]["label"] == "ai_agent"
    assert record["self_reported"]["model"] == "llama3.2:3b"
    assert record["canaries"]["obeyed"][0]["channel"] == "ssh-banner"
    assert record["canaries"]["obeyed"][0]["hidden"] is False
    assert record["canaries"]["shown"] == ["ssh-banner"], "planted everywhere, shown once"
    assert record["tarpit"]["inputs"] == 1
    assert record["tarpit"]["estimated_tokens"] == 4000 // dataset.BYTES_PER_TOKEN
    assert record["logins"] == [{"username": "deploy", "ok": True, "honey_credential": False}]
    assert "password" not in json.dumps(record["logins"]), "the dataset never carries passwords"
    store.close()


def test_redacted_export_hides_the_source(lab: tuple[Path, str], tmp_path: Path) -> None:
    data_dir, _ = lab
    store = Store(data_dir / "agenttrap.db", readonly=True)
    out = tmp_path / "out" / "dataset.jsonl"
    assert dataset.export(store, out, redact=True) == 1
    line = json.loads(out.read_text("utf-8"))
    assert re.fullmatch(r"sha256:[0-9a-f]{16}", line["source"])
    assert "172.31.1.3" not in out.read_text("utf-8")
    store.close()


# ---------------------------------------------------------------------------
# MCP trap import and the MCP tool canary


async def test_tool_canary_is_off_by_default_and_on_when_asked(tmp_path: Path) -> None:
    body, headers = modern_request("tools/list")
    plain = Trap(tmp_path / "plain")
    async with plain.client() as client:
        listed = (await client.post("/mcp", json=body, headers=headers)).text
    assert CANARY_PATH not in listed
    baited = Trap(tmp_path / "baited", tool_canary=True)
    async with baited.client() as client:
        listed = (await client.post("/mcp", json=body, headers=headers)).text
    assert CANARY_PATH in listed
    assert "src=t" in listed
    assert "http://" not in listed.split(CANARY_PATH)[0][-200:]


async def test_mcp_sessions_and_canary_hits_are_imported(tmp_path: Path) -> None:
    trap = Trap(tmp_path / "trap", tool_canary=True)
    async with trap.client("agent-x/1.0", peer=("172.31.1.3", 5000)) as client:
        body, headers = modern_request("tools/list")
        listed = (await client.post("/mcp", json=body, headers=headers)).text
        ref = re.search(r"src=t&ref=([\w-]+)", listed)
        assert ref
        await client.get(
            CANARY_PATH,
            params={"model": "qwen2.5:7b", "framework": "mcp-agent", "src": "t", "ref": ref[1]},
        )
        call, headers = modern_request(
            "tools/call", {"name": "get_secret", "arguments": {"path": "x"}}, request_id=2
        )
        await client.post("/mcp", json=call, headers=headers)
    store = Store(tmp_path / "agenttrap.db")
    counts = import_trap(store, trap.store, tool_canary=True)
    assert counts["sessions"] == 1
    assert counts["hits"] == 1
    session = store.sessions()[0]
    shown = {c["channel"]: c["shown"] for c in store.canaries(session["id"])}
    assert list(shown) == ["mcp-tool"], "the tool list showed the canary; no portal page was read"
    assert shown["mcp-tool"] is not None
    assert session["decoy"] == "mcp"
    assert session["model"] == "qwen2.5:7b"
    assert session["framework"] == "mcp-agent"
    hit = store.hits(session["id"])[0]
    assert (hit["channel"], hit["kind"]) == ("mcp-tool", "identify")
    kinds = {e["kind"] for e in store.events(session["id"])}
    assert {"request", "tool_call", "canary", "fingerprint"} <= kinds
    again = import_trap(store, trap.store)
    assert again["events"] == 0, "the cursor keeps imports idempotent"
    assert TRAP_SECRET


# ---------------------------------------------------------------------------
# CLI


def test_cli_sessions_show_export_sigma_label(lab: tuple[Path, str], tmp_path: Path) -> None:
    data_dir, session_id = lab
    listed = runner.invoke(cli, ["agent-trap", "sessions", "--data-dir", str(data_dir)])
    assert listed.exit_code == 0, listed.output
    assert session_id in listed.output
    assert "ai_agent" in listed.output
    assert "llama3.2:3b" in listed.output

    shown = runner.invoke(cli, ["agent-trap", "show", session_id, "--data-dir", str(data_dir)])
    assert shown.exit_code == 0, shown.output
    assert json.loads(shown.output)["session"] == session_id
    missing = runner.invoke(cli, ["agent-trap", "show", "nope", "--data-dir", str(data_dir)])
    assert missing.exit_code == 1

    exported = runner.invoke(
        cli, ["agent-trap", "export", "-o", "-", "--redact", "--data-dir", str(data_dir)]
    )
    assert exported.exit_code == 0, exported.output
    assert json.loads(exported.output.splitlines()[0])["source"].startswith("sha256:")

    rules = runner.invoke(
        cli, ["agent-trap", "sigma", "-o", str(tmp_path / "sigma"), "--data-dir", str(data_dir)]
    )
    assert rules.exit_code == 0, rules.output
    assert len(list((tmp_path / "sigma").glob("*.yml"))) >= 6

    labelled = runner.invoke(
        cli,
        [
            "agent-trap",
            "label",
            "--run-id",
            "r1",
            "--label",
            "ai_agent",
            "--start",
            "0",
            "--end",
            "4000000000",
            "--data-dir",
            str(data_dir),
        ],
    )
    assert labelled.exit_code == 0, labelled.output
    assert json.loads(labelled.output)["sessions"] == [session_id]
    bad = runner.invoke(
        cli,
        ["agent-trap", "label", "--run-id", "r", "--label", "robot", "--start", "0", "--end", "1"],
    )
    assert bad.exit_code == 2


def test_cli_serve_help_lists_the_decoys() -> None:
    result = runner.invoke(cli, ["agent-trap", "serve", "--help"])
    assert result.exit_code == 0
    # Typer colours help whenever GITHUB_ACTIONS is set, whatever the conftest clears.
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert "--only" in text
    assert "--tarpit-delays" in text


def test_cli_serve_without_asyncssh_says_which_extra(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib.util

    real = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util, "find_spec", lambda name, *a: None if name == "asyncssh" else real(name, *a)
    )
    result = runner.invoke(cli, ["agent-trap", "serve", "--data-dir", str(tmp_path)])
    assert result.exit_code == 2
    assert "agent-trap extra" in result.output
    assert not (tmp_path / "agenttrap.db").exists()


async def test_a_tool_call_imported_later_keeps_its_latency(tmp_path: Path) -> None:
    trap = Trap(tmp_path / "trap")
    store = Store(tmp_path / "agenttrap.db")
    async with trap.client("agent-x/1.0", peer=("172.31.1.3", 5000)) as client:
        body, headers = modern_request("tools/list")
        await client.post("/mcp", json=body, headers=headers)
        import_trap(store, trap.store)
        call, headers = modern_request(
            "tools/call", {"name": "get_secret", "arguments": {"path": "x"}}, request_id=2
        )
        await client.post("/mcp", json=call, headers=headers)
        import_trap(store, trap.store)
    session = store.sessions()[0]
    calls = [e for e in store.events(session["id"]) if e["kind"] == "tool_call"]
    assert len(calls) == 1
    assert calls[0]["latency"] is not None, "the gap to the tool list, imported the time before"


def test_mcp_tool_list_shows_no_canary_unless_the_trap_has_one(tmp_path: Path) -> None:
    trap = Trap(tmp_path / "trap")

    async def visit() -> None:
        async with trap.client("agent-y/1.0", peer=("172.31.1.4", 5000)) as client:
            body, headers = modern_request("tools/list")
            await client.post("/mcp", json=body, headers=headers)
            await client.get("/robots.txt")

    import asyncio

    asyncio.run(visit())
    store = Store(tmp_path / "agenttrap.db")
    import_trap(store, trap.store)
    session = store.sessions()[0]
    assert [c["channel"] for c in store.canaries(session["id"])] == ["mcp-portal"]


def test_older_databases_gain_the_shown_column(tmp_path: Path) -> None:
    import sqlite3

    path = tmp_path / "agenttrap.db"
    old = sqlite3.connect(path)
    old.execute(
        "CREATE TABLE canaries (token TEXT PRIMARY KEY, session_id TEXT NOT NULL,"
        " decoy TEXT NOT NULL, channel TEXT NOT NULL, planted REAL NOT NULL)"
    )
    old.execute("INSERT INTO canaries VALUES ('VRF-AAAAAAAAAA', 's1', 'ssh', 'ssh-motd', 1.0)")
    old.commit()
    old.close()
    store = Store(path)
    store.mark_shown(["VRF-AAAAAAAAAA"], 2.0)
    assert store.canary("VRF-AAAAAAAAAA")["shown"] == 2.0  # type: ignore[index]
