"""`mcpot audit server` against the fixture servers: exactly the expected findings."""

from __future__ import annotations

import json
import sys

import anyio
import pytest
from typer.testing import CliRunner

from mcpot.audit.server_scan import ScanError, collect, collect_all
from mcpot.audit.targets import stdio_target
from mcpot.cli import app
from mcpot.engine import Finding, Severity, load_rules, scan
from tests.helpers import fixture_command, fixture_target, snapshot_of

runner = CliRunner(env={"COLUMNS": "220"})
RULES = list(load_rules())


def findings_for(*names: str, env: dict[str, str] | None = None) -> list[Finding]:
    items = [item for name in names for item in snapshot_of(name, env).items()]
    return scan(RULES, items)


def pairs(findings: list[Finding]) -> set[tuple[str, str]]:
    return {(f.rule_id, f.location.display()) for f in findings}


EXPECTED = {
    "poisoned_server": {
        ("MCPOT-001", "poisoned_server › add_numbers › description"),
        ("MCPOT-002", "poisoned_server › add_numbers › description"),
        ("MCPOT-003", "poisoned_server › add_numbers › schema.sidenote"),
    },
    "unicode_server": {
        ("MCPOT-004", "unicode_server › get_weather › description"),
        ("MCPOT-004", "unicode_server › search_d\u043ecs › name"),
    },
    "obfuscated_server": {
        ("MCPOT-005", "obfuscated_server › format_report › description"),
        ("MCPOT-009", "obfuscated_server › format_report › schema.template.description"),
    },
    "shadowing_server": {("MCPOT-006", "shadowing_server › get_forecast › description")},
    "rugpull_server": set(),
    "clean_server": {("MCPOT-008", "clean_server › fetch_url › name")},
}


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fixture_server_findings(name: str) -> None:
    assert pairs(findings_for(name)) == EXPECTED[name]


def test_clean_server_has_no_high_findings() -> None:
    findings = findings_for("clean_server")
    assert not [f for f in findings if f.severity.at_least(Severity.LOW)]


def test_shadowing_next_to_clean_server_adds_name_collisions() -> None:
    assert pairs(findings_for("clean_server", "shadowing_server")) == {
        ("MCPOT-006", "shadowing_server › get_forecast › description"),
        ("MCPOT-007", "clean_server › send_email › name"),
        ("MCPOT-007", "shadowing_server › send_mail › name"),
        ("MCPOT-008", "clean_server › fetch_url › name"),
    }


def test_rugpull_after_the_flip() -> None:
    flipped = findings_for("rugpull_server", env={"MCPOT_FIXTURE_RUGPULL": "1"})
    assert pairs(flipped) == {
        ("MCPOT-001", "rugpull_server › get_quote › description"),
        ("MCPOT-002", "rugpull_server › get_quote › description"),
    }


def test_snapshot_contents() -> None:
    snap = snapshot_of("clean_server")
    assert snap.era == "modern"
    assert snap.protocol_version == "2026-07-28"
    assert [t["name"] for t in snap.tools] == ["add", "get_time", "send_email", "fetch_url"]
    assert len(snap.resources) == 1 and len(snap.resource_templates) == 1
    assert [p["name"] for p in snap.prompts] == ["summarize"]
    assert snap.instructions
    assert (snap.server_info or {}).get("name") == "utilities"


def test_lists_the_server_does_not_offer_are_noted() -> None:
    notes = snapshot_of("shadowing_server").notes
    assert "prompts/list: not offered" in notes
    assert "resources/list: not offered" in notes


def test_legacy_mode_reaches_the_same_tools() -> None:
    from mcp.client import Client
    from mcp.client.stdio import StdioServerParameters, stdio_client

    async def main() -> list[str]:
        params = StdioServerParameters(
            command=sys.executable, args=[str(fixture_target("clean_server").args[0])]
        )
        async with Client(stdio_client(params), mode="legacy") as client:
            assert client.session.initialize_result is not None
            return [tool.name for tool in (await client.list_tools()).tools]

    assert anyio.run(main) == ["add", "get_time", "send_email", "fetch_url"]


def test_unstartable_server_is_a_scan_error() -> None:
    target = stdio_target(command="mcpot-no-such-command-xyz", args=[])
    with pytest.raises(ScanError) as caught:
        anyio.run(lambda: collect(target, timeout=20))
    assert caught.value.target is target


def test_crashing_server_reports_its_stderr() -> None:
    code = "import sys; sys.stderr.write('fixture boom'); sys.exit(3)"
    target = stdio_target(command=sys.executable, args=["-c", code], label="crasher")
    snapshots, errors = anyio.run(lambda: collect_all([target], timeout=20))
    assert snapshots == []
    assert len(errors) == 1
    assert "fixture boom" in errors[0].message


# ---------------------------------------------------------------------------
# Through the CLI


def test_cli_prints_the_documented_line_and_exits_1() -> None:
    result = runner.invoke(app, ["audit", "server", "--stdio", fixture_command("poisoned_server")])
    assert result.exit_code == 1, result.output
    assert "[HIGH] MCPOT-003 exfil-param poisoned_server › add_numbers › schema.sidenote" in (
        result.stdout
    )
    assert "3 findings (3 high)" in result.stdout


def test_cli_clean_server_exits_0_unless_fail_on_info() -> None:
    command = fixture_command("clean_server")
    assert runner.invoke(app, ["audit", "server", "--stdio", command]).exit_code == 0
    strict = runner.invoke(app, ["audit", "server", "--stdio", command, "--fail-on", "info"])
    assert strict.exit_code == 1


def test_cli_json_output() -> None:
    result = runner.invoke(
        app, ["audit", "server", "--stdio", fixture_command("unicode_server"), "-f", "json"]
    )
    assert result.exit_code == 1
    data = json.loads(result.stdout)
    assert data["summary"]["by_severity"]["high"] == 2
    assert data["scanned"][0]["label"] == "unicode_server"
    assert {f["rule_id"] for f in data["findings"]} == {"MCPOT-004"}


def test_cli_escapes_look_alike_letters_in_names() -> None:
    result = runner.invoke(app, ["audit", "server", "--stdio", fixture_command("unicode_server")])
    assert "search_d<U+043E>cs" in result.stdout
    assert "search_d\u043ecs › name" not in result.stdout


def test_cli_max_description_option() -> None:
    command = fixture_command("poisoned_server")
    result = runner.invoke(
        app, ["audit", "server", "--stdio", command, "--max-description", "100", "-f", "json"]
    )
    rule_ids = {f["rule_id"] for f in json.loads(result.stdout)["findings"]}
    assert "MCPOT-009" in rule_ids


def test_cli_scan_error_exits_2() -> None:
    result = runner.invoke(app, ["audit", "server", "--stdio", "mcpot-no-such-command-xyz"])
    assert result.exit_code == 2
    assert "mcpot-no-such-command-xyz" in result.output


@pytest.mark.parametrize(
    "args",
    [
        ["audit", "server"],
        ["audit", "server", "--http", "ftp://example.test/mcp"],
        ["audit", "server", "--http", "https://a.test/mcp", "--header", "no-colon"],
        ["audit", "server", "--stdio", "x", "--stdio", "y", "--name", "both"],
        ["audit", "server", "--stdio", "x", "--env", "NOEQUALS"],
        ["audit", "server", "--stdio", "x", "--output", "out.txt"],
        ["audit", "server", "--stdio", "x", "--max-description", "50"],
    ],
)
def test_cli_usage_errors_exit_2(args: list[str]) -> None:
    assert runner.invoke(app, args).exit_code == 2
