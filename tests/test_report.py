"""Terminal escaping, JSON shape and SARIF 2.1.0 validity of audit reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft4Validator
from typer.testing import CliRunner

from mcpot.audit.config_scan import scan_path
from mcpot.audit.report import Report, to_json, to_sarif, visible
from mcpot.cli import app
from mcpot.engine import Severity, load_rules, scan
from tests.helpers import CONFIGS, SARIF_SCHEMA, fixture_command, snapshot_of

runner = CliRunner(env={"COLUMNS": "220"})
RULES = list(load_rules())


@pytest.fixture(scope="module")
def validator() -> Draft4Validator:
    schema = json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))
    Draft4Validator.check_schema(schema)
    return Draft4Validator(schema)


def assert_valid(validator: Draft4Validator, log: dict[str, Any]) -> None:
    errors = sorted(validator.iter_errors(log), key=lambda e: list(e.path))
    assert not errors, [f"{list(e.path)}: {e.message}" for e in errors[:5]]


def server_report() -> Report:
    items = [i for name in ("poisoned_server", "unicode_server") for i in snapshot_of(name).items()]
    return Report("audit server", scan(RULES, items), RULES, Severity.HIGH)


def config_report() -> Report:
    result = scan_path(CONFIGS / "claude_desktop_config.json")
    findings = scan(RULES, result.items())
    config = result.files[0]
    lines = {
        f.fingerprint: line
        for f in findings
        if f.location.item and (line := config.line_of(f.location.item, f.location.field))
    }
    return Report(
        "audit config",
        findings,
        RULES,
        Severity.HIGH,
        lines=lines,
        files={config.display: config.path},
        errors=[{"target": "broken.json", "message": "not valid JSON"}],
    )


# ---------------------------------------------------------------------------
# Terminal escaping


def test_visible_escapes_invisible_and_control_characters() -> None:
    assert visible("a\u200bb\u202ec\x1b[31m") == "a<U+200B>b<U+202E>c<U+001B>[31m"
    assert visible("line\nbreak\ttab") == "line break tab"


def test_visible_decodes_tag_characters() -> None:
    hidden = "".join(chr(0xE0000 + ord(c)) for c in "run rm")
    assert visible("ok" + hidden + "!") == "ok<hidden tag text: 'run rm'>!"


def test_visible_escapes_look_alikes_only_in_identifiers() -> None:
    assert visible("search_d\u043ecs", identifier=True) == "search_d<U+043E>cs"
    assert visible("\u043f\u0440\u0438\u0432\u0435\u0442") == "\u043f\u0440\u0438\u0432\u0435\u0442"


# ---------------------------------------------------------------------------
# JSON


def test_json_report_shape() -> None:
    data = to_json(config_report())
    assert data["tool"]["name"] == "mcpot"
    assert data["summary"]["total"] == 6
    assert data["summary"]["failed"] is True
    assert data["summary"]["by_severity"] == {
        "critical": 0,
        "high": 1,
        "medium": 4,
        "low": 1,
        "info": 0,
    }
    secret = next(f for f in data["findings"] if f["rule_id"] == "MCPOT-010")
    assert secret["line"] == 8


def test_fail_on_none_never_fails() -> None:
    report = config_report()
    report.fail_on = None
    assert report.failing == []


# ---------------------------------------------------------------------------
# SARIF


def test_sarif_server_report_is_valid(validator: Draft4Validator) -> None:
    log = to_sarif(server_report())
    assert_valid(validator, log)
    run = log["runs"][0]
    assert log["version"] == "2.1.0"
    assert len(run["tool"]["driver"]["rules"]) == len(RULES)
    result = run["results"][0]
    assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
    assert "physicalLocation" not in result["locations"][0]


def test_sarif_config_report_is_valid_with_regions(
    validator: Draft4Validator, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = CONFIGS.parents[2]
    monkeypatch.chdir(root)
    log = to_sarif(config_report(), cwd=root)
    assert_valid(validator, log)
    run = log["runs"][0]
    secret = next(r for r in run["results"] if r["ruleId"] == "MCPOT-010")
    physical = secret["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"] == {
        "uri": "tests/fixtures/configs/claude_desktop_config.json",
        "uriBaseId": "%SRCROOT%",
    }
    assert physical["region"] == {"startLine": 8}
    assert "EXAMPLEexample" not in json.dumps(log)
    assert run["invocations"][0]["executionSuccessful"] is False


def test_sarif_severity_properties() -> None:
    rules = {r["id"]: r for r in to_sarif(server_report())["runs"][0]["tool"]["driver"]["rules"]}
    assert rules["MCPOT-003"]["properties"]["security-severity"] == "8.0"
    assert rules["MCPOT-003"]["defaultConfiguration"]["level"] == "error"
    assert rules["MCPOT-005"]["defaultConfiguration"]["level"] == "warning"
    assert "security-severity" not in rules["MCPOT-008"]["properties"]
    assert "AML.T0086" in rules["MCPOT-003"]["properties"]["tags"]


def test_sarif_fingerprints_are_stable() -> None:
    first = to_sarif(server_report())["runs"][0]["results"]
    second = to_sarif(server_report())["runs"][0]["results"]
    assert [r["partialFingerprints"] for r in first] == [r["partialFingerprints"] for r in second]


def test_cli_writes_valid_sarif(validator: Draft4Validator, tmp_path: Path) -> None:
    out = tmp_path / "mcpot.sarif"
    result = runner.invoke(
        app,
        [
            "audit",
            "server",
            "--stdio",
            fixture_command("poisoned_server"),
            "-f",
            "sarif",
            "-o",
            str(out),
        ],
    )
    assert result.exit_code == 1, result.output
    assert_valid(validator, json.loads(out.read_text(encoding="utf-8")))
