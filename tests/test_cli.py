from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from mcpot import __version__
from mcpot.cli import app

runner = CliRunner(env={"COLUMNS": "200"})


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"mcpot {__version__}"


def test_rules_list_shows_bundled_rules() -> None:
    result = runner.invoke(app, ["rules", "list"])
    assert result.exit_code == 0, result.output
    assert "MCPOT-001" in result.stdout
    assert "hidden-instructions" in result.stdout


def test_rules_validate_ok() -> None:
    result = runner.invoke(app, ["rules", "validate"])
    assert result.exit_code == 0, result.output
    assert "rule" in result.stdout and "valid" in result.stdout


def test_rules_validate_reports_every_problem(
    rule_data: Callable[..., dict[str, Any]], write_rule: Callable[..., Path]
) -> None:
    write_rule(rule_data(id="MCPOT-901", name="first", severity="urgent"))
    path = write_rule(rule_data(id="MCPOT-902", name="second", mapping={"atlas": ["AML.T0999"]}))
    result = runner.invoke(app, ["rules", "validate", str(path.parent)])
    assert result.exit_code == 1
    assert "MCPOT-901-first.yaml" in result.output
    assert "AML.T0999" in result.output
    assert "2 problems found" in result.output


def test_untrusted_text_is_not_rendered_as_markup(
    rule_data: Callable[..., dict[str, Any]], write_rule: Callable[..., Path]
) -> None:
    path = write_rule(rule_data(targets=["[bold red]not.markup[/]"]))
    result = runner.invoke(app, ["rules", "validate", str(path)])
    assert result.exit_code == 1
    assert "[bold red]not.markup[/]" in result.output
