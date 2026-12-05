"""Command-line interface.

Anything printed here may contain text from untrusted servers or trap
visitors, so dynamic values go through ``rich.text.Text`` and are never
parsed as Rich markup.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from mcpot import __version__
from mcpot.engine import RuleLoadError, RuleSet, Severity, load_rules, run_examples

SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold #FF4D4F",
    Severity.HIGH: "bold #FF8A3D",
    Severity.MEDIUM: "#F5C542",
    Severity.LOW: "#4DA3FF",
    Severity.INFO: "#C9D1D9",
}

console = Console(highlight=False)
err_console = Console(stderr=True, highlight=False)

app = typer.Typer(
    name="mcpot",
    help="MCP honeypot and MCP security auditor.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
rules_app = typer.Typer(help="List, validate and manage detection rules.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")


def _show_version(value: bool) -> None:
    if value:
        console.print(f"mcpot {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_show_version, is_eager=True, help="Show the version and exit."
        ),
    ] = False,
) -> None:
    """MCP honeypot and MCP security auditor."""


RulePaths = Annotated[
    list[Path] | None,
    typer.Argument(
        help="Rule files or directories. Default: the bundled rules.", show_default=False
    ),
]
IncludeCandidates = Annotated[
    bool, typer.Option("--include-candidates", help="Also load rules/candidates/.")
]


def _display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def _load_or_exit(paths: list[Path] | None, include_candidates: bool) -> RuleSet:
    try:
        return load_rules(paths or None, include_candidates=include_candidates)
    except RuleLoadError as exc:
        for error in exc.errors:
            err_console.print(
                Text.assemble(
                    ("error ", "bold #FF4D4F"),
                    (_display_path(error.path), "bold"),
                    "  ",
                    error.message,
                ),
                soft_wrap=True,
            )
        noun = "problem" if len(exc.errors) == 1 else "problems"
        err_console.print(f"{len(exc.errors)} {noun} found")
        raise typer.Exit(code=1) from None


@rules_app.command("list")
def rules_list(paths: RulePaths = None, include_candidates: IncludeCandidates = False) -> None:
    """List loaded rules with their severity, targets and MITRE mapping."""
    ruleset = _load_or_exit(paths, include_candidates)
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold")
    for column in ("ID", "NAME", "SEVERITY", "STATUS"):
        table.add_column(column, no_wrap=True)
    for column in ("TARGETS", "ATLAS", "ATT&CK"):
        table.add_column(column, overflow="fold")
    for rule in ruleset:
        table.add_row(
            Text(rule.id),
            Text(rule.name),
            Text(rule.severity.value.upper(), style=SEVERITY_STYLE[rule.severity]),
            Text(rule.status.value),
            Text(", ".join(rule.targets)),
            Text(" ".join(rule.mapping.atlas)),
            Text(" ".join(rule.mapping.attack)),
        )
    console.print(table)
    noun = "rule" if len(ruleset) == 1 else "rules"
    console.print(f"{len(ruleset)} {noun} loaded")


@rules_app.command("validate")
def rules_validate(paths: RulePaths = None, include_candidates: IncludeCandidates = False) -> None:
    """Validate rule files; exits 1 and lists every problem if any file is invalid."""
    ruleset = _load_or_exit(paths, include_candidates)
    noun = "rule" if len(ruleset) == 1 else "rules"
    console.print(Text.assemble(("ok ", "bold"), f"{len(ruleset)} {noun} valid"))


@rules_app.command("test")
def rules_test(paths: RulePaths = None, include_candidates: IncludeCandidates = False) -> None:
    """Run every rule's inline examples; exits 1 if any case does not behave as declared."""
    ruleset = _load_or_exit(paths, include_candidates)
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold")
    for column in ("ID", "NAME", "MATCH", "NO_MATCH", "RESULT"):
        table.add_column(column, no_wrap=True)
    failures = []
    untested = 0
    for rule in ruleset:
        results = run_examples(rule)
        if not results:
            untested += 1
            table.add_row(Text(rule.id), Text(rule.name), "-", "-", Text("no examples"))
            continue
        bad = [r for r in results if not r.passed]
        failures.extend(bad)
        positives = [r for r in results if r.expect_match]
        negatives = [r for r in results if not r.expect_match]
        table.add_row(
            Text(rule.id),
            Text(rule.name),
            f"{sum(r.passed for r in positives)}/{len(positives)}",
            f"{sum(r.passed for r in negatives)}/{len(negatives)}",
            Text("FAIL", style="bold #FF4D4F") if bad else Text("pass"),
        )
    console.print(table)
    for failure in failures:
        expected = "should match" if failure.expect_match else "should not match"
        console.print(
            Text.assemble(
                ("FAIL ", "bold #FF4D4F"), f"{failure.rule_id} {expected}: ", failure.case
            ),
            soft_wrap=True,
        )
    noun = "rule" if len(ruleset) == 1 else "rules"
    summary = f"{len(ruleset)} {noun}, {len(failures)} failing cases"
    if untested:
        summary += f", {untested} without examples"
    console.print(summary)
    if failures:
        raise typer.Exit(code=1)
