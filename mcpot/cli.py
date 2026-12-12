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
from rich.table import Table
from rich.text import Text

from mcpot import __version__
from mcpot.agenttrap.commands import agent_trap_app
from mcpot.audit.commands import audit_app, lock
from mcpot.audit.report import SEVERITY_STYLE, location_text, visible
from mcpot.clikit import console, error, load_rules_or_exit, print_wide
from mcpot.dashboard.commands import dashboard
from mcpot.engine import RuleSet, run_examples
from mcpot.rulecommands import rules_extract, rules_promote, rules_reject
from mcpot.ruletest import FixtureError, run_fixtures
from mcpot.trap.commands import trap_app

app = typer.Typer(
    name="mcpot",
    help="MCP honeypot and MCP security auditor.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
rules_app = typer.Typer(help="List, validate and manage detection rules.", no_args_is_help=True)
app.add_typer(audit_app, name="audit")
app.add_typer(trap_app, name="trap")
app.add_typer(agent_trap_app, name="agent-trap")
app.add_typer(rules_app, name="rules")
app.command("lock")(lock)
app.command("dashboard")(dashboard)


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


def _load_or_exit(paths: list[Path] | None, include_candidates: bool) -> RuleSet:
    return load_rules_or_exit(paths, include_candidates)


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
def rules_test(
    paths: RulePaths = None,
    include_candidates: IncludeCandidates = False,
    fixtures: Annotated[
        Path | None,
        typer.Option(
            "--fixtures",
            help="Also run every rule against the fixtures listed in DIR/fixtures.yaml "
            "(for example tests/fixtures). This runs the fixture servers: use only "
            "fixtures you trust.",
            metavar="DIR",
            file_okay=False,
            exists=True,
        ),
    ] = None,
) -> None:
    """Run every rule's inline examples, and optionally the fixtures; exits 1 on a failure."""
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
    fixture_errors = 0 if fixtures is None else _fixture_report(ruleset, fixtures)
    if failures or fixture_errors:
        raise typer.Exit(code=1)


def _fixture_report(ruleset: RuleSet, root: Path) -> int:
    """Print every fixture hit and the rules without one; returns the number of errors."""
    try:
        run = run_fixtures(root, list(ruleset))
    except FixtureError as exc:
        error(str(exc))
        return 1
    console.print()
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold")
    for column in ("RULE", "SEVERITY", "FIXTURE"):
        table.add_column(column, no_wrap=True)
    table.add_column("LOCATION", overflow="fold")
    table.add_column("MATCHED", overflow="fold", max_width=40)
    ordered = sorted(
        run.hits, key=lambda h: (h.finding.rule_id, h.fixture, location_text(h.finding))
    )
    for hit in ordered:
        finding = hit.finding
        table.add_row(
            Text(finding.rule_id),
            Text(finding.severity.value.upper(), style=SEVERITY_STYLE[finding.severity]),
            Text(hit.fixture),
            Text(location_text(finding)),
            Text(visible(finding.evidence[0].matched, identifier=True)[:120]),
        )
    print_wide(table, min_width=120)
    for fixture, message in run.errors:
        error(Text.assemble((fixture, "bold"), "  ", visible(message)))
    missed = [rule.id for rule in ruleset if rule.id not in run.rules_hit()]
    hit_count = len(ruleset) - len(missed)
    console.print(
        f"{len(run.hits)} hits from {len(run.scanned)} fixtures; "
        f"{hit_count} of {len(ruleset)} rules hit at least once"
    )
    if missed:
        console.print(Text("rules without fixture hits: " + ", ".join(missed)), soft_wrap=True)
    return len(run.errors)


rules_app.command("extract")(rules_extract)
rules_app.command("promote")(rules_promote)
rules_app.command("reject")(rules_reject)
