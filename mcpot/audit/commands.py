"""``mcpot audit server|config|exposure`` and ``mcpot lock``.

Exit codes: 0 nothing at or above ``--fail-on``; 1 findings at or above it;
2 the audit could not run completely (bad arguments, a server that could not
be scanned, an unreadable lockfile or config file).
"""

from __future__ import annotations

import json
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, NoReturn

import anyio
import typer
from rich import box
from rich.table import Table
from rich.text import Text

from mcpot.audit import config_scan, exposure, lockfile
from mcpot.audit.report import Report, count_line, print_findings, to_json, to_sarif, visible
from mcpot.audit.server_scan import DEFAULT_TIMEOUT, Snapshot, collect_all
from mcpot.audit.targets import (
    Target,
    http_target,
    parse_header,
    stdio_target,
    unique_labels,
)
from mcpot.clikit import console, err_console, error, load_rules_or_exit, warn
from mcpot.engine import EngineOptions, Finding, Rule, Severity, scan

audit_app = typer.Typer(
    help="Audit MCP servers, client configs and endpoints against the rules.",
    no_args_is_help=True,
)


class OutputFormat(StrEnum):
    TABLE = "table"
    JSON = "json"
    SARIF = "sarif"


class FailOn(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    NONE = "none"

    def threshold(self) -> Severity | None:
        return None if self is FailOn.NONE else Severity(self.value)


FormatOpt = Annotated[
    OutputFormat, typer.Option("--format", "-f", help="table for people, json or sarif for tools.")
]
OutputOpt = Annotated[
    Path | None,
    typer.Option("--output", "-o", help="Write the json or sarif report to this file."),
]
FailOnOpt = Annotated[
    FailOn,
    typer.Option("--fail-on", help="Exit 1 if any finding is at or above this severity."),
]
RulesOpt = Annotated[
    list[Path] | None,
    typer.Option("--rules", help="Rule files or directories instead of the bundled rules."),
]
CandidatesOpt = Annotated[
    bool, typer.Option("--include-candidates", help="Also load rules/candidates/.")
]
VerboseOpt = Annotated[
    bool, typer.Option("--verbose", "-v", help="Show remediation, MITRE IDs and scan notes.")
]
StdioOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--stdio", help='Launch a server over stdio, e.g. "npx -y pkg@1.2.3". Repeatable.'
    ),
]
HttpOpt = Annotated[
    list[str] | None,
    typer.Option("--http", help="Connect to a Streamable HTTP endpoint. Repeatable."),
]
HeaderOpt = Annotated[
    list[str] | None,
    typer.Option("--header", "-H", help='HTTP header for --http targets, "Name: value".'),
]
EnvOpt = Annotated[
    list[str] | None,
    typer.Option("--env", "-e", help="NAME=VALUE for --stdio servers. Repeatable."),
]
NameOpt = Annotated[
    str | None, typer.Option("--name", help="Label for the target (one target only).")
]
TimeoutOpt = Annotated[
    float, typer.Option("--timeout", help="Seconds to wait for each server.", min=1)
]


# ---------------------------------------------------------------------------
# Helpers


def _bad_usage(message: str) -> NoReturn:
    error(message)
    raise typer.Exit(code=2)


def _rules(
    paths: list[Path] | None, include_candidates: bool, fmt: OutputFormat, output: Path | None
) -> list[Rule]:
    """Check the output options, then load rules. Both happen before anything is contacted."""
    if output is not None and fmt is OutputFormat.TABLE:
        _bad_usage("--output needs --format json or --format sarif")
    return list(load_rules_or_exit(paths, include_candidates, exit_code=2))


def _headers(raw: list[str] | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in raw or []:
        try:
            name, value = parse_header(item)
        except ValueError as exc:
            _bad_usage(str(exc))
        headers[name] = value
    return headers


def _env(raw: list[str] | None) -> dict[str, str]:
    env: dict[str, str] = {}
    for item in raw or []:
        name, sep, value = item.partition("=")
        if not sep or not name:
            _bad_usage(f"--env must look like NAME=VALUE, got {name!r}")
        env[name] = value
    return env


def _targets(
    stdio: list[str] | None,
    http: list[str] | None,
    header: list[str] | None,
    env: list[str] | None,
    name: str | None,
) -> list[Target]:
    if not stdio and not http:
        _bad_usage("give at least one --stdio command or --http URL")
    if name and len(stdio or []) + len(http or []) > 1:
        _bad_usage("--name needs exactly one target")
    headers, variables = _headers(header), _env(env)
    targets: list[Target] = []
    try:
        targets += [stdio_target(line, env=variables, label=name) for line in stdio or []]
        targets += [http_target(url, headers=headers, label=name) for url in http or []]
    except ValueError as exc:
        _bad_usage(str(exc))
    return unique_labels(targets)


def _emit(report: Report, fmt: OutputFormat, output: Path | None) -> None:
    """Write a json or sarif report to ``output`` or stdout."""
    data = to_json(report) if fmt is OutputFormat.JSON else to_sarif(report)
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if output is None:
        sys.stdout.write(text)
        sys.stdout.flush()
        return
    try:
        output.write_text(text, encoding="utf-8", newline="\n")
    except OSError as exc:
        _bad_usage(f"could not write {output}: {exc.strerror or exc}")
    err_console.print(f"{fmt.value} report written to {output}")


def _finish(report: Report, fmt: OutputFormat, output: Path | None, verbose: bool) -> NoReturn:
    if fmt is OutputFormat.TABLE:
        print_findings(console, report.findings, lines=report.lines, verbose=verbose)
        if verbose:
            for note in report.notes:
                console.print(Text("note " + visible(note), style="dim"), soft_wrap=True)
        console.print(count_line(report.findings))
    else:
        _emit(report, fmt, output)
    for problem in report.errors:
        error(
            Text.assemble((visible(problem["target"]), "bold"), "  ", visible(problem["message"]))
        )
    if report.failing:
        threshold = report.fail_on.value if report.fail_on else ""
        err_console.print(f"{len(report.failing)} at or above {threshold}: exit 1")
        raise typer.Exit(code=1)
    raise typer.Exit(code=2 if report.errors else 0)


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, f.rule_id, f.location.display()))


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _snapshot_line(snap: Snapshot) -> Text:
    era = f"MCP {snap.protocol_version}"
    counts = ", ".join(
        [
            _plural(len(snap.tools), "tool"),
            _plural(len(snap.resources) + len(snap.resource_templates), "resource"),
            _plural(len(snap.prompts), "prompt"),
        ]
    )
    return Text.assemble(
        ("scanned ", "dim"),
        (visible(snap.source, identifier=True), "bold"),
        f"  {snap.transport}  {era}  {counts}",
    )


def _collect(targets: list[Target], timeout: float) -> tuple[list[Snapshot], list[Any]]:
    return anyio.run(lambda: collect_all(targets, timeout=timeout))


# ---------------------------------------------------------------------------
# audit server


@audit_app.command("server")
def audit_server(
    stdio: StdioOpt = None,
    http: HttpOpt = None,
    header: HeaderOpt = None,
    env: EnvOpt = None,
    name: NameOpt = None,
    lock: Annotated[
        Path | None, typer.Option("--lock", help="Report drift against this mcpot.lock.")
    ] = None,
    max_description: Annotated[
        int | None,
        typer.Option("--max-description", help="Characters before MCPOT-009 reports.", min=100),
    ] = None,
    timeout: TimeoutOpt = DEFAULT_TIMEOUT,
    fmt: FormatOpt = OutputFormat.TABLE,
    output: OutputOpt = None,
    fail_on: FailOnOpt = FailOn.HIGH,
    rules_path: RulesOpt = None,
    include_candidates: CandidatesOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """Connect to MCP servers, list what they offer and run every rule on it.

    Only discovery and list methods are sent: tools are never called.
    """
    rules = _rules(rules_path, include_candidates, fmt, output)
    targets = _targets(stdio, http, header, env, name)
    pinned = None
    if lock is not None:
        try:
            pinned = lockfile.read_lock(lock)
        except (OSError, ValueError) as exc:
            _bad_usage(f"cannot read lockfile: {getattr(exc, 'strerror', None) or exc}")
    snapshots, failures = _collect(targets, timeout)
    by_label = {t.label: t for t in targets}
    items = []
    for snap in snapshots:
        target = by_label[snap.source]
        endpoint = target.display if target.kind == "http" else None
        items.extend(snap.items(endpoint))
    options = EngineOptions(
        check_params={"oversized": {"max_chars": max_description}} if max_description else {}
    )
    findings = scan(rules, items, options)
    notes = [f"{s.source}: {note}" for s in snapshots for note in s.notes]
    if pinned is not None:
        drifts, lock_notes = lockfile.compare(pinned, snapshots)
        findings += lockfile.drift_findings(rules, drifts)
        notes += lock_notes
    report = Report(
        command="audit server",
        findings=_sorted(findings),
        rules=rules,
        fail_on=fail_on.threshold(),
        scanned=[
            {
                "label": s.source,
                "target": s.target,
                "transport": s.transport,
                "protocol_version": s.protocol_version,
                "era": s.era,
                "server_info": s.server_info,
                "counts": {
                    "tools": len(s.tools),
                    "resources": len(s.resources),
                    "resource_templates": len(s.resource_templates),
                    "prompts": len(s.prompts),
                },
            }
            for s in snapshots
        ],
        errors=[{"target": f.target.label, "message": f.message} for f in failures],
        notes=notes,
    )
    if fmt is OutputFormat.TABLE:
        for snap in snapshots:
            console.print(_snapshot_line(snap), soft_wrap=True)
        for note in notes:
            if "lockfile" in note:
                warn(visible(note))
        if snapshots:
            console.print()
    _finish(report, fmt, output, verbose)


# ---------------------------------------------------------------------------
# audit config


@audit_app.command("config")
def audit_config(
    path: Annotated[
        Path | None,
        typer.Argument(
            help="A config file, or a project folder to search. "
            "Default: your user-level client configs and the current folder.",
            show_default=False,
        ),
    ] = None,
    fmt: FormatOpt = OutputFormat.TABLE,
    output: OutputOpt = None,
    fail_on: FailOnOpt = FailOn.HIGH,
    rules_path: RulesOpt = None,
    include_candidates: CandidatesOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """Check MCP client config files for secrets, unpinned packages and risky servers.

    Reads the files only: no server in them is started or contacted.
    """
    rules = _rules(rules_path, include_candidates, fmt, output)
    if path is None:
        result = config_scan.scan_configs(config_scan.discover(Path.cwd()))
    elif path.exists():
        result = config_scan.scan_path(path)
    else:
        _bad_usage(f"{path}: no such file or folder")
    findings = scan(rules, result.items())
    files = {f.display: f for f in result.files}
    lines: dict[str, int] = {}
    for finding in findings:
        config = files.get(finding.location.source)
        if config is not None and finding.location.item:
            line = config.line_of(finding.location.item, finding.location.field)
            if line:
                lines[finding.fingerprint] = line
    report = Report(
        command="audit config",
        findings=_sorted(findings),
        rules=rules,
        fail_on=fail_on.threshold(),
        scanned=[
            {
                "path": f.display,
                "client": f.client,
                "servers": [s.name for s in f.servers],
            }
            for f in result.files
        ],
        errors=[{"target": e.display, "message": e.message} for e in result.errors],
        lines=lines,
        files={f.display: f.path for f in result.files},
    )
    if fmt is OutputFormat.TABLE:
        if not result.files and not result.errors:
            console.print("no MCP client config files found")
        for f in result.files:
            console.print(
                Text.assemble(
                    ("read ", "dim"),
                    (f.display, "bold"),
                    f"  {f.client}  {_plural(len(f.servers), 'server')}",
                ),
                soft_wrap=True,
            )
        if result.files:
            console.print()
    _finish(report, fmt, output, verbose)


# ---------------------------------------------------------------------------
# audit exposure

_STATUS_STYLE = {
    "exposed": "bold #FF4D4F",
    "protected": "#3FB950",
    "not_applicable": "dim",
    "inconclusive": "#F5C542",
}


@audit_app.command("exposure")
def audit_exposure(
    url: Annotated[str, typer.Argument(help="Streamable HTTP endpoint, e.g. https://host/mcp.")],
    header: HeaderOpt = None,
    timeout: Annotated[
        float, typer.Option("--timeout", help="Seconds to wait for each request.", min=1)
    ] = exposure.DEFAULT_TIMEOUT,
    fmt: FormatOpt = OutputFormat.TABLE,
    output: OutputOpt = None,
    fail_on: FailOnOpt = FailOn.HIGH,
    rules_path: RulesOpt = None,
    include_candidates: CandidatesOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """Probe an endpoint you own: auth, Origin validation and session checks.

    Read-only: sends discovery, handshake and list requests, never calls a tool.
    --header credentials are used only for the Origin and session probes.
    """
    warn(exposure.AUTHORIZATION_WARNING)
    rules = _rules(rules_path, include_candidates, fmt, output)
    try:
        http_target(url)
    except ValueError as exc:
        _bad_usage(str(exc))
    headers = _headers(header)
    result = anyio.run(lambda: exposure.probe(url, headers=headers, timeout=timeout))
    findings = result.findings(rules)
    report = Report(
        command="audit exposure",
        findings=_sorted(findings),
        rules=rules,
        fail_on=fail_on.threshold(),
        scanned=[
            {
                "url": result.url,
                "era": result.era,
                "protocol_version": result.protocol_version,
                "server_name": result.server_name,
                "probes": [
                    {"check": r.check, "status": r.status, "detail": r.detail}
                    for r in result.results
                ],
                "requests": result.requests,
            }
        ],
        errors=[{"target": result.label, "message": result.error}] if result.error else [],
    )
    if fmt is OutputFormat.TABLE:
        era = f"MCP {result.protocol_version}" if result.protocol_version else "MCP version unknown"
        console.print(
            Text.assemble(("probed ", "dim"), (result.url, "bold"), f"  {era}"), soft_wrap=True
        )
        table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold")
        table.add_column("CHECK", no_wrap=True)
        table.add_column("RESULT", no_wrap=True)
        table.add_column("DETAIL", overflow="fold")
        for r in result.results:
            table.add_row(
                Text(r.check),
                Text(r.status.replace("_", " ").upper(), style=_STATUS_STYLE[r.status]),
                Text(visible(r.detail)),
            )
        console.print(table)
        if verbose:
            for request in result.requests:
                console.print(Text("sent " + request, style="dim"))
        console.print()
    _finish(report, fmt, output, verbose)


# ---------------------------------------------------------------------------
# lock


def lock(
    stdio: StdioOpt = None,
    http: HttpOpt = None,
    header: HeaderOpt = None,
    env: EnvOpt = None,
    name: NameOpt = None,
    output: Annotated[
        Path, typer.Option("--output", "-o", help="Lockfile to write or update.")
    ] = Path("mcpot.lock"),
    timeout: TimeoutOpt = DEFAULT_TIMEOUT,
) -> None:
    """Pin the current tools of MCP servers in a lockfile (SHA-256 per tool).

    Later, `mcpot audit server --lock mcpot.lock` reports tools that were added,
    removed or changed. Servers already in the file and not given here are kept.
    """
    targets = _targets(stdio, http, header, env, name)
    base = None
    if output.exists():
        try:
            base = lockfile.read_lock(output)
        except (OSError, ValueError) as exc:
            _bad_usage(f"will not overwrite {output}: {getattr(exc, 'strerror', None) or exc}")
    snapshots, failures = _collect(targets, timeout)
    for failure in failures:
        error(
            Text.assemble((visible(failure.target.label), "bold"), "  ", visible(failure.message))
        )
    if not snapshots:
        raise typer.Exit(code=2)
    lockfile.write_lock(lockfile.build_lock(snapshots, base), output)
    for snap in snapshots:
        console.print(
            Text.assemble(
                ("locked ", "dim"),
                (visible(snap.source, identifier=True), "bold"),
                f"  {_plural(len(snap.tools), 'tool')}",
            ),
            soft_wrap=True,
        )
    kept = len(base.servers.keys() - {s.source for s in snapshots}) if base else 0
    suffix = f", kept {_plural(kept, 'other server')}" if kept else ""
    console.print(f"wrote {output}{suffix}")
    raise typer.Exit(code=2 if failures else 0)
