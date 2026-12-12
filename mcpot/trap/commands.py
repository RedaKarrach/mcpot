"""``mcpot trap serve|personas|sessions|show|classify|export|token|purge``.

Everything these commands print about sessions was sent by trap visitors.
It goes through :func:`mcpot.audit.report.visible` and ``rich.text.Text``,
so escape sequences and Rich markup in a user agent stay inert.
"""

from __future__ import annotations

import json
import statistics
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer
from pydantic import ValidationError
from rich import box
from rich.table import Table
from rich.text import Text

from mcpot.audit.report import visible
from mcpot.clikit import console, display_path, error, load_rules_or_exit, print_wide
from mcpot.trap.classifier import (
    MAX_EVENTS,
    Classification,
    classify_pending,
    classify_stored,
)
from mcpot.trap.config import TrapConfig, load_secret
from mcpot.trap.detect import rescan, trap_rules
from mcpot.trap.honeytokens import Minter
from mcpot.trap.personas import PERSONAS, get_persona
from mcpot.trap.store import Store

if TYPE_CHECKING:
    from mcpot.engine import Rule

trap_app = typer.Typer(
    help="Run the MCP honeypot and AI-canary portal, and read what it caught.",
    no_args_is_help=True,
)

DataDirOpt = Annotated[
    Path,
    typer.Option("--data-dir", envvar="MCPOT_DATA_DIR", help="Where trap.db and secret.key live."),
]
_DEFAULT_DATA = Path("data")
RulesOpt = Annotated[
    list[Path] | None,
    typer.Option(
        "--rules",
        help="Rule files or directories instead of the bundled rules (trap.* targets are used).",
    ),
]


def _when(ts: float | None) -> str:
    if ts is None:
        return "-"
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d %H:%M:%S")


def open_store(data_dir: Path, *, readonly: bool = True) -> Store:
    path = data_dir / "trap.db"
    if not path.exists():
        error(f"no trap database at {display_path(path)}; start one with `mcpot trap serve`")
        raise typer.Exit(code=2)
    return Store(path, readonly=readonly)


def _trap_rules(paths: list[Path] | None) -> tuple[Rule, ...]:
    rules = trap_rules(load_rules_or_exit(paths, False, exit_code=2))
    if not rules:
        error("none of these rules reads a trap.* target")
        raise typer.Exit(code=2)
    return rules


def _session_id(store: Store, prefix: str) -> str:
    matches = store.find_sessions(prefix.strip().lower())
    if len(matches) != 1:
        problem = "no session" if not matches else f"{len(matches)} sessions"
        error(f"{problem} starting with {prefix!r}")
        raise typer.Exit(code=2)
    return matches[0]


def _fail(exc: ValidationError) -> typer.Exit:
    for err in exc.errors(include_url=False):
        field = ".".join(str(p) for p in err["loc"]) or "config"
        error(f"{field}: {err['msg']}")
    return typer.Exit(code=2)


@trap_app.command("serve")
def serve(
    host: Annotated[
        str,
        typer.Option(
            envvar="MCPOT_TRAP_HOST",
            help="Address to bind. 0.0.0.0 belongs in a container behind the reverse proxy.",
        ),
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option(envvar="MCPOT_TRAP_PORT")] = 8080,
    data_dir: DataDirOpt = _DEFAULT_DATA,
    persona: Annotated[
        str,
        typer.Option(envvar="MCPOT_PERSONA", help=f"One of: {', '.join(PERSONAS)}."),
    ] = "devops",
    public_url: Annotated[
        str | None,
        typer.Option(
            envvar="MCPOT_PUBLIC_URL",
            help="Public base URL, e.g. https://portal.example.com. Honeytoken URLs point here.",
        ),
    ] = None,
    org_name: Annotated[
        str, typer.Option(envvar="MCPOT_ORG_NAME", help="Team name shown on the fake portal.")
    ] = "Platform Engineering",
    retention_days: Annotated[
        int, typer.Option(envvar="MCPOT_RETENTION_DAYS", help="Delete events older than this.")
    ] = 30,
    max_body: Annotated[
        int, typer.Option(envvar="MCPOT_MAX_BODY_BYTES", help="Larger request bodies get 413.")
    ] = 64 * 1024,
    rate: Annotated[
        float, typer.Option(envvar="MCPOT_RATE", help="Requests per second per client address.")
    ] = 5.0,
    burst: Annotated[int, typer.Option(envvar="MCPOT_BURST", help="Rate limit burst size.")] = 60,
    trusted_proxies: Annotated[
        str,
        typer.Option(
            envvar="MCPOT_TRUSTED_PROXIES",
            help="Comma-separated addresses or CIDRs whose X-Forwarded-For is believed.",
        ),
    ] = "",
    jsonl: Annotated[
        bool,
        typer.Option(envvar="MCPOT_JSONL", help="Also write events.jsonl, rotated daily."),
    ] = True,
    tool_canary: Annotated[
        bool,
        typer.Option(
            envvar="MCPOT_TOOL_CANARY",
            help="Append the identify-yourself canary to one MCP tool description. "
            "Off by default: an audit of the trap then reports it, as it should.",
        ),
    ] = False,
    rules_path: RulesOpt = None,
) -> None:
    """Run the trap: a fake MCP server at /mcp and the AI-canary portal at /."""
    import uvicorn

    from mcpot.trap.app import create_app

    try:
        config = TrapConfig.model_validate(
            {
                "host": host,
                "port": port,
                "data_dir": data_dir,
                "persona": persona,
                "public_url": public_url,
                "org_name": org_name,
                "retention_days": retention_days,
                "max_body_bytes": max_body,
                "rate_per_second": rate,
                "burst": burst,
                "trusted_proxies": trusted_proxies,
                "jsonl": jsonl,
                "tool_canary": tool_canary,
            }
        )
        chosen = get_persona(config.persona)
        secret = load_secret(config)
    except ValidationError as exc:
        raise _fail(exc) from None
    except (ValueError, OSError) as exc:
        error(str(exc))
        raise typer.Exit(code=2) from None
    if secret is None:  # load_secret creates a missing key, so this does not happen
        error("no instance secret")
        raise typer.Exit(code=2)
    rules = _trap_rules(rules_path)
    app = create_app(config, secret, rules=rules)
    console.print(
        Text.assemble(
            ("trap ", "bold"),
            f"http://{config.host}:{config.port}/mcp  ",
            f"persona {chosen.key} ({chosen.server_name} {chosen.server_version}, "
            f"{len(chosen.tools)} tools)  ",
            f"rules {len(rules)}  ",
            f"data {display_path(config.db_path)}  retention {config.retention_days}d",
        ),
        soft_wrap=True,
    )
    uvicorn.run(
        app,
        host=config.host,
        port=config.port,
        log_level="warning",
        access_log=False,
        proxy_headers=False,
        server_header=True,
        timeout_keep_alive=5,
        limit_concurrency=256,
    )


@trap_app.command("personas")
def personas() -> None:
    """List the server identities the trap can impersonate."""
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold")
    for column in ("PERSONA", "SERVER", "TOOLS", "DESCRIPTION"):
        table.add_column(column, overflow="fold")
    for persona in PERSONAS.values():
        table.add_row(
            persona.key,
            f"{persona.server_name} {persona.server_version}",
            ", ".join(str(t["name"]) for t in persona.tools),
            persona.summary,
        )
    console.print(table)


@trap_app.command("sessions")
def sessions(
    data_dir: DataDirOpt = _DEFAULT_DATA,
    limit: Annotated[int, typer.Option(min=1, max=10_000)] = 25,
    hours: Annotated[
        float | None, typer.Option(help="Only sessions active in the last N hours.")
    ] = None,
    as_json: Annotated[
        bool, typer.Option("--json", help="One JSON object per session and line, for scripts.")
    ] = False,
) -> None:
    """List recent visitor sessions, newest first."""
    store = open_store(data_dir)
    since = time.time() - hours * 3600 if hours else None
    rows = store.sessions(limit=limit, since=since)
    if as_json:
        # ensure_ascii escapes control characters, so visitor text stays inert.
        for row in rows:
            typer.echo(json.dumps(row, ensure_ascii=True, sort_keys=True))
        return
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold")
    for column in ("LAST SEEN (UTC)", "SESSION", "SOURCE", "CLASS"):
        table.add_column(column, no_wrap=True)
    table.add_column("CLIENT", no_wrap=True)
    for column in ("EVENTS", "TOOLS", "TOKENS"):
        table.add_column(column, justify="right", no_wrap=True)
    table.add_column("SEVERITY", no_wrap=True)
    table.add_column("ATLAS", overflow="fold")
    for row in rows:
        client = row["client_name"] or row["user_agent"] or "-"
        if row["client_name"] and row["client_version"]:
            client = f"{row['client_name']} {row['client_version']}"
        table.add_row(
            _when(row["last_seen"]),
            row["id"][:8],
            Text(visible(row["source_ip"])),
            _class_text(row["label"], row["confidence"]),
            Text(visible(client)[:32]),
            str(row["event_count"]),
            str(row["tool_calls"]),
            str(row["token_hits"]) if row["token_hits"] else "-",
            row["severity"] or "-",
            ", ".join(row["atlas"]) or "-",
        )
    print_wide(table, min_width=150)
    noun = "session" if len(rows) == 1 else "sessions"
    console.print(f"{len(rows)} {noun}")


def _class_text(label: str | None, confidence: float | None) -> str:
    if not label:
        return "-"
    return label if label == "unknown" else f"{label} {confidence or 0:.2f}"


def _print_classification(result: Classification, events: int) -> None:
    console.print(
        Text.assemble(
            ("class ", "bold"),
            _class_text(result.label, result.confidence),
            f"  from {events} {'event' if events == 1 else 'events'}",
        )
    )
    table = Table(box=None, show_header=False, pad_edge=False, padding=(0, 2, 0, 2))
    for justify in ("right", "left", "left", "left"):
        table.add_column(justify=justify, no_wrap=justify == "right")
    for signal in result.signals:
        table.add_row(
            f"+{signal.weight:.2f}" if signal.label else "",
            signal.label or "-",
            signal.name,
            Text(visible(signal.detail)),
        )
    console.print(table)


def _args_preview(value: Any, limit: int = 80) -> str:
    if value is None:
        return ""
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return text if len(text) <= limit else text[: limit - 3] + "..."


@trap_app.command("show")
def show(
    session: Annotated[str, typer.Argument(help="Session id or a unique prefix of it.")],
    data_dir: DataDirOpt = _DEFAULT_DATA,
) -> None:
    """Show one session: its requests in order with relative timing, tokens and hits."""
    store = open_store(data_dir)
    session_id = _session_id(store, session)
    info = store.session(session_id) or {}
    events = store.events(session_id)
    start = events[0]["ts"] if events else info.get("first_seen", 0.0)
    console.print(
        Text.assemble(
            ("session ", "bold"),
            session_id,
            "  source ",
            visible(info.get("source_ip", "")),
            "  first seen ",
            _when(info.get("first_seen")),
            "  events ",
            str(len(events)),
        ),
        soft_wrap=True,
    )
    console.print(
        Text.assemble("user agent ", visible(info.get("user_agent") or "-")), soft_wrap=True
    )
    steps = [
        f"{e['rpc_method']} {e['tool_name']}" if e["tool_name"] else e["rpc_method"]
        for e in events
        if e["rpc_method"]
    ]
    if steps:
        console.print(Text.assemble("methods ", visible(" -> ".join(steps))), soft_wrap=True)
    if info.get("atlas") or info.get("attack"):
        console.print(
            Text.assemble(
                ("mitre ", "bold"),
                "ATLAS ",
                ", ".join(info.get("atlas") or ["-"]),
                "  ATT&CK ",
                ", ".join(info.get("attack") or ["-"]),
            ),
            soft_wrap=True,
        )
    _print_classification(classify_stored(store, session_id), min(len(events), MAX_EVENTS))
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold")
    for column in ("TIME", "REQUEST", "STATUS", "KIND", "RULES", "DETAIL"):
        table.add_column(column, no_wrap=column not in ("DETAIL", "RULES"), overflow="fold")
    for event in events:
        detail = event["rpc_method"] or ""
        if event["tool_name"]:
            detail += f" {event['tool_name']} {_args_preview(event['tool_args'])}"
        elif event["tool_args"] is not None:
            detail += f" {_args_preview(event['tool_args'])}"
        if event["client_name"]:
            detail += f"  client={event['client_name']} {event['client_version'] or ''}".rstrip()
        if event["canary"]:
            detail += (
                f"canary={event['canary']} model={event['canary_model'] or '-'}"
                f" framework={event['canary_framework'] or '-'}"
            )
        request = f"{event['http_method']} {event['path']}"
        if event["query"]:
            request += f"?{event['query']}"
        table.add_row(
            f"+{event['ts'] - start:.2f}s",
            Text(visible(request)[:60]),
            str(event["status"]),
            event["kind"],
            " ".join(f["rule_id"] for f in event["findings"]) or "-",
            Text(visible(detail.strip())),
        )
    print_wide(table, min_width=120)
    found = [(event, f) for event in events for f in event["findings"] if f["severity"] != "info"]
    if found:
        console.print(Text("findings", style="bold"))
        listing = Table(box=None, show_header=False, pad_edge=False, padding=(0, 2, 0, 2))
        for _ in range(5):
            listing.add_column(no_wrap=True)
        for event, finding in found:
            listing.add_row(
                f"+{event['ts'] - start:.2f}s",
                finding["rule_id"],
                finding["severity"],
                Text(visible(finding["field"])),
                Text(visible(finding["matched"])[:80]),
            )
        print_wide(listing, min_width=120)
    tokens = store.tokens(session_id)
    if tokens:
        console.print(Text("honeytokens served", style="bold"))
        for token in tokens:
            console.print(f"  {token['token']}  {token['kind']}  {_when(token['issued_at'])}")
    hits = store.token_hits(session_id=session_id)
    if hits:
        console.print(Text("honeytoken hits", style="bold"))
        for hit in hits:
            console.print(
                f"  {hit['token']}  issued to {(hit['issued_to'] or 'unknown')[:8]}"
                f"  used by {hit['session_id'][:8]}  in {hit['location']}  {_when(hit['ts'])}"
            )


@trap_app.command("classify")
def classify(
    data_dir: DataDirOpt = _DEFAULT_DATA,
    every: Annotated[
        bool, typer.Option("--all", help="Classify every session again, not only changed ones.")
    ] = False,
    rescan_rules: Annotated[
        bool,
        typer.Option(
            "--rescan", help="First run the trap rules again on every stored event (implies --all)."
        ),
    ] = False,
    rules_path: RulesOpt = None,
) -> None:
    """Label sessions now. A running trap does this every 30 seconds on its own."""
    store = open_store(data_dir, readonly=False)
    if rescan_rules:
        rules = _trap_rules(rules_path)
        events, findings = rescan(store, rules)
        console.print(f"rescanned {events} events with {len(rules)} rules: {findings} findings")
    done = classify_pending(store, time.time(), everything=every or rescan_rules)
    counts: dict[str, list[float]] = {}
    for _session, result in done:
        counts.setdefault(result.label, []).append(result.confidence)
    if counts:
        table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold")
        table.add_column("CLASS", no_wrap=True)
        table.add_column("SESSIONS", justify="right")
        table.add_column("MEDIAN CONFIDENCE", justify="right")
        for label, values in sorted(counts.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            median = statistics.median(values)
            table.add_row(label, str(len(values)), "-" if label == "unknown" else f"{median:.2f}")
        console.print(table)
    noun = "session" if len(done) == 1 else "sessions"
    console.print(f"classified {len(done)} {noun}")


@trap_app.command("export")
def export(
    output: Annotated[Path, typer.Option("--output", "-o", help="JSON-lines file to write.")],
    data_dir: DataDirOpt = _DEFAULT_DATA,
    session: Annotated[
        str | None, typer.Option(help="Only this session (id or unique prefix).")
    ] = None,
) -> None:
    """Write events as JSON lines, the same shape as events.jsonl."""
    store = open_store(data_dir)
    session_id = _session_id(store, session) if session else None
    events = store.events(session_id, limit=10_000_000)
    with output.open("w", encoding="utf-8", newline="\n") as handle:
        for event in events:
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")
    console.print(f"{len(events)} events written to {display_path(output)}")


@trap_app.command("token")
def token(
    value: Annotated[str, typer.Argument(help="A token, or any text containing one.")],
    data_dir: DataDirOpt = _DEFAULT_DATA,
) -> None:
    """Check whether text contains a honeytoken from this trap, and who it was served to."""
    config = TrapConfig(data_dir=data_dir)
    try:
        secret = load_secret(config, create=False)
    except ValueError as exc:
        error(str(exc))
        raise typer.Exit(code=2) from None
    if secret is None:
        error(f"no instance secret in {display_path(config.secret_path)} or MCPOT_TRAP_SECRET")
        raise typer.Exit(code=2)
    found = Minter(secret).find(value)
    if not found:
        console.print("no honeytoken from this instance in the given text")
        raise typer.Exit(code=1)
    store = open_store(data_dir) if config.db_path.exists() else None
    for token_id in found:
        record = store.token(token_id) if store else None
        if record is None:
            console.print(f"{token_id}  valid for this instance, issue record not found (purged?)")
            continue
        console.print(
            f"{token_id}  {record['kind']}  served to session {record['session_id']}"
            f"  at {_when(record['issued_at'])} (event {record['event_id']})"
        )
        for hit in store.token_hits(token=token_id) if store else []:
            console.print(
                f"  used by session {hit['session_id']} at {_when(hit['ts'])} in {hit['location']}"
            )


@trap_app.command("purge")
def purge(
    data_dir: DataDirOpt = _DEFAULT_DATA,
    older_than: Annotated[
        int | None, typer.Option("--older-than", min=0, help="Delete events older than N days.")
    ] = None,
    wipe: Annotated[bool, typer.Option("--all", help="Delete every recorded event.")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Confirm --all.")] = False,
) -> None:
    """Delete recorded data now, instead of waiting for the retention run."""
    if (older_than is None) == (not wipe):
        error("give exactly one of --older-than DAYS or --all")
        raise typer.Exit(code=2)
    path = data_dir / "trap.db"
    if not path.exists():
        error(f"no trap database at {display_path(path)}")
        raise typer.Exit(code=2)
    store = Store(path)
    if not wipe:
        result = store.purge(time.time() - (older_than or 0) * 86_400)
        console.print(f"removed {result.events} events and {result.sessions} sessions")
        console.print("events.jsonl keeps its own daily files; they expire after --retention-days")
        return
    if not yes:
        error("--all deletes every session, event and honeytoken record; add --yes to confirm")
        raise typer.Exit(code=2)
    result = store.wipe()
    store.close()
    removed_logs = 0
    for log_file in sorted(data_dir.glob("events.jsonl*")):
        try:
            log_file.unlink()
            removed_logs += 1
        except OSError as exc:
            error(f"could not delete {display_path(log_file)}: {exc.strerror}; stop the trap first")
    console.print(
        f"removed {result.events} events, {result.sessions} sessions and {removed_logs} log files"
    )
