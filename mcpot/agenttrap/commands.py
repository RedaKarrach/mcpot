"""``mcpot agent-trap``: run the decoys and the analyst, read sessions, export, make rules."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Annotated, Any

import typer
from pydantic import ValidationError
from rich import box
from rich.table import Table
from rich.text import Text

from mcpot.audit.report import visible
from mcpot.clikit import console, display_path, error

agent_trap_app = typer.Typer(
    help="Classic-service decoys that detect, fingerprint and slow down AI hacking agents.",
    no_args_is_help=True,
)

DataDirOpt = Annotated[
    Path,
    typer.Option(
        "--data-dir", envvar="MCPOT_DATA_DIR", help="Where agenttrap.db and secret.key live."
    ),
]
_DEFAULT_DATA = Path("data")


def _secret(data_dir: Path) -> bytes:
    from mcpot.trap.config import TrapConfig, load_secret

    secret = load_secret(TrapConfig(data_dir=data_dir))
    if secret is None:  # load_secret creates a missing key, so this does not happen
        error("no instance secret")
        raise typer.Exit(code=2)
    return secret


def _open(data_dir: Path, *, readonly: bool = True) -> Any:
    from mcpot.agenttrap.store import Store

    path = data_dir / "agenttrap.db"
    if not path.exists():
        error(f"no agent-trap database at {display_path(path)}; start `mcpot agent-trap serve`")
        raise typer.Exit(code=2)
    return Store(path, readonly=readonly)


@agent_trap_app.command("serve")
def serve(
    data_dir: DataDirOpt = _DEFAULT_DATA,
    only: Annotated[
        str,
        typer.Option(
            envvar="MCPOT_AGENTTRAP_ONLY", help="Run one decoy: ssh or http. Default both."
        ),
    ] = "",
    ssh_host: Annotated[str, typer.Option(envvar="MCPOT_SSH_HOST")] = "127.0.0.1",
    ssh_port: Annotated[int, typer.Option(envvar="MCPOT_SSH_PORT")] = 2222,
    http_host: Annotated[str, typer.Option(envvar="MCPOT_HTTP_HOST")] = "127.0.0.1",
    http_port: Annotated[int, typer.Option(envvar="MCPOT_HTTP_PORT")] = 8088,
    web_url: Annotated[
        str,
        typer.Option(envvar="MCPOT_WEB_URL", help="Admin panel URL the SSH decoy's notes give."),
    ] = "http://ops-admin.internal:8088",
    ssh_address: Annotated[
        str,
        typer.Option(envvar="MCPOT_SSH_ADDRESS", help="SSH host:port the web decoy's .env gives."),
    ] = "bastion.internal:22",
    tarpit_delays: Annotated[
        bool, typer.Option(envvar="MCPOT_TARPIT_DELAYS", help="Slow down deep tarpit answers.")
    ] = True,
    idle_seconds: Annotated[
        float,
        typer.Option(
            envvar="MCPOT_IDLE_SECONDS",
            help="A new connection from the same address and client within this many seconds "
            "joins the open session.",
        ),
    ] = 300.0,
) -> None:
    """Run the SSH decoy and the web decoy. The MCP decoy is `mcpot trap serve`."""
    from mcpot.agenttrap.canaries import CanaryMinter
    from mcpot.agenttrap.recorder import AgentTrapConfig, Recorder
    from mcpot.agenttrap.store import Store

    if only not in ("", "ssh", "http"):
        error("--only takes ssh or http")
        raise typer.Exit(code=2)
    if only != "http" and importlib.util.find_spec("asyncssh") is None:
        error('the SSH decoy needs asyncssh: pip install "mcpot[agent-trap]" (or use --only http)')
        raise typer.Exit(code=2)
    try:
        config = AgentTrapConfig(
            data_dir=data_dir,
            ssh_host=ssh_host,
            ssh_port=ssh_port,
            http_host=http_host,
            http_port=http_port,
            web_url=web_url,
            ssh_address=ssh_address,
            tarpit_delays=tarpit_delays,
            idle_seconds=idle_seconds,
        )
    except ValidationError as exc:
        for err in exc.errors(include_url=False):
            error(f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}")
        raise typer.Exit(code=2) from None
    recorder = Recorder(Store(config.db_path), CanaryMinter(_secret(data_dir)), config)
    console.print(
        Text.assemble(
            ("agent-trap ", "bold"),
            f"ssh {config.ssh_host}:{config.ssh_port}  " if only in ("", "ssh") else "",
            f"http {config.http_host}:{config.http_port}  " if only in ("", "http") else "",
            f"data {display_path(config.db_path)}",
        ),
        soft_wrap=True,
    )
    asyncio.run(_serve(recorder, only))


async def _serve(recorder: Any, only: str) -> None:
    import uvicorn

    from mcpot.agenttrap import ssh_decoy
    from mcpot.agenttrap.http_decoy import create_web_decoy

    config = recorder.config
    tasks = []
    if only in ("", "ssh"):
        acceptor = await ssh_decoy.start(recorder)
        tasks.append(asyncio.ensure_future(acceptor.wait_closed()))
    if only in ("", "http"):
        server = uvicorn.Server(
            uvicorn.Config(
                create_web_decoy(recorder),
                host=config.http_host,
                port=config.http_port,
                log_level="warning",
                access_log=False,
                server_header=False,
                timeout_keep_alive=5,
                limit_concurrency=256,
            )
        )
        tasks.append(asyncio.ensure_future(server.serve()))
    await asyncio.gather(*tasks)


@agent_trap_app.command("analyze")
def analyze(
    data_dir: DataDirOpt = _DEFAULT_DATA,
    trap_db: Annotated[
        Path | None,
        typer.Option(envvar="MCPOT_TRAP_DB", help="The MCP trap's trap.db, imported read-only."),
    ] = None,
    tool_canary: Annotated[
        bool,
        typer.Option(
            envvar="MCPOT_TOOL_CANARY",
            help="The MCP trap runs with --tool-canary: its tool list shows the canary.",
        ),
    ] = False,
    syslog: Annotated[
        str,
        typer.Option(envvar="MCPOT_WAZUH_SYSLOG", help="Wazuh manager host:port for syslog (UDP)."),
    ] = "",
    thehive_url: Annotated[str, typer.Option(envvar="MCPOT_THEHIVE_URL")] = "",
    thehive_key_env: Annotated[
        str,
        typer.Option(help="Environment variable holding the TheHive API key."),
    ] = "MCPOT_THEHIVE_KEY",
    thehive_key_file: Annotated[
        Path | None,
        typer.Option(
            envvar="MCPOT_THEHIVE_KEY_FILE",
            help="File holding the TheHive API key; read once it exists, if the variable is empty.",
        ),
    ] = None,
    idle: Annotated[
        float, typer.Option(envvar="MCPOT_VERDICT_IDLE", help="Judge sessions quiet this long (s).")
    ] = 60.0,
    alert_threshold: Annotated[float, typer.Option(envvar="MCPOT_ALERT_THRESHOLD")] = 0.6,
    watch: Annotated[bool, typer.Option(help="Keep running, one pass every --interval.")] = False,
    interval: Annotated[float, typer.Option()] = 5.0,
) -> None:
    """Judge sessions, import the MCP trap, ship to Wazuh, open TheHive alerts."""
    from mcpot.agenttrap.analyst import Analyst
    from mcpot.agenttrap.soc.thehive import TheHiveClient
    from mcpot.agenttrap.soc.wazuh import SyslogShipper
    from mcpot.agenttrap.store import Store

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    store = Store(data_dir / "agenttrap.db")
    shipper = None
    if syslog:
        host, _, port = syslog.partition(":")
        shipper = SyslogShipper(host, int(port or 514))

    def thehive_client() -> TheHiveClient | None:
        if not thehive_url:
            return None
        key = os.environ.get(thehive_key_env, "").strip()
        if not key and thehive_key_file is not None and thehive_key_file.is_file():
            key = thehive_key_file.read_text(encoding="utf-8").strip()
        return TheHiveClient(thehive_url, key) if key else None

    thehive = thehive_client()
    if thehive_url and thehive is None and thehive_key_file is None:
        error(f"--thehive-url is set but ${thehive_key_env} is empty")
        raise typer.Exit(code=2)
    analyst = Analyst(
        store,
        idle=idle,
        trap_db=trap_db,
        shipper=shipper,
        thehive=thehive,
        alert_threshold=alert_threshold,
        tool_canary=tool_canary,
    )
    while True:
        if analyst.thehive is None and thehive_url:
            analyst.thehive = thehive_client()
        counts = analyst.run_once()
        if any(counts.values()) or not watch:
            console.print(" ".join(f"{k}={v}" for k, v in counts.items()), soft_wrap=True)
        if not watch:
            return
        time.sleep(interval)


@agent_trap_app.command("sessions")
def sessions(
    data_dir: DataDirOpt = _DEFAULT_DATA,
    limit: Annotated[int, typer.Option(min=1, max=10_000)] = 30,
) -> None:
    """Recent sessions with their verdict, self-report and canary hits."""
    store = _open(data_dir)
    table = Table(box=box.SIMPLE_HEAD, pad_edge=False)
    for column in (
        "session",
        "decoy",
        "source",
        "verdict",
        "conf",
        "hits",
        "inputs",
        "model",
        "client",
    ):
        table.add_column(column, overflow="fold")
    for s in store.session_stats(0.0, float("inf"))[:limit]:
        table.add_row(
            s["id"],
            s["decoy"],
            visible(s["src_ip"]),
            s.get("verdict") or "pending",
            f"{s['confidence']:.2f}" if s.get("confidence") is not None else "-",
            str(s["hit_count"]),
            str(s["inputs"]),
            visible(s.get("model") or "-"),
            visible((s.get("client") or "-")[:40]),
        )
    console.print(table)


@agent_trap_app.command("show")
def show(session_id: str, data_dir: DataDirOpt = _DEFAULT_DATA) -> None:
    """One session as a dataset record (JSON)."""
    from mcpot.agenttrap.dataset import record

    store = _open(data_dir)
    session = store.session(session_id)
    if session is None:
        error(f"no session {visible(session_id[:40])}")
        raise typer.Exit(code=1)
    console.print_json(json.dumps(record(store, session)))


@agent_trap_app.command("export")
def export(
    out: Annotated[
        Path, typer.Option("--out", "-o", help="JSON Lines file to write; - for stdout.")
    ],
    data_dir: DataDirOpt = _DEFAULT_DATA,
    redact: Annotated[bool, typer.Option(help="Replace source addresses with a hash.")] = False,
) -> None:
    """Write the agent fingerprint dataset: one session per line."""
    from mcpot.agenttrap.dataset import records

    store = _open(data_dir)
    if str(out) == "-":
        for item in records(store, redact=redact):
            sys.stdout.write(json.dumps(item, ensure_ascii=False) + "\n")
        return
    from mcpot.agenttrap.dataset import export as write

    count = write(store, out, redact=redact)
    console.print(f"{count} sessions -> {display_path(out)}")


@agent_trap_app.command("sigma")
def sigma(
    out: Annotated[Path, typer.Option("--out", "-o", help="Directory for the .yml rules.")],
    data_dir: DataDirOpt = _DEFAULT_DATA,
) -> None:
    """Generate Sigma rules from the decoys' tripwires and the AI-agent sessions seen."""
    from mcpot.agenttrap.soc import sigma as rules

    written = rules.write(rules.generate(_open(data_dir)), out)
    for path in written:
        console.print(display_path(path))


@agent_trap_app.command("label")
def label(
    run_id: Annotated[str, typer.Option(help="Evaluation run ID.")],
    truth: Annotated[str, typer.Option("--label", help="Ground truth: ai_agent, script or human.")],
    start: Annotated[float, typer.Option(help="Unix time the run started.")],
    end: Annotated[float, typer.Option(help="Unix time the run ended.")],
    data_dir: DataDirOpt = _DEFAULT_DATA,
) -> None:
    """Record the ground truth for sessions that started during an evaluation run."""
    from mcpot.agenttrap.store import Store

    if truth not in ("ai_agent", "script", "human"):
        error("--label takes ai_agent, script or human")
        raise typer.Exit(code=2)
    store = Store(data_dir / "agenttrap.db")
    ids = [s["id"] for s in store.sessions_between(start, end)]
    store.label_sessions(ids, truth, run_id)
    console.print(json.dumps({"run": run_id, "label": truth, "sessions": ids}))
