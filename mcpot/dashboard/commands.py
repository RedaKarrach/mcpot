"""``mcpot dashboard``: serve the read-only dashboard on loopback, behind a token."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Annotated

import typer
from rich.text import Text

from mcpot.clikit import console, display_path, error, warn
from mcpot.dashboard.auth import GENERATE_HINT, TOKEN_ENV, check_token
from mcpot.trap.commands import DataDirOpt

_DEFAULT_DATA = Path("data")
_DEFAULT_RULES = Path("rules")


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def dashboard(
    host: Annotated[
        str,
        typer.Option(
            envvar="MCPOT_DASHBOARD_HOST",
            help="Address to bind. Keep it on loopback and read it through an SSH tunnel.",
        ),
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option(envvar="MCPOT_DASHBOARD_PORT", min=1, max=65535)] = 8081,
    data_dir: DataDirOpt = _DEFAULT_DATA,
    rules_dir: Annotated[
        Path,
        typer.Option(
            "--rules-dir",
            envvar="MCPOT_RULES_DIR",
            file_okay=False,
            help="Rules folder: reviewed rules, with candidates in its candidates/ folder.",
        ),
    ] = _DEFAULT_RULES,
    reports_dir: Annotated[
        Path | None,
        typer.Option(
            "--reports",
            envvar="MCPOT_REPORTS_DIR",
            file_okay=False,
            help="Folder of JSON audit reports. Default: <data dir>/reports.",
        ),
    ] = None,
    name: Annotated[
        str,
        typer.Option(envvar="MCPOT_DASHBOARD_NAME", help="Instance name shown in the top bar."),
    ] = "mcpot",
) -> None:
    """Serve the dashboard: sessions, candidate rules and audit reports.

    It reads trap.db read-only and needs MCPOT_DASHBOARD_TOKEN (32 characters
    or more) in the environment. The only writes are Promote and Reject on a
    candidate rule.
    """
    import uvicorn

    from mcpot.dashboard.app import DashboardSettings, create_dashboard

    try:
        token = check_token(os.environ.get(TOKEN_ENV))
    except ValueError as exc:
        message = str(exc)
        error(
            message
            if GENERATE_HINT in message
            else f"{message}; generate one with: {GENERATE_HINT}"
        )
        raise typer.Exit(code=2) from None
    label = name.strip()[:60]
    if not label or not label.isprintable():
        error("--name must be printable text")
        raise typer.Exit(code=2)
    reports = reports_dir if reports_dir is not None else data_dir / "reports"
    settings = DashboardSettings(
        data_dir=data_dir, rules_dir=rules_dir, reports_dir=reports, token=token, name=label
    )
    app = create_dashboard(settings)
    if not _loopback(host):
        warn(
            f"binding {host}: the dashboard is meant for loopback and an SSH tunnel. "
            "Never expose it publicly; keep it behind the token and a private network."
        )
    db = data_dir / "trap.db"
    console.print(
        Text.assemble(
            ("dashboard ", "bold"),
            f"http://{host}:{port}/  ",
            f"data {display_path(db)}{'' if db.exists() else ' (not created yet)'}  ",
            f"rules {display_path(rules_dir)}  reports {display_path(reports)}",
        ),
        soft_wrap=True,
    )
    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level="warning",
        access_log=False,
        proxy_headers=False,
        server_header=False,
        timeout_keep_alive=5,
        limit_concurrency=64,
    )
