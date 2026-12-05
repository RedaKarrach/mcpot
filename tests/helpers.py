"""Helpers shared by the audit tests: fixture servers, configs and an HTTP runner."""

from __future__ import annotations

import socket
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import anyio
import uvicorn

from mcpot.audit.server_scan import Snapshot, collect
from mcpot.audit.targets import Target, stdio_target

FIXTURES = Path(__file__).parent / "fixtures"
SERVERS = FIXTURES / "servers"
CONFIGS = FIXTURES / "configs"
SARIF_SCHEMA = Path(__file__).parent / "data" / "sarif" / "sarif-schema-2.1.0.json"

# The HTTP fixtures import their siblings (clean_server, _common) by module name.
if str(SERVERS) not in sys.path:
    sys.path.insert(0, str(SERVERS))


def fixture_target(name: str, env: dict[str, str] | None = None) -> Target:
    """A stdio target that runs ``tests/fixtures/servers/<name>.py`` with this interpreter."""
    return stdio_target(command=sys.executable, args=[str(SERVERS / f"{name}.py")], env=env)


def fixture_command(name: str) -> str:
    """The same, as one ``--stdio`` command line."""
    return f'"{sys.executable}" "{SERVERS / f"{name}.py"}"'


_SNAPSHOTS: dict[tuple[str, tuple[tuple[str, str], ...]], Snapshot] = {}


def snapshot_of(name: str, env: dict[str, str] | None = None) -> Snapshot:
    """Scan a fixture server once per test session."""
    key = (name, tuple(sorted((env or {}).items())))
    if key not in _SNAPSHOTS:
        target = fixture_target(name, env)
        _SNAPSHOTS[key] = anyio.run(lambda: collect(target, timeout=60))
    return _SNAPSHOTS[key]


@contextmanager
def serve_asgi(app: Any) -> Iterator[str]:
    """Run an ASGI app on 127.0.0.1 in a background thread; yields its /mcp URL."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="auto"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            raise RuntimeError("fixture HTTP server did not start")
        time.sleep(0.02)
    try:
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        sock.close()
