"""Helpers shared by the trap tests: an in-process trap and raw MCP requests."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx2

from mcpot.trap.app import create_app
from mcpot.trap.config import TrapConfig
from mcpot.trap.honeytokens import Minter
from mcpot.trap.store import Store

SECRET = b"trap-test-secret-0123456789abcdef"
MINTER = Minter(SECRET)
MODERN = "2026-07-28"
SSE_ACCEPT = "application/json, text/event-stream"


class Trap:
    """A trap app on a temporary data dir, reachable in-process.

    With ``httpx2.ASGITransport`` a request returns only after the app has
    finished, so its event is already in the store when the test reads it.
    """

    def __init__(
        self, data_dir: Path, *, clock: Callable[[], float] = time.time, **settings: Any
    ) -> None:
        settings.setdefault("jsonl", False)
        self.config = TrapConfig(data_dir=data_dir, **settings)
        self.store = Store(self.config.db_path)
        self.app = create_app(self.config, SECRET, store=self.store, clock=clock)

    def client(
        self,
        user_agent: str = "pytest-visitor/1.0",
        *,
        peer: tuple[str, int] = ("203.0.113.9", 4321),
        headers: dict[str, str] | None = None,
    ) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=self.app, client=peer),
            base_url="http://trap.test",
            headers={"user-agent": user_agent, **(headers or {})},
        )


def modern_request(
    method: str, params: dict[str, Any] | None = None, *, request_id: int = 1
) -> tuple[dict[str, Any], dict[str, str]]:
    """A 2026-07-28 request body and the routing headers the SDK sends with it."""
    body_params = dict(params or {})
    body_params["_meta"] = {
        "io.modelcontextprotocol/protocolVersion": MODERN,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "pytest-client", "version": "1.0"},
    }
    headers = {
        "accept": SSE_ACCEPT,
        "content-type": "application/json",
        "mcp-protocol-version": MODERN,
        "mcp-method": method,
    }
    name = body_params.get("name") if method in ("tools/call", "prompts/get") else None
    if method == "resources/read":
        name = body_params.get("uri")
    if name is not None:
        headers["mcp-name"] = str(name)
    body = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": body_params}
    return body, headers


def sse_message(text: str) -> dict[str, Any]:
    """The JSON-RPC message in a one-event SSE response."""
    for line in text.splitlines():
        if line.startswith("data: "):
            message: dict[str, Any] = json.loads(line[len("data: ") :])
            return message
    raise AssertionError(f"no SSE data line in {text!r}")


INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "pytest-legacy", "version": "0.1"},
    },
}
