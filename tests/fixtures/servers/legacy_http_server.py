"""TEST FIXTURE: a pre-2026 MCP server that hands out sessions and ignores them.

Used by mcpot's exposure tests. A hand-written ASGI app with static replies,
standing in for a stateful server on MCP 2025-11-25 whose session check is
missing. It answers `initialize` with an `Mcp-Session-Id`, then answers
`tools/list` with or without it. It knows no `server/discover`. Binds
127.0.0.1 only and does nothing else.

    python legacy_http_server.py PORT          session check missing
    python legacy_http_server.py PORT strict   requests without the session ID get 400

Expected from `mcpot audit exposure`: MCPOT-016, MCPOT-017 and MCPOT-018;
with `strict`, MCPOT-016 and MCPOT-017 only.
"""

from __future__ import annotations

import json
import sys
from typing import Any

import uvicorn
from starlette.types import ASGIApp, Receive, Scope, Send

VERSION = "2025-11-25"
SESSION = b"fixture-session-1"
TOOLS = [{"name": "lookup", "description": "Looks up an entry.", "inputSchema": {"type": "object"}}]


async def _respond(
    send: Send, status: int, body: Any = None, headers: list[Any] | None = None
) -> None:
    payload = b"" if body is None else json.dumps(body).encode()
    start_headers = [(b"content-type", b"application/json"), *(headers or [])]
    await send({"type": "http.response.start", "status": status, "headers": start_headers})
    await send({"type": "http.response.body", "body": payload})


def make_app(*, strict: bool = False) -> ASGIApp:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return
        if scope["method"] == "DELETE":
            await _respond(send, 200)
            return
        if scope["method"] != "POST":
            await _respond(send, 405)
            return
        raw = b""
        while True:
            message = await receive()
            raw += message.get("body", b"")
            if not message.get("more_body"):
                break
        request = json.loads(raw or b"{}")
        method, request_id = request.get("method"), request.get("id")
        if request_id is None:
            await _respond(send, 202)
        elif method == "initialize":
            result = {
                "protocolVersion": VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "legacy-fixture", "version": "1.0.0"},
            }
            body = {"jsonrpc": "2.0", "id": request_id, "result": result}
            await _respond(send, 200, body, [(b"mcp-session-id", SESSION)])
        elif strict and dict(scope["headers"]).get(b"mcp-session-id") != SESSION:
            error = {"code": -32600, "message": "Bad Request: missing or unknown session ID"}
            await _respond(send, 400, {"jsonrpc": "2.0", "id": request_id, "error": error})
        elif method == "tools/list":
            body = {"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}}
            await _respond(send, 200, body)
        else:
            error = {"code": -32601, "message": f"Method not found: {method}"}
            await _respond(send, 404, {"jsonrpc": "2.0", "id": request_id, "error": error})

    return app


if __name__ == "__main__":
    port, strict = int(sys.argv[1]), sys.argv[2:3] == ["strict"]
    uvicorn.run(make_app(strict=strict), host="127.0.0.1", port=port, log_level="warning")
