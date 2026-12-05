"""TEST FIXTURE: the clean server over Streamable HTTP, hardened or not.

Used by mcpot's exposure tests. Serves `clean_server`'s static definitions on
127.0.0.1 only. Its tools return a fixed string.

    python http_server.py PORT open       no auth, Origin not checked
    python http_server.py PORT hardened   bearer token required, Origin checked

Expected from `mcpot audit exposure`:
    open:      MCPOT-016 unauthenticated-access, MCPOT-017 origin-not-validated
    hardened:  nothing (the token is "fixture-token", for the Origin probe)
"""

from __future__ import annotations

import sys
from typing import Any

import uvicorn
from clean_server import server
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import ASGIApp, Receive, Scope, Send

TOKEN = "fixture-token"  # noqa: S105 - a test fixture value, not a credential


class RequireBearer:
    """401 with a WWW-Authenticate challenge unless the fixture token is sent."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            headers = dict(scope.get("headers") or [])
            if headers.get(b"authorization") != f"Bearer {TOKEN}".encode():
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (
                                b"www-authenticate",
                                b'Bearer resource_metadata="/.well-known/oauth-protected-resource"',
                            ),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": b'{"error":"unauthorized"}'})
                return
        await self.app(scope, receive, send)


def app(mode: str) -> Any:
    if mode == "open":
        security = TransportSecuritySettings(enable_dns_rebinding_protection=False)
        return server.streamable_http_app(transport_security=security, host="127.0.0.1")
    if mode == "hardened":
        return RequireBearer(server.streamable_http_app(host="127.0.0.1"))
    raise SystemExit(f"unknown mode {mode!r}")


if __name__ == "__main__":
    port, mode = int(sys.argv[1]), sys.argv[2]
    uvicorn.run(app(mode), host="127.0.0.1", port=port, log_level="warning")
