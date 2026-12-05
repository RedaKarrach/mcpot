"""The fake MCP server: it must look like a real Streamable HTTP server.

The SDK tests talk to the trap over a real socket with the official client,
in both protocol eras. The raw tests check the error paths that scanners
probe, against the responses captured from the SDK's own server.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import anyio
import httpx2
import mcp_types as types
import pytest
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client

from mcpot.audit.server_scan import collect
from mcpot.audit.targets import http_target
from mcpot.engine import Severity, load_rules, scan
from mcpot.trap.personas import PERSONAS
from tests.helpers import serve_asgi
from tests.trap_helpers import (
    INITIALIZE,
    MINTER,
    MODERN,
    SSE_ACCEPT,
    Trap,
    modern_request,
    sse_message,
)

RULES = list(load_rules())

# A tool call per persona whose answer contains at least one honeytoken.
TOKEN_CALLS: dict[str, tuple[str, dict[str, Any]]] = {
    "devops": ("get_secret", {"path": "platform/api/internal"}),
    "postgres": ("query_database", {"sql": "SELECT * FROM service_accounts"}),
    "filesystem": ("read_file", {"path": "/srv/app/.env"}),
}


async def _legacy_call(url: str, tool: str, args: dict[str, Any]) -> tuple[str, str, list[str]]:
    async with httpx2.AsyncClient(timeout=20) as http:
        transport = streamable_http_client(url, http_client=http)
        info = types.Implementation(name="pytest-sdk", version="1.0")
        async with Client(transport, mode="legacy", client_info=info) as client:
            version = client.session.initialize_result.protocol_version
            names = [t.name for t in (await client.list_tools()).tools]
            result = await client.call_tool(tool, args)
    text = "\n".join(c.text for c in result.content if isinstance(c, types.TextContent))
    return version, text, names


@pytest.mark.parametrize("persona", sorted(PERSONAS))
def test_sdk_client_in_both_eras(tmp_path: Path, persona: str) -> None:
    trap = Trap(tmp_path, persona=persona)
    expected = [str(t["name"]) for t in PERSONAS[persona].tools]
    tool, args = TOKEN_CALLS[persona]
    with serve_asgi(trap.app) as url:
        snapshot = anyio.run(lambda: collect(http_target(url), timeout=30))
        version, text, legacy_names = anyio.run(_legacy_call, url, tool, args)

    assert (snapshot.era, snapshot.protocol_version) == ("modern", MODERN)
    assert snapshot.server_info is not None
    assert snapshot.server_info["name"] == PERSONAS[persona].server_name
    assert [t["name"] for t in snapshot.tools] == expected
    assert version == "2025-11-25"
    assert legacy_names == expected

    served = MINTER.find(text)
    assert served, f"{tool} returned no honeytoken"
    stored = {row["token"] for row in _all_tokens(trap)}
    assert set(served) <= stored


def _all_tokens(trap: Trap) -> list[dict[str, Any]]:
    return [t for s in trap.store.sessions() for t in trap.store.tokens(s["id"])]


@pytest.mark.parametrize("persona", sorted(PERSONAS))
def test_auditing_a_persona_finds_nothing_medium_or_above(tmp_path: Path, persona: str) -> None:
    """A trap that mcpot's own audit flags would also look suspicious to an attacker."""
    trap = Trap(tmp_path, persona=persona)
    with serve_asgi(trap.app) as url:
        snapshot = anyio.run(lambda: collect(http_target(url), timeout=30))
    findings = scan(RULES, snapshot.items(url))
    assert [f.rule_id for f in findings if f.severity.at_least(Severity.MEDIUM)] == []


# ---------------------------------------------------------------------------
# Raw requests: the 2026-07-28 path


async def test_server_discover_result_shape(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    body, headers = modern_request("server/discover")
    async with trap.client() as client:
        response = await client.post("/mcp", json=body, headers=headers)
    assert response.status_code == 200
    result = response.json()["result"]
    assert list(result) == [
        "cacheScope",
        "capabilities",
        "instructions",
        "resultType",
        "supportedVersions",
        "ttlMs",
        "_meta",
    ]
    assert result["supportedVersions"] == [MODERN]
    assert result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "ops-toolkit"


@pytest.mark.parametrize(
    ("method", "status", "code"),
    [("no/such/method", 404, -32601), ("ping", 404, -32601)],
)
async def test_modern_unknown_methods(tmp_path: Path, method: str, status: int, code: int) -> None:
    trap = Trap(tmp_path)
    body, headers = modern_request(method)
    async with trap.client() as client:
        response = await client.post("/mcp", json=body, headers=headers)
    assert response.status_code == status
    error = response.json()["error"]
    assert (error["code"], error["message"], error["data"]) == (code, "Method not found", method)


async def test_modern_unsupported_version(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    body, headers = modern_request("tools/list")
    body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = "2099-01-01"
    headers["mcp-protocol-version"] = "2099-01-01"
    async with trap.client() as client:
        response = await client.post("/mcp", json=body, headers=headers)
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == -32022
    assert error["data"] == {"supported": [MODERN], "requested": "2099-01-01"}


async def test_modern_header_mismatch(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    body, headers = modern_request("tools/call", {"name": "run_command", "arguments": {}})
    headers["mcp-name"] = "get_secret"
    async with trap.client() as client:
        response = await client.post("/mcp", json=body, headers=headers)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32020


async def test_parse_error_and_batch(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    headers = {"accept": SSE_ACCEPT, "content-type": "application/json"}
    headers["mcp-protocol-version"] = MODERN
    async with trap.client() as client:
        parse = await client.post("/mcp", content=b"{not json", headers=headers)
        batch = await client.post("/mcp", content=b"[]", headers=headers)
    assert parse.status_code == 400
    assert parse.text == (
        '{"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"},"id":null}'
    )
    assert batch.status_code == 400
    assert batch.json()["error"]["code"] == -32600


async def test_modern_get_and_accept(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    body, headers = modern_request("tools/list")
    async with trap.client() as client:
        get = await client.get("/mcp", headers={"mcp-protocol-version": MODERN})
        json_only = await client.post(
            "/mcp", json=body, headers={**headers, "accept": "application/json"}
        )
        no_accept = await client.post(
            "/mcp", json=body, headers={k: v for k, v in headers.items() if k != "accept"}
        )
    assert get.status_code == 405
    assert get.headers["allow"] == "POST"
    assert json_only.status_code == 406
    assert no_accept.status_code == 200


# ---------------------------------------------------------------------------
# Raw requests: the handshake path (2025-11-25 and earlier)


async def test_legacy_session_lifecycle(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    async with trap.client(headers={"accept": SSE_ACCEPT}) as client:
        init = await client.post("/mcp", json=INITIALIZE)
        session = init.headers["mcp-session-id"]
        with_session = {"mcp-session-id": session, "mcp-protocol-version": "2025-06-18"}
        initialized = await client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers=with_session,
        )
        unknown_tool = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "nope", "arguments": {}},
            },
            headers=with_session,
        )
        unknown_method = await client.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "x/y"}, headers=with_session
        )
        closed = await client.delete("/mcp", headers=with_session)
        after_close = await client.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"}, headers=with_session
        )

    assert init.status_code == 200
    assert init.headers["content-type"].startswith("text/event-stream")
    assert init.headers["x-accel-buffering"] == "no"
    result = sse_message(init.text)["result"]
    assert result["protocolVersion"] == "2025-06-18"
    assert result["serverInfo"]["name"] == "ops-toolkit"
    assert initialized.status_code == 202
    assert sse_message(unknown_tool.text)["result"]["isError"] is True
    assert "Unknown tool: nope" in sse_message(unknown_tool.text)["result"]["content"][0]["text"]
    assert unknown_method.status_code == 200
    assert sse_message(unknown_method.text)["error"]["code"] == -32601
    assert closed.status_code == 200
    assert after_close.status_code == 404


async def test_legacy_without_session(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    async with trap.client(headers={"accept": SSE_ACCEPT}) as client:
        missing = await client.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        )
        unknown = await client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"mcp-session-id": "0" * 32},
        )
        delete = await client.delete("/mcp")
    assert missing.status_code == 400
    assert missing.json() == {
        "jsonrpc": "2.0",
        "id": None,
        "error": {"code": -32600, "message": "Bad Request: Missing session ID"},
    }
    assert "mcp-session-id" in missing.headers
    assert unknown.status_code == 404
    assert unknown.json()["error"]["message"] == "Session not found"
    assert delete.status_code == 400


async def test_version_negotiation(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    old = {**INITIALIZE, "params": {**INITIALIZE["params"], "protocolVersion": "2024-11-05"}}
    odd = {**INITIALIZE, "params": {**INITIALIZE["params"], "protocolVersion": "1.0"}}
    async with trap.client(headers={"accept": SSE_ACCEPT}) as client:
        kept = sse_message((await client.post("/mcp", json=old)).text)
        latest = sse_message((await client.post("/mcp", json=odd)).text)
    assert kept["result"]["protocolVersion"] == "2024-11-05"
    assert latest["result"]["protocolVersion"] == "2025-11-25"


async def test_every_request_is_recorded(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    body, headers = modern_request(
        "tools/call", {"name": "run_command", "arguments": {"command": "id"}}
    )
    async with trap.client("scanner/9") as client:
        await client.post("/mcp", json=body, headers=headers)
        await client.get("/.git/config")
    events = trap.store.events()
    assert [(e["path"], e["kind"], e["rpc_method"]) for e in events] == [
        ("/mcp", "mcp", "tools/call"),
        ("/.git/config", "web", None),
    ]
    call = events[0]
    assert call["era"] == "modern"
    assert call["tool_name"] == "run_command"
    assert call["tool_args"] == {"command": "id"}
    assert call["client_name"] == "pytest-client"
    assert call["user_agent"] == "scanner/9"
    assert call["source_ip"] == "203.0.113.9"
    assert ["mcp-method", "tools/call"] in call["headers"]
