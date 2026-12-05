"""Connect to MCP servers and collect what they advertise.

Uses the official ``mcp`` SDK client in ``auto`` mode: a ``server/discover``
request for MCP 2026-07-28 servers, falling back to the ``initialize``
handshake for servers on earlier revisions. After that, only list methods
are sent (tools, resources, resource templates, prompts). Nothing is called.
"""

from __future__ import annotations

import tempfile
from collections.abc import Awaitable, Callable, Sequence
from contextlib import AsyncExitStack
from typing import Any, Final, Literal, TextIO, cast

import anyio
import httpx2
import mcp_types as types
from mcp.client import Client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
from pydantic import BaseModel, Field

from mcpot import __version__
from mcpot.audit.targets import Target, TargetKind
from mcpot.engine.items import Item, prompt_item, resource_item, server_item, tool_item

MAX_PAGES: Final = 50
MAX_ITEMS_PER_LIST: Final = 5_000
DEFAULT_TIMEOUT: Final = 30.0
_STDERR_TAIL: Final = 5

Json = dict[str, Any]


class Snapshot(BaseModel):
    """Everything one server advertised, as MCP wire JSON."""

    source: str
    target: str
    transport: TargetKind
    protocol_version: str
    era: Literal["modern", "legacy"]
    server_info: Json | None = None
    instructions: str | None = None
    capabilities: Json = Field(default_factory=dict)
    tools: list[Json] = Field(default_factory=list)
    resources: list[Json] = Field(default_factory=list)
    resource_templates: list[Json] = Field(default_factory=list)
    prompts: list[Json] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    """Lists the server does not offer or that failed, and truncated listings."""

    def items(self, endpoint: str | None = None) -> list[Item]:
        info = {"serverInfo": self.server_info or {}, "instructions": self.instructions}
        out = [server_item(self.source, info, endpoint)]
        out.extend(tool_item(self.source, tool) for tool in self.tools)
        resources = [*self.resources, *self.resource_templates]
        out.extend(resource_item(self.source, r) for r in resources)
        out.extend(prompt_item(self.source, prompt) for prompt in self.prompts)
        return out


class ScanError(Exception):
    """A target could not be scanned. The message is safe to print."""

    def __init__(self, target: Target, message: str) -> None:
        super().__init__(f"{target.label}: {message}")
        self.target = target
        self.message = message


def _dump(model: BaseModel) -> Json:
    return model.model_dump(by_alias=True, mode="json", exclude_none=True)


def _describe(exc: BaseException) -> str:
    """One line for an exception, unwrapping the exception groups anyio raises."""
    while isinstance(exc, BaseExceptionGroup) and len(exc.exceptions) == 1:
        exc = exc.exceptions[0]
    if isinstance(exc, BaseExceptionGroup):
        return "; ".join(_describe(e) for e in exc.exceptions[:3])
    if isinstance(exc, MCPError):
        return f"server error {exc.code}: {exc}"
    if isinstance(exc, TimeoutError):
        return "timed out"
    if isinstance(exc, httpx2.HTTPError):
        return f"{type(exc).__name__}: {exc}"
    if isinstance(exc, OSError):
        return f"could not start: {exc}"
    text = str(exc).strip() or type(exc).__name__
    return text.splitlines()[0][:300]


async def _paginate(
    fetch: Callable[[str | None], Awaitable[Any]], attribute: str
) -> tuple[list[Json], str | None]:
    collected: list[Json] = []
    cursor: str | None = None
    seen: set[str] = set()
    for _ in range(MAX_PAGES):
        page = await fetch(cursor)
        collected.extend(_dump(entry) for entry in getattr(page, attribute))
        if len(collected) >= MAX_ITEMS_PER_LIST:
            return collected[:MAX_ITEMS_PER_LIST], f"truncated at {MAX_ITEMS_PER_LIST} entries"
        cursor = page.next_cursor
        if cursor is None:
            return collected, None
        if cursor in seen:
            return collected, "server repeated a pagination cursor"
        seen.add(cursor)
    return collected, f"stopped after {MAX_PAGES} pages"


async def _listings(client: Client) -> tuple[dict[str, list[Json]], list[str]]:
    caps = client.server_capabilities
    lists: dict[str, list[Json]] = {
        "tools": [],
        "resources": [],
        "resource_templates": [],
        "prompts": [],
    }
    notes: list[str] = []
    plan: list[tuple[str, str, bool, Callable[[str | None], Awaitable[Any]], str]] = [
        ("tools", "tools/list", caps.tools is not None,
         lambda c: client.list_tools(cursor=c), "tools"),
        ("resources", "resources/list", caps.resources is not None,
         lambda c: client.list_resources(cursor=c), "resources"),
        ("resource_templates", "resources/templates/list", caps.resources is not None,
         lambda c: client.list_resource_templates(cursor=c), "resource_templates"),
        ("prompts", "prompts/list", caps.prompts is not None,
         lambda c: client.list_prompts(cursor=c), "prompts"),
    ]  # fmt: skip
    for key, method, offered, fetch, attribute in plan:
        if not offered:
            notes.append(f"{method}: not offered")
            continue
        try:
            lists[key], note = await _paginate(fetch, attribute)
        except MCPError as exc:
            notes.append(f"{method}: {_describe(exc)}")
            continue
        if note:
            notes.append(f"{method}: {note}")
    return lists, notes


async def _snapshot(client: Client, target: Target) -> Snapshot:
    session = client.session
    info = client.server_info
    lists, notes = await _listings(client)
    return Snapshot(
        source=target.label,
        target=target.display,
        transport=target.kind,
        protocol_version=client.protocol_version,
        era="modern" if session.discover_result is not None else "legacy",
        server_info=_dump(info) if info is not None else None,
        instructions=client.instructions,
        capabilities=_dump(client.server_capabilities),
        notes=notes,
        **lists,
    )


def _client(transport: Any) -> Client:
    return Client(
        transport,
        mode="auto",
        cache=None,
        client_info=types.Implementation(name="mcpot", version=__version__),
    )


def _tail(log: TextIO) -> str:
    log.seek(0)
    lines = [line.rstrip() for line in log.read()[-4000:].splitlines() if line.strip()]
    return " | ".join(lines[-_STDERR_TAIL:])


async def collect(target: Target, *, timeout: float = DEFAULT_TIMEOUT) -> Snapshot:
    """Connect to ``target``, list everything it offers and disconnect.

    Raises:
        ScanError: the server could not be started, reached or understood.
    """
    with tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace") as tmp:
        errlog = cast(TextIO, tmp)
        try:
            with anyio.fail_after(timeout):
                async with AsyncExitStack() as stack:
                    if target.kind == "stdio":
                        params = StdioServerParameters(
                            command=target.command or "",
                            args=list(target.args),
                            env=dict(target.env) or None,
                        )
                        transport: Any = stdio_client(params, errlog=errlog)
                    else:
                        http = await stack.enter_async_context(
                            httpx2.AsyncClient(
                                headers=dict(target.headers),
                                timeout=httpx2.Timeout(timeout),
                                follow_redirects=False,
                            )
                        )
                        transport = streamable_http_client(target.url or "", http_client=http)
                    client = await stack.enter_async_context(_client(transport))
                    return await _snapshot(client, target)
        except Exception as exc:
            message = _describe(exc)
            if target.kind == "stdio" and (stderr := _tail(errlog)):
                message += f" (server stderr: {stderr})"
            raise ScanError(target, message) from exc


async def collect_all(
    targets: Sequence[Target], *, timeout: float = DEFAULT_TIMEOUT
) -> tuple[list[Snapshot], list[ScanError]]:
    """Scan targets one after another; a failing target does not stop the others."""
    snapshots: list[Snapshot] = []
    errors: list[ScanError] = []
    for target in targets:
        try:
            snapshots.append(await collect(target, timeout=timeout))
        except ScanError as exc:
            errors.append(exc)
    return snapshots, errors
