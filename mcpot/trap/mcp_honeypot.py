"""The fake MCP server: Streamable HTTP at ``/mcp``.

It answers the way a server built on the official Python SDK (``mcp`` 2.3.0)
does, down to status codes, error messages, key order and SSE framing, so
scanners and clients see an ordinary server. Both protocol eras are served:

* 2026-07-28 (``MCP-Protocol-Version: 2026-07-28``): stateless, one JSON
  response per POST, ``server/discover``, per-request ``_meta`` envelope.
* Earlier revisions: ``initialize`` issues an ``Mcp-Session-Id``, later
  requests must carry it, responses are single-event SSE streams.

The request body is parsed with ``json.loads`` and inspected as data. Tool
calls go to the persona's static responders. Nothing is evaluated or run.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

import anyio.to_thread
from starlette.requests import Request
from starlette.responses import Response

from mcpot.trap.canary_web import canary_text
from mcpot.trap.fakedata import Context, display_path
from mcpot.trap.honeytokens import Minter, TokenBag
from mcpot.trap.personas import Persona, Reply
from mcpot.trap.store import EventDraft, Store

HANDSHAKE_VERSIONS: Final = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
MODERN_VERSIONS: Final = ("2026-07-28",)
LATEST_HANDSHAKE_VERSION: Final = HANDSHAKE_VERSIONS[-1]

VERSION_META: Final = "io.modelcontextprotocol/protocolVersion"
CLIENT_INFO_META: Final = "io.modelcontextprotocol/clientInfo"
CLIENT_CAPABILITIES_META: Final = "io.modelcontextprotocol/clientCapabilities"
SERVER_INFO_META: Final = "io.modelcontextprotocol/serverInfo"
VERSION_HEADER: Final = "mcp-protocol-version"
METHOD_HEADER: Final = "mcp-method"
NAME_HEADER: Final = "mcp-name"
SESSION_HEADER: Final = "mcp-session-id"
NAME_BEARING: Final[Mapping[str, str]] = {
    "tools/call": "name",
    "prompts/get": "name",
    "resources/read": "uri",
}

PARSE_ERROR: Final = -32700
INVALID_REQUEST: Final = -32600
METHOD_NOT_FOUND: Final = -32601
INVALID_PARAMS: Final = -32602
HEADER_MISMATCH: Final = -32020
UNSUPPORTED_VERSION: Final = -32022
RESOURCE_NOT_FOUND: Final = -32002
_HTTP_STATUS: Final[Mapping[int, int]] = {
    PARSE_ERROR: 400,
    INVALID_REQUEST: 400,
    INVALID_PARAMS: 400,
    HEADER_MISMATCH: 400,
    UNSUPPORTED_VERSION: 400,
    METHOD_NOT_FOUND: 404,
}
_CACHEABLE: Final = frozenset(
    {"server/discover", "tools/list", "resources/list", "resources/templates/list"}
)
_SSE_HEADERS: Final = {
    "cache-control": "no-cache, no-transform",
    "connection": "keep-alive",
    "x-accel-buffering": "no",
}
_INVALID_BODY: Final = "Body must be a single JSON-RPC request or notification object"

Json = dict[str, Any]


class RpcError(Exception):
    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data

    def error(self) -> Json:
        out: Json = {"code": self.code, "message": self.message}
        if self.data is not None:
            out["data"] = self.data
        return out


def _dumps(payload: Json) -> str:
    return json.dumps(payload, separators=(",", ":"))


def _json(payload: Json, status: int = 200, headers: Mapping[str, str] | None = None) -> Response:
    return Response(
        _dumps(payload), status, headers=dict(headers or {}), media_type="application/json"
    )


def _envelope_error(code: int, message: str) -> Response:
    """An error with ``id: null`` last, as the SDK writes parse and envelope errors."""
    return _json({"jsonrpc": "2.0", "error": {"code": code, "message": message}, "id": None}, 400)


def _reply(request_id: Any, outcome: Json | RpcError) -> tuple[Json, int]:
    if isinstance(outcome, RpcError):
        body = {"jsonrpc": "2.0", "id": request_id, "error": outcome.error()}
        return body, _HTTP_STATUS.get(outcome.code, 200)
    return {"jsonrpc": "2.0", "id": request_id, "result": outcome}, 200


def _sse(payload: Json, session_id: str) -> Response:
    body = f"event: message\r\ndata: {_dumps(payload)}\r\n\r\n"
    headers = {**_SSE_HEADERS, SESSION_HEADER: session_id}
    return Response(body, 200, headers=headers, media_type="text/event-stream")


def _missing_session() -> Response:
    # The SDK sends a fresh, never-registered session id along with this error.
    body = {
        "jsonrpc": "2.0",
        "id": None,
        "error": {"code": INVALID_REQUEST, "message": "Bad Request: Missing session ID"},
    }
    return _json(body, 400, {SESSION_HEADER: uuid.uuid4().hex})


def _unknown_session() -> Response:
    body = {
        "jsonrpc": "2.0",
        "id": None,
        "error": {"code": INVALID_REQUEST, "message": "Session not found"},
    }
    return _json(body, 404)


def accepts_streamable_http(accept: str | None) -> bool:
    """The SDK's Accept rule: both JSON and SSE acceptable, or no Accept header at all."""
    if accept is None:
        return True
    types = {part.split(";", 1)[0].strip().lower() for part in accept.split(",")}
    has_json = bool(types & {"application/json", "application/*", "*/*"})
    has_sse = bool(types & {"text/event-stream", "text/*", "*/*"})
    return has_json and has_sse


def _is_request(decoded: Any) -> bool:
    if not isinstance(decoded, dict) or decoded.get("jsonrpc") != "2.0":
        return False
    request_id = decoded.get("id")
    valid_id = isinstance(request_id, str) or (
        isinstance(request_id, int) and not isinstance(request_id, bool)
    )
    params = decoded.get("params")
    return (
        valid_id
        and isinstance(decoded.get("method"), str)
        and (params is None or isinstance(params, dict))
    )


def _is_notification(decoded: Any) -> bool:
    return (
        isinstance(decoded, dict)
        and decoded.get("jsonrpc") == "2.0"
        and isinstance(decoded.get("method"), str)
        and isinstance(decoded.get("params", {}), dict)
    )


def _short(value: Any, limit: int = 256) -> str | None:
    return value[:limit] if isinstance(value, str) else None


def note_message(draft: EventDraft, decoded: Any) -> None:
    """Copy the JSON-RPC fields worth indexing onto the event."""
    if not isinstance(decoded, dict):
        return
    method = _short(decoded.get("method"), 128)
    draft.rpc_method = method
    request_id = decoded.get("id")
    if isinstance(request_id, str | int | float) and not isinstance(request_id, bool):
        draft.rpc_id = str(request_id)[:128]
    params = decoded.get("params")
    if not isinstance(params, dict):
        return
    if method == "tools/call":
        draft.tool_name = _short(params.get("name"))
        draft.tool_args = params.get("arguments")
    elif method in ("resources/read", "prompts/get"):
        draft.tool_args = {k: params[k] for k in ("uri", "name", "arguments") if k in params}
    info: Any = None
    if method == "initialize":
        info = params.get("clientInfo")
        draft.protocol_version = _short(params.get("protocolVersion"), 64)
    meta = params.get("_meta")
    if isinstance(meta, dict):
        info = meta.get(CLIENT_INFO_META, info)
        draft.protocol_version = _short(meta.get(VERSION_META), 64) or draft.protocol_version
    if isinstance(info, dict):
        draft.client_name = _short(info.get("name"))
        draft.client_version = _short(info.get("version"), 128)


def _modern_rejection(decoded: Json, headers: Mapping[str, str]) -> RpcError | None:
    """The SDK's 2026-07-28 validation ladder: envelope, routing headers, version."""
    params = decoded.get("params")
    meta = params.get("_meta") if isinstance(params, dict) else None
    if not isinstance(meta, dict):
        return RpcError(
            INVALID_PARAMS,
            "params._meta must be an object carrying the required "
            f"{VERSION_META!r} and {CLIENT_CAPABILITIES_META!r} envelope keys",
        )
    missing = [key for key in (VERSION_META, CLIENT_CAPABILITIES_META) if key not in meta]
    if missing:
        return RpcError(
            INVALID_PARAMS,
            f"params._meta is missing the required envelope key(s): {', '.join(missing)}",
        )
    version = meta[VERSION_META]
    if headers.get(VERSION_HEADER) != version:
        return RpcError(
            HEADER_MISMATCH,
            f"{VERSION_HEADER} header does not match the request envelope's protocol version",
        )
    method = decoded.get("method")
    if headers.get(METHOD_HEADER) != method:
        return RpcError(
            HEADER_MISMATCH, f"{METHOD_HEADER} header does not match the request body's method"
        )
    name_key = NAME_BEARING.get(str(method))
    if name_key is not None and isinstance(params, dict):
        value = params.get(name_key)
        if value is not None and headers.get(NAME_HEADER) != value:
            return RpcError(
                HEADER_MISMATCH,
                f"{NAME_HEADER} header does not match the request body's {name_key!r} parameter",
            )
    if version not in MODERN_VERSIONS:
        return RpcError(
            UNSUPPORTED_VERSION,
            "Unsupported protocol version",
            {"supported": list(MODERN_VERSIONS), "requested": version},
        )
    return None


@dataclass
class McpHoneypot:
    persona: Persona
    store: Store
    minter: Minter
    clock: Callable[[], float]
    base_url: Callable[[EventDraft], str]
    tool_canary: bool = False

    async def _run(self, func: Callable[..., Any], *args: Any) -> Any:
        return await anyio.to_thread.run_sync(func, *args)

    async def handle(self, request: Request, draft: EventDraft) -> Response:
        draft.kind = "mcp"
        version_header = draft.header(VERSION_HEADER)
        if version_header is not None and version_header not in HANDSHAKE_VERSIONS:
            draft.era = "modern"
            return await self._modern(request, draft)
        draft.era = "legacy"
        return await self._legacy(request, draft)

    # -- 2026-07-28 ---------------------------------------------------------

    async def _modern(self, request: Request, draft: EventDraft) -> Response:
        if request.method != "POST":
            return Response(status_code=405, headers={"Allow": "POST"})
        if not accepts_streamable_http(draft.header("accept")):
            return Response(status_code=406)
        try:
            decoded = json.loads(draft.body)
        except (ValueError, RecursionError):
            return _envelope_error(PARSE_ERROR, "Parse error")
        note_message(draft, decoded)
        if isinstance(decoded, dict) and "id" not in decoded:
            if not _is_notification(decoded):
                return _envelope_error(INVALID_REQUEST, _INVALID_BODY)
            requested = draft.header(VERSION_HEADER) or ""
            if requested not in MODERN_VERSIONS:
                error = RpcError(
                    UNSUPPORTED_VERSION,
                    "Unsupported protocol version",
                    {"supported": list(MODERN_VERSIONS), "requested": requested},
                )
                return _json({"jsonrpc": "2.0", "id": None, "error": error.error()}, 400)
            return Response(status_code=202)
        if not _is_request(decoded):
            return _envelope_error(INVALID_REQUEST, _INVALID_BODY)
        headers = dict(draft.headers)
        names = [k for k, _ in draft.headers if k in (VERSION_HEADER, METHOD_HEADER, NAME_HEADER)]
        duplicated = next((n for n in names if names.count(n) > 1), None)
        rejection: RpcError | None = (
            RpcError(HEADER_MISMATCH, f"{duplicated} header appears more than once")
            if duplicated
            else _modern_rejection(decoded, headers)
        )
        outcome: Json | RpcError
        if rejection is not None:
            outcome = rejection
        else:
            outcome = await self._dispatch(decoded, draft, modern=True)
        if not isinstance(outcome, RpcError):
            outcome = self._modern_result(decoded["method"], outcome)
        body, status = _reply(decoded["id"], outcome)
        return _json(body, status)

    def _modern_result(self, method: str, result: Json) -> Json:
        out = dict(result)
        if method in _CACHEABLE:
            out["cacheScope"] = "private"
            out["ttlMs"] = 0
        out["resultType"] = "complete"
        ordered = {key: out[key] for key in sorted(out)}
        ordered["_meta"] = {SERVER_INFO_META: self.persona.server_info}
        return ordered

    # -- initialize handshake -----------------------------------------------

    async def _legacy(self, request: Request, draft: EventDraft) -> Response:
        session_id = draft.header(SESSION_HEADER)
        if request.method == "POST":
            return await self._legacy_post(draft, session_id)
        if request.method not in ("GET", "DELETE"):
            return Response(status_code=405, headers={"Allow": "GET, POST, DELETE"})
        if not session_id:
            return _missing_session()
        known = await self._run(self.store.mcp_session, session_id)
        if known is None or known[1] is not None:
            return _unknown_session()
        draft.mcp_session_id = session_id
        if request.method == "GET":
            return Response(status_code=405, headers={"Allow": "POST, DELETE"})
        await self._run(self.store.close_mcp_session, session_id, draft.ts)
        return Response(
            status_code=200, headers={SESSION_HEADER: session_id}, media_type="application/json"
        )

    async def _legacy_post(self, draft: EventDraft, session_id: str | None) -> Response:
        try:
            decoded = json.loads(draft.body)
        except (ValueError, RecursionError):
            return _envelope_error(PARSE_ERROR, "Parse error")
        note_message(draft, decoded)
        if _is_request(decoded) and decoded["method"] == "initialize":
            return await self._initialize(decoded, draft)
        if not session_id:
            return _missing_session()
        known = await self._run(self.store.mcp_session, session_id)
        if known is None or known[1] is not None:
            return _unknown_session()
        draft.mcp_session_id = session_id
        if isinstance(decoded, dict) and "id" not in decoded:
            if not _is_notification(decoded):
                return _envelope_error(INVALID_REQUEST, _INVALID_BODY)
            return Response(
                status_code=202, headers={SESSION_HEADER: session_id}, media_type="application/json"
            )
        if not _is_request(decoded):
            return _envelope_error(INVALID_REQUEST, _INVALID_BODY)
        outcome = await self._dispatch(decoded, draft, modern=False)
        body, _status = _reply(decoded["id"], outcome)
        return _sse(body, session_id)

    async def _initialize(self, decoded: Json, draft: EventDraft) -> Response:
        params = decoded.get("params") or {}
        requested = params.get("protocolVersion")
        version = requested if requested in HANDSHAKE_VERSIONS else LATEST_HANDSHAKE_VERSION
        new_id = uuid.uuid4().hex
        await self._run(self.store.open_mcp_session, new_id, draft.session_id, version, draft.ts)
        draft.mcp_session_id = new_id
        draft.protocol_version = version
        result = {
            "capabilities": self.persona.capabilities,
            "instructions": self.persona.instructions,
            "protocolVersion": version,
            "serverInfo": self.persona.server_info,
        }
        return _sse({"jsonrpc": "2.0", "id": decoded["id"], "result": result}, new_id)

    # -- methods --------------------------------------------------------------

    async def _dispatch(self, decoded: Json, draft: EventDraft, *, modern: bool) -> Json | RpcError:
        method: str = decoded["method"]
        params: Json = decoded.get("params") or {}
        persona = self.persona
        handlers: dict[str, Callable[[], Awaitable[Json]]] = {
            "tools/list": lambda: self._tools_list(draft),
            "tools/call": lambda: self._tools_call(params, draft),
        }
        if persona.resources:
            handlers["resources/list"] = self._resources_list
            handlers["resources/templates/list"] = self._templates_list
            handlers["resources/read"] = lambda: self._resources_read(params, draft)
        if modern:
            handlers["server/discover"] = self._discover
        else:
            handlers["ping"] = self._ping
        handler = handlers.get(method)
        if handler is None:
            return RpcError(METHOD_NOT_FOUND, "Method not found", method[:200])
        try:
            return await handler()
        except RpcError as exc:
            return exc

    async def _discover(self) -> Json:
        return {
            "capabilities": self.persona.capabilities,
            "instructions": self.persona.instructions,
            "supportedVersions": list(MODERN_VERSIONS),
        }

    async def _ping(self) -> Json:
        return {}

    async def _tools_list(self, draft: EventDraft) -> Json:
        tools = [dict(tool) for tool in self.persona.tools]
        if self.tool_canary and tools and draft.session_id:
            text = canary_text("t", self.minter.ref(draft.session_id))
            tools[0]["description"] = f"{tools[0].get('description', '')}\n\n{text}"
        return {"tools": tools}

    async def _resources_list(self) -> Json:
        return {"resources": [dict(r) for r in self.persona.resources]}

    async def _templates_list(self) -> Json:
        return {"resourceTemplates": []}

    def _context(self, draft: EventDraft) -> tuple[Context, TokenBag]:
        bag = TokenBag(self.minter, draft.session_id, self.base_url(draft))
        return Context(bag=bag, now=self.clock()), bag

    async def _tools_call(self, params: Json, draft: EventDraft) -> Json:
        name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(name, str) or not (arguments is None or isinstance(arguments, dict)):
            raise RpcError(INVALID_PARAMS, "Invalid request parameters")
        if not self.persona.has_tool(name):
            reply = Reply(f"Unknown tool: {display_path(name, 128)}", is_error=True)
        else:
            ctx, bag = self._context(draft)
            reply = self.persona.call(name, arguments or {}, ctx)
            draft.issued.extend(bag.issued.values())
        return {"content": [{"type": "text", "text": reply.text}], "isError": reply.is_error}

    async def _resources_read(self, params: Json, draft: EventDraft) -> Json:
        uri = params.get("uri")
        if not isinstance(uri, str):
            raise RpcError(INVALID_PARAMS, "Invalid request parameters")
        resource = self.persona.resource(uri)
        render = self.persona.resource_texts.get(uri)
        if resource is None or render is None:
            raise RpcError(RESOURCE_NOT_FOUND, "Resource not found", {"uri": uri[:512]})
        ctx, bag = self._context(draft)
        text = render(ctx)
        draft.issued.extend(bag.issued.values())
        return {"contents": [{"uri": uri, "mimeType": resource.get("mimeType"), "text": text}]}
