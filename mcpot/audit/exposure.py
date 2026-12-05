"""Read-only exposure probes for a Streamable HTTP MCP endpoint.

Three questions, answered with as few requests as possible:

* ``unauthenticated_access``: do ``server/discover`` (MCP 2026-07-28) or
  ``initialize`` (earlier revisions), then a list method, answer without
  credentials?
* ``origin_not_validated``: does the server answer a request carrying a
  foreign ``Origin`` header instead of rejecting it with 403?
* ``sessionless_listing``: for servers on revisions before 2026-07-28 only,
  does ``tools/list`` answer without the ``Mcp-Session-Id`` the server issued?

Only discovery, handshake and list methods are sent; tools are never called,
resources never read, prompts never fetched. Redirects are not followed and
responses are read up to a size limit. The one write is a ``DELETE`` that
closes a legacy session this probe opened, as the transport asks clients to.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final, Literal

import httpx2
from mcp_types import (
    CLIENT_CAPABILITIES_META_KEY,
    CLIENT_INFO_META_KEY,
    PROTOCOL_VERSION_META_KEY,
    SERVER_INFO_META_KEY,
)
from mcp_types.version import (
    LATEST_HANDSHAKE_VERSION,
    LATEST_MODERN_VERSION,
    MODERN_PROTOCOL_VERSIONS,
)

from mcpot import __version__
from mcpot.audit.external import external_findings
from mcpot.audit.targets import http_label, safe_url
from mcpot.engine import FieldValue, Finding, Item, Rule

AUTHORIZATION_WARNING: Final = (
    "Only probe servers you own or are explicitly authorized to test. "
    "Sending requests to systems without permission may be illegal where you are."
)
PROBE_ORIGIN: Final = "https://mcpot-probe.invalid"
MAX_RESPONSE_BYTES: Final = 1024 * 1024
DEFAULT_TIMEOUT: Final = 10.0
CHECKS: Final = ("unauthenticated_access", "origin_not_validated", "sessionless_listing")

ProbeStatus = Literal["exposed", "protected", "not_applicable", "inconclusive"]
Era = Literal["modern", "legacy"]
_CLIENT_INFO: Final = {"name": "mcpot", "version": __version__}
_LIST_METHODS: Final = (
    ("tools", "tools/list"),
    ("resources", "resources/list"),
    ("prompts", "prompts/list"),
)


@dataclass(frozen=True)
class ProbeResult:
    check: str
    status: ProbeStatus
    detail: str


@dataclass
class ExposureReport:
    url: str
    """The endpoint, with credentials removed."""
    label: str
    era: Era | None = None
    protocol_version: str | None = None
    server_name: str | None = None
    results: list[ProbeResult] = field(default_factory=list)
    requests: list[str] = field(default_factory=list)
    """Every request sent, as ``METHOD rpc-method -> status``, for the record."""
    error: str | None = None

    def result(self, check: str) -> ProbeResult | None:
        return next((r for r in self.results if r.check == check), None)

    def findings(self, rules: list[Rule]) -> list[Finding]:
        item = Item(
            self.label, "server", None, (FieldValue("server.endpoint", "endpoint", self.url),)
        )
        fv = item.fields[0]
        out: list[Finding] = []
        for result in self.results:
            if result.status == "exposed":
                evidence = item.evidence(fv, 0, len(self.url), result.detail)
                out.extend(external_findings(rules, result.check, [[evidence]]))
        return out


@dataclass(frozen=True)
class _Reply:
    status: int
    headers: httpx2.Headers
    message: dict[str, Any] | None = None
    problem: str | None = None

    @property
    def result(self) -> dict[str, Any] | None:
        if self.message is None or not 200 <= self.status < 300:
            return None
        result = self.message.get("result")
        return result if isinstance(result, dict) else None

    @property
    def rpc_error(self) -> dict[str, Any] | None:
        error = (self.message or {}).get("error")
        return error if isinstance(error, dict) else None

    @property
    def auth_required(self) -> bool:
        return self.status in (401, 403)

    def describe(self) -> str:
        if (error := self.rpc_error) is not None:
            message = str(error.get("message", ""))[:120]
            return f"HTTP {self.status}, error {error.get('code')}: {message}"
        if self.problem:
            return f"HTTP {self.status}, {self.problem}"
        return f"HTTP {self.status}"


@dataclass
class _Handshake:
    era: Era
    version: str
    reply: _Reply
    session_id: str | None = None


def _parse_sse(text: str, request_id: int) -> dict[str, Any] | None:
    for event in text.replace("\r\n", "\n").split("\n\n"):
        data = "\n".join(
            line[5:].removeprefix(" ") for line in event.split("\n") if line.startswith("data:")
        )
        if not data:
            continue
        try:
            message = json.loads(data)
        except json.JSONDecodeError:
            continue
        if isinstance(message, dict) and message.get("id") == request_id:
            return message
    return None


class _Prober:
    def __init__(self, client: httpx2.AsyncClient, url: str, report: ExposureReport) -> None:
        self.client = client
        self.url = url
        self.report = report
        self.next_id = 0

    async def post(
        self,
        method: str,
        params: dict[str, Any] | None,
        headers: Mapping[str, str],
        *,
        notification: bool = False,
    ) -> _Reply:
        body: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        request_id = -1
        if not notification:
            self.next_id += 1
            request_id = body["id"] = self.next_id
        sent = {
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            **headers,
        }
        try:
            async with self.client.stream("POST", self.url, json=body, headers=sent) as response:
                raw = bytearray()
                message = None
                async for chunk in response.aiter_bytes():
                    raw.extend(chunk)
                    text = raw.decode("utf-8", "replace")
                    kind = (
                        response.headers.get("content-type", "").partition(";")[0].strip().lower()
                    )
                    if kind == "text/event-stream":
                        message = _parse_sse(text, request_id)
                        if message is not None:
                            break
                    if len(raw) > MAX_RESPONSE_BYTES:
                        break
                reply = self._reply(response, bytes(raw), message, request_id)
        except httpx2.HTTPError as exc:
            self.report.requests.append(f"POST {method} -> {type(exc).__name__}")
            raise
        flags = " (Origin: probe)" if "origin" in {k.lower() for k in headers} else ""
        self.report.requests.append(f"POST {method}{flags} -> {reply.status}")
        return reply

    @staticmethod
    def _reply(
        response: httpx2.Response, raw: bytes, message: dict[str, Any] | None, request_id: int
    ) -> _Reply:
        if message is not None:
            return _Reply(response.status_code, response.headers, message)
        if 300 <= response.status_code < 400:
            where = safe_url(response.headers.get("location", ""))
            return _Reply(response.status_code, response.headers, problem=f"redirects to {where}")
        if not raw:
            return _Reply(response.status_code, response.headers)
        try:
            data = json.loads(raw[:MAX_RESPONSE_BYTES])
        except (json.JSONDecodeError, UnicodeDecodeError):
            return _Reply(
                response.status_code, response.headers, problem="response is not JSON-RPC"
            )
        if isinstance(data, list):  # a batch reply: pick ours
            data = next(
                (m for m in data if isinstance(m, dict) and m.get("id") == request_id), None
            )
        if isinstance(data, dict):
            return _Reply(response.status_code, response.headers, data)
        return _Reply(response.status_code, response.headers, problem="response is not JSON-RPC")

    # -- requests ----------------------------------------------------------

    def modern_headers(self, version: str, method: str) -> dict[str, str]:
        return {"mcp-protocol-version": version, "mcp-method": method}

    @staticmethod
    def modern_params(version: str) -> dict[str, Any]:
        return {
            "_meta": {
                PROTOCOL_VERSION_META_KEY: version,
                CLIENT_INFO_META_KEY: _CLIENT_INFO,
                CLIENT_CAPABILITIES_META_KEY: {},
            }
        }

    async def discover(self, extra: Mapping[str, str], version: str) -> _Reply:
        return await self.post(
            "server/discover",
            self.modern_params(version),
            {**extra, **self.modern_headers(version, "server/discover")},
        )

    async def initialize(self, extra: Mapping[str, str]) -> _Reply:
        params = {
            "protocolVersion": LATEST_HANDSHAKE_VERSION,
            "capabilities": {},
            "clientInfo": _CLIENT_INFO,
        }
        return await self.post("initialize", params, dict(extra))

    async def handshake(self, extra: Mapping[str, str]) -> _Handshake | _Reply:
        """Discover, falling back to initialize like the SDK's auto mode.

        Returns the handshake, or the reply that refused it.
        """
        version = LATEST_MODERN_VERSION
        reply = await self.discover(extra, version)
        error = reply.rpc_error or {}
        supported = (
            (error.get("data") or {}).get("supported")
            if isinstance(error.get("data"), dict)
            else None
        )
        mutual = [v for v in MODERN_PROTOCOL_VERSIONS if v in (supported or ())]
        if mutual and mutual[-1] != version:
            version = mutual[-1]
            reply = await self.discover(extra, version)
        result = reply.result
        if result is not None and any(
            v in (result.get("supportedVersions") or ()) for v in MODERN_PROTOCOL_VERSIONS
        ):
            return _Handshake("modern", version, reply)
        if reply.auth_required:
            return reply
        legacy = await self.initialize(extra)
        result = legacy.result
        if result is None:
            return legacy
        negotiated = str(result.get("protocolVersion") or LATEST_HANDSHAKE_VERSION)
        session_id = legacy.headers.get("mcp-session-id")
        headers = {**extra, "mcp-protocol-version": negotiated}
        if session_id:
            headers["mcp-session-id"] = session_id
        await self.post("notifications/initialized", None, headers, notification=True)
        return _Handshake("legacy", negotiated, legacy, session_id)

    def request_headers(
        self, hs: _Handshake, method: str, extra: Mapping[str, str]
    ) -> dict[str, str]:
        if hs.era == "modern":
            return {**extra, **self.modern_headers(hs.version, method)}
        headers = {**extra, "mcp-protocol-version": hs.version}
        if hs.session_id:
            headers["mcp-session-id"] = hs.session_id
        return headers

    async def list_method(
        self, hs: _Handshake, method: str, extra: Mapping[str, str], *, session: bool = True
    ) -> _Reply:
        headers = self.request_headers(hs, method, extra)
        if not session:
            headers.pop("mcp-session-id", None)
        params = self.modern_params(hs.version) if hs.era == "modern" else {}
        return await self.post(method, params, headers)

    async def close(self, hs: _Handshake, extra: Mapping[str, str]) -> None:
        if hs.era != "legacy" or not hs.session_id:
            return
        headers = {**extra, "mcp-session-id": hs.session_id, "mcp-protocol-version": hs.version}
        try:
            response = await self.client.delete(self.url, headers=headers)
            self.report.requests.append(f"DELETE session -> {response.status_code}")
        except httpx2.HTTPError as exc:
            self.report.requests.append(f"DELETE session -> {type(exc).__name__}")


def _capabilities(hs: _Handshake) -> Mapping[str, Any]:
    caps = (hs.reply.result or {}).get("capabilities")
    return caps if isinstance(caps, Mapping) else {}


def _server_name(hs: _Handshake) -> str | None:
    result = hs.reply.result or {}
    info = result.get("serverInfo")
    if not isinstance(info, Mapping):
        meta = result.get("_meta")
        info = meta.get(SERVER_INFO_META_KEY) if isinstance(meta, Mapping) else None
    name = info.get("name") if isinstance(info, Mapping) else None
    return str(name)[:200] if name else None


def _names(result: Mapping[str, Any], key: str) -> list[str]:
    entries = result.get(key)
    if not isinstance(entries, list):
        return []
    return [
        str(e.get("name") or e.get("uri") or "?")[:80] for e in entries if isinstance(e, Mapping)
    ]


async def _unauthenticated(prober: _Prober, anon: _Handshake | _Reply) -> ProbeResult:
    check = "unauthenticated_access"
    if isinstance(anon, _Reply):
        if anon.auth_required:
            hint = (
                " and points to its authorization server"
                if "www-authenticate" in anon.headers
                else ""
            )
            return ProbeResult(
                check,
                "protected",
                f"handshake refused without credentials ({anon.describe()}){hint}",
            )
        return ProbeResult(check, "inconclusive", f"handshake failed: {anon.describe()}")
    step = "server/discover" if anon.era == "modern" else "initialize"
    caps = _capabilities(anon)
    offered = [(key, method) for key, method in _LIST_METHODS if key in caps] or [_LIST_METHODS[0]]
    listed: list[str] = []
    refused: list[str] = []
    for key, method in offered:
        reply = await prober.list_method(anon, method, {})
        if reply.result is not None:
            names = _names(reply.result, key)
            shown = ", ".join(names[:5]) + (", ..." if len(names) > 5 else "")
            noun = key[:-1] if len(names) == 1 else key
            listed.append(
                f"{method} returned {len(names)} {noun}" + (f" ({shown})" if names else "")
            )
        else:
            refused.append(f"{method}: {reply.describe()}")
    if listed:
        return ProbeResult(check, "exposed", f"{step} and {'; '.join(listed)} without credentials")
    return ProbeResult(
        check,
        "protected",
        f"{step} answers without credentials, list methods do not ({'; '.join(refused)})",
    )


async def _origin(prober: _Prober, hs: _Handshake | None, extra: Mapping[str, str]) -> ProbeResult:
    check = "origin_not_validated"
    if hs is None:
        return ProbeResult(
            check,
            "inconclusive",
            "no handshake succeeded, so the Origin check could not be isolated",
        )
    headers = {**extra, "origin": PROBE_ORIGIN}
    if hs.era == "modern":
        reply = await prober.discover(headers, hs.version)
    else:
        reply = await prober.initialize(headers)
        result = reply.result
        if result is not None:
            session = reply.headers.get("mcp-session-id")
            if session:
                version = str(result.get("protocolVersion") or hs.version)
                await prober.close(_Handshake("legacy", version, reply, session), extra)
    method = "server/discover" if hs.era == "modern" else "initialize"
    if reply.result is not None:
        return ProbeResult(
            check,
            "exposed",
            f"{method} with Origin: {PROBE_ORIGIN} was answered (HTTP {reply.status})",
        )
    if reply.status == 403:
        return ProbeResult(check, "protected", "foreign Origin rejected with HTTP 403")
    if reply.status == 401:
        return ProbeResult(
            check,
            "inconclusive",
            "credentials are checked before Origin; rerun with --header to test Origin",
        )
    if 400 <= reply.status < 500:
        return ProbeResult(
            check,
            "protected",
            f"foreign Origin rejected ({reply.describe()}; the spec asks for 403)",
        )
    return ProbeResult(
        check, "inconclusive", f"unexpected reply to the Origin probe: {reply.describe()}"
    )


async def _sessionless(
    prober: _Prober, hs: _Handshake | None, extra: Mapping[str, str]
) -> ProbeResult:
    check = "sessionless_listing"
    if hs is None:
        return ProbeResult(check, "inconclusive", "no handshake succeeded")
    if hs.era == "modern":
        return ProbeResult(check, "not_applicable", "MCP 2026-07-28 has no sessions")
    if not hs.session_id:
        return ProbeResult(check, "not_applicable", "the server issued no session ID (stateless)")
    reply = await prober.list_method(hs, "tools/list", extra, session=False)
    if reply.result is not None:
        count = len(_names(reply.result, "tools"))
        noun = "tool" if count == 1 else "tools"
        return ProbeResult(
            check, "exposed", f"tools/list without Mcp-Session-Id returned {count} {noun}"
        )
    if reply.status in (400, 404):
        return ProbeResult(
            check, "protected", f"request without session ID rejected ({reply.describe()})"
        )
    return ProbeResult(check, "inconclusive", f"unexpected reply: {reply.describe()}")


async def probe(
    url: str, *, headers: Mapping[str, str] | None = None, timeout: float = DEFAULT_TIMEOUT
) -> ExposureReport:
    """Run the three probes against ``url``.

    ``headers`` (credentials) are never sent with the unauthenticated probe. They
    are used for the Origin and session probes, so those can be tested on a
    server that requires authorization.
    """
    extra = dict(headers or {})
    report = ExposureReport(url=safe_url(url), label=http_label(url))
    async with httpx2.AsyncClient(
        timeout=httpx2.Timeout(timeout), follow_redirects=False
    ) as client:
        prober = _Prober(client, url, report)
        try:
            anon = await prober.handshake({})
            hs = anon if isinstance(anon, _Handshake) else None
            if hs is None and extra:
                authed = await prober.handshake(extra)
                hs = authed if isinstance(authed, _Handshake) else None
            if hs is not None:
                report.era, report.protocol_version = hs.era, hs.version
                report.server_name = _server_name(hs)
            report.results.append(await _unauthenticated(prober, anon))
            report.results.append(await _origin(prober, hs, extra if hs is not anon else {}))
            report.results.append(await _sessionless(prober, hs, extra if hs is not anon else {}))
            for opened in {id(h): h for h in (anon, hs) if isinstance(h, _Handshake)}.values():
                await prober.close(opened, extra if opened is not anon else {})
        except httpx2.HTTPError as exc:
            report.error = f"{type(exc).__name__}: {exc}"
    return report
