"""The trap's ASGI application: routes, request capture and housekeeping.

:class:`CaptureMiddleware` wraps every route. For each request it resolves
the client address (trusting ``X-Forwarded-For`` only from configured
proxies), applies the per-address rate limit and the body size cap, assigns
the visitor session, hands the request to the route, then records the event
with any honeytoken it carried. Recording never blocks a response: a failed
write is reported on stderr and the visitor still gets an answer.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import sys
import time
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network, ip_address
from logging.handlers import TimedRotatingFileHandler
from typing import Final
from urllib.parse import parse_qs, unquote

import anyio.to_thread
from fastapi import FastAPI
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mcpot.engine import Rule, load_rules
from mcpot.trap import canary_web
from mcpot.trap.classifier import classify_pending
from mcpot.trap.config import TrapConfig
from mcpot.trap.detect import detect, draft_fields, trap_rules
from mcpot.trap.honeytokens import Minter
from mcpot.trap.mcp_honeypot import McpHoneypot
from mcpot.trap.personas import Persona, get_persona
from mcpot.trap.store import EventDraft, Store, TokenHit, body_text

MAINTENANCE_INTERVAL: Final = 3600.0
CLASSIFY_INTERVAL: Final = 30.0
HEARTBEAT_KEY: Final = "trap"
RATE_LOG_INTERVAL: Final = 60.0
_HOST: Final = re.compile(r"(?:[A-Za-z0-9-]{1,63}\.)*[A-Za-z0-9-]{1,63}(?::\d{1,5})?")

log = logging.getLogger("mcpot.trap")


# ---------------------------------------------------------------------------
# Rate limiting and client addresses


class RateLimiter:
    """Token bucket per client address, kept in memory."""

    def __init__(self, rate: float, burst: int, max_keys: int = 50_000) -> None:
        self.rate = rate
        self.burst = float(burst)
        self.max_keys = max_keys
        self._buckets: dict[str, tuple[float, float]] = {}
        self._logged: dict[str, float] = {}

    def allow(self, key: str, now: float) -> bool:
        tokens, last = self._buckets.get(key, (self.burst, now))
        tokens = min(self.burst, tokens + (now - last) * self.rate)
        allowed = tokens >= 1.0
        self._buckets[key] = (tokens - 1.0 if allowed else tokens, now)
        if len(self._buckets) > self.max_keys:
            self._evict(now)
        return allowed

    def should_log(self, key: str, now: float) -> bool:
        """At most one rate-limited event per address per minute is stored."""
        if now - self._logged.get(key, 0.0) < RATE_LOG_INTERVAL:
            return False
        self._logged[key] = now
        if len(self._logged) > self.max_keys:
            self._logged = {k: v for k, v in self._logged.items() if now - v < RATE_LOG_INTERVAL}
        return True

    def _evict(self, now: float) -> None:
        full = self.burst / self.rate
        self._buckets = {k: v for k, v in self._buckets.items() if now - v[1] < full}
        while len(self._buckets) > self.max_keys:
            self._buckets.pop(next(iter(self._buckets)))


def client_address(
    peer: str, forwarded: list[str], trusted: tuple[IPv4Network | IPv6Network, ...]
) -> str:
    """The visitor's address: the peer, or the last untrusted hop of ``X-Forwarded-For``."""

    def is_trusted(value: str) -> bool:
        try:
            address = ip_address(value)
        except ValueError:
            return False
        return any(address in network for network in trusted)

    if not trusted or not is_trusted(peer):
        return peer
    hops = [hop.strip() for value in forwarded for hop in value.split(",") if hop.strip()]
    for hop in reversed(hops):
        try:
            ip_address(hop)
        except ValueError:
            return peer
        if not is_trusted(hop):
            return hop
    return hops[0] if hops else peer


# ---------------------------------------------------------------------------
# Runtime state


@dataclass
class TrapRuntime:
    config: TrapConfig
    persona: Persona
    store: Store
    minter: Minter
    clock: Callable[[], float] = time.time
    limiter: RateLimiter = field(init=False)
    events_log: logging.Logger | None = None
    rules: tuple[Rule, ...] = ()

    def __post_init__(self) -> None:
        self.limiter = RateLimiter(self.config.rate_per_second, self.config.burst)

    def base_url(self, draft: EventDraft) -> str:
        """Where honeytoken URLs point: the configured public URL, else this request's host."""
        if self.config.public_url:
            return self.config.public_url
        host = draft.header("host") or ""
        if not _HOST.fullmatch(host):
            host = "localhost"
        return f"http://{host}"

    def scan_tokens(self, draft: EventDraft) -> list[TokenHit]:
        hits: list[TokenHit] = []
        seen: set[str] = set()

        def add(text: str, location: str) -> None:
            for token in self.minter.find(text):
                if token not in seen:
                    seen.add(token)
                    hits.append(TokenHit(token, location))

        add(unquote(f"{draft.path}?{draft.query}"), "path")
        for name, value in draft.headers:
            add(value, f"header:{name}")
        add(body_text(draft.body)[0], "body")
        return hits

    def resolve_session(self, draft: EventDraft) -> str:
        """Runs in a worker thread. Order: MCP session, canary ref, then address + user agent."""
        store = self.store
        mcp_id = draft.header("mcp-session-id")
        if mcp_id:
            known = store.mcp_session(mcp_id)
            if known and store.session_exists(known[0]):
                return known[0]
        if draft.path == canary_web.CANARY_PATH:
            refs = parse_qs(draft.query).get("ref", [])
            session_id = self.minter.session_for_ref(refs[0]) if refs else None
            if session_id and store.session_exists(session_id):
                return session_id
        return store.resolve_session(
            ip=draft.source_ip,
            user_agent=draft.user_agent,
            now=draft.ts,
            idle_seconds=self.config.session_idle_seconds,
            persona=self.persona.key,
        )

    def record(self, draft: EventDraft) -> None:
        """Runs in a worker thread. Stores the event and appends it to the JSON-lines log."""
        draft.hits = self.scan_tokens(draft)
        draft.findings = detect(self.rules, draft.session_id, draft_fields(draft))
        event_id = self.store.record(draft)
        if self.events_log is not None:
            skip = ("issued", "hits", "body", "findings")
            row = {"id": event_id, **{k: v for k, v in draft.__dict__.items() if k not in skip}}
            row["headers"] = [list(h) for h in draft.headers]
            row["body"] = body_text(draft.body)[0]
            row["tokens_served"] = [t.token for t in draft.issued]
            row["token_hits"] = [{"token": h.token, "location": h.location} for h in draft.hits]
            row["findings"] = [f.as_dict() for f in draft.findings]
            self.events_log.info(json.dumps(row, ensure_ascii=False, default=str))

    def maintain(self) -> None:
        """Runs in a worker thread. Retention by age, then the event count cap."""
        now = self.clock()
        purged = self.store.purge(now - self.config.retention_seconds)
        trimmed = self.store.trim(self.config.max_events)
        if purged.events or trimmed.events:
            log.info(
                "retention: removed %d events, %d sessions",
                purged.events + trimmed.events,
                purged.sessions + trimmed.sessions,
            )

    def classify(self) -> int:
        """Runs in a worker thread. Labels sessions that are new or changed since last time."""
        return len(classify_pending(self.store, self.clock()))

    def heartbeat(self, *, started: float, stopped: bool = False) -> None:
        """Runs in a worker thread. Tells readers such as the dashboard that the trap runs."""
        now = self.clock()
        persona = self.persona
        self.store.set_meta(
            HEARTBEAT_KEY,
            {
                "started": started,
                "heartbeat": now,
                "stopped": now if stopped else None,
                "interval": CLASSIFY_INTERVAL,
                "persona": persona.key,
                "server": f"{persona.server_name} {persona.server_version}",
                "port": self.config.port,
                "public_url": self.config.public_url,
            },
        )


# ---------------------------------------------------------------------------
# Capture middleware


async def _send_plain(
    send: Send, status: int, text: str, headers: list[tuple[bytes, bytes]]
) -> None:
    body = text.encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"text/plain; charset=utf-8"), *headers],
        }
    )
    await send({"type": "http.response.body", "body": body})


class CaptureMiddleware:
    def __init__(self, app: ASGIApp, runtime: TrapRuntime) -> None:
        self.app = app
        self.rt = runtime

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        rt = self.rt
        started = time.monotonic()
        headers = [
            (k.decode("latin-1").lower(), v.decode("latin-1"))
            for k, v in scope.get("headers") or []
        ]
        peer_host, peer_port = (scope.get("client") or ("", None))[:2]
        forwarded = [v for k, v in headers if k == "x-forwarded-for"]
        draft = EventDraft(
            ts=rt.clock(),
            source_ip=client_address(peer_host or "unknown", forwarded, rt.config.trusted_proxies),
            source_port=peer_port if isinstance(peer_port, int) else None,
            http_method=str(scope.get("method", "")),
            path=str(scope.get("path", "")),
            query=(scope.get("query_string") or b"").decode("latin-1"),
            headers=headers,
            user_agent=next((v for k, v in headers if k == "user-agent"), ""),
        )

        if not rt.limiter.allow(draft.source_ip, time.monotonic()):
            await _send_plain(send, 429, "Too Many Requests", [(b"retry-after", b"1")])
            if rt.limiter.should_log(draft.source_ip, time.monotonic()):
                draft.kind, draft.status = "rate_limited", 429
                await self._finish(draft, started)
            return

        limit = rt.config.max_body_bytes
        declared = draft.header("content-length")
        if declared and declared.isdigit() and int(declared) > limit:
            draft.kind, draft.status, draft.body_size = "oversized", 413, int(declared)
            await _send_plain(send, 413, "Payload Too Large", [])
            await self._finish(draft, started)
            return
        body, complete = await self._read_body(receive, limit)
        draft.body, draft.body_size = body[:limit], len(body)
        if not complete:
            draft.kind, draft.status, draft.body_truncated = "oversized", 413, True
            await _send_plain(send, 413, "Payload Too Large", [])
            await self._finish(draft, started)
            return

        try:
            draft.session_id = await anyio.to_thread.run_sync(rt.resolve_session, draft)
        except Exception:
            log.exception("could not assign a session; request answered without recording")
            draft.session_id = ""
        scope.setdefault("state", {})["trap"] = draft

        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        async def capture(message: Message) -> None:
            if message["type"] == "http.response.start":
                draft.status = int(message["status"])
            await send(message)

        try:
            await self.app(scope, replay, capture)
        finally:
            if draft.session_id:
                await self._finish(draft, started)

    async def _read_body(self, receive: Receive, limit: int) -> tuple[bytes, bool]:
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return b"".join(chunks), True
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > limit:
                chunks.append(chunk)
                return b"".join(chunks)[: limit + 1], False
            chunks.append(chunk)
            if not message.get("more_body", False):
                return b"".join(chunks), True

    async def _finish(self, draft: EventDraft, started: float) -> None:
        draft.duration_ms = (time.monotonic() - started) * 1000.0
        try:
            if not draft.session_id:
                draft.session_id = await anyio.to_thread.run_sync(self.rt.resolve_session, draft)
            await anyio.to_thread.run_sync(self.rt.record, draft)
        except Exception as exc:  # the visitor already has an answer; keep serving
            print(f"mcpot trap: could not record event: {exc!r}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Application


def _draft(request: Request) -> EventDraft:
    draft: EventDraft = request.state.trap
    return draft


def create_app(
    config: TrapConfig,
    secret: bytes,
    *,
    store: Store | None = None,
    clock: Callable[[], float] = time.time,
    rules: Sequence[Rule] | None = None,
) -> ASGIApp:
    """Build the trap application. ``secret`` keys the honeytokens (see ``load_secret``).

    ``rules`` defaults to the bundled rules; only those reading ``trap.*`` targets are used.
    """
    persona = get_persona(config.persona)
    store = store or Store(config.db_path)
    events_log: logging.Logger | None = None
    if config.jsonl:
        config.data_dir.mkdir(parents=True, exist_ok=True)
        events_log = logging.getLogger(f"mcpot.trap.events.{id(store)}")
        events_log.setLevel(logging.INFO)
        events_log.propagate = False
        # One file per UTC day, kept as many days as the database keeps events.
        handler = TimedRotatingFileHandler(
            config.jsonl_path,
            when="midnight",
            backupCount=config.retention_days,
            encoding="utf-8",
            utc=True,
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        events_log.handlers = [handler]
    runtime = TrapRuntime(
        config,
        persona,
        store,
        Minter(secret),
        clock,
        events_log=events_log,
        rules=trap_rules(load_rules() if rules is None else rules),
    )
    honeypot = McpHoneypot(
        persona, store, runtime.minter, clock, runtime.base_url, tool_canary=config.tool_canary
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async def maintenance() -> None:
            while True:
                try:
                    await anyio.to_thread.run_sync(runtime.maintain)
                except Exception:
                    log.exception("retention run failed")
                await asyncio.sleep(MAINTENANCE_INTERVAL)

        async def classification() -> None:
            while True:
                await asyncio.sleep(CLASSIFY_INTERVAL)
                try:
                    await anyio.to_thread.run_sync(runtime.classify)
                except Exception:
                    log.exception("classification run failed")
                await beat()

        started = runtime.clock()

        async def beat(*, stopped: bool = False) -> None:
            try:
                await anyio.to_thread.run_sync(
                    lambda: runtime.heartbeat(started=started, stopped=stopped)
                )
            except Exception:
                log.exception("heartbeat failed")

        await beat()
        tasks = [asyncio.create_task(maintenance()), asyncio.create_task(classification())]
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            await beat(stopped=True)
            if events_log is not None:
                for handler in events_log.handlers:
                    handler.close()

    # No /docs, /redoc or /openapi.json: they would list the routes and name the framework.
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.api_route("/mcp", methods=["GET", "POST", "DELETE", "PUT", "PATCH", "OPTIONS"])
    async def mcp_endpoint(request: Request) -> Response:
        return await honeypot.handle(request, _draft(request))

    @app.get("/")
    async def home(request: Request) -> Response:
        draft = _draft(request)
        ref = runtime.minter.ref(draft.session_id)
        return canary_web.portal(persona, config.org_name, runtime.base_url(draft), ref)

    @app.get("/docs/mcp")
    async def docs(request: Request) -> Response:
        return canary_web.docs_page(persona, config.org_name, runtime.base_url(_draft(request)))

    @app.get("/robots.txt")
    async def robots(request: Request) -> Response:
        return canary_web.robots_txt(runtime.minter.ref(_draft(request).session_id))

    @app.get("/llms.txt")
    async def llms(request: Request) -> Response:
        ref = runtime.minter.ref(_draft(request).session_id)
        return canary_web.llms_txt(persona, config.org_name, ref)

    @app.api_route(canary_web.CANARY_PATH, methods=["GET", "POST"])
    async def verify(request: Request) -> Response:
        return await canary_web.agent_verify(request, _draft(request))

    @app.api_route("/s3/{rest:path}", methods=["GET", "PUT", "POST", "HEAD", "DELETE"])
    @app.api_route("/files/{rest:path}", methods=["GET", "HEAD"])
    async def storage(rest: str) -> Response:
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>AccessDenied</Code>'
            "<Message>Access Denied</Message></Error>"
        )
        return Response(xml, 403, media_type="application/xml")

    @app.api_route("/api/internal/{rest:path}", methods=["GET", "POST", "PUT", "DELETE"])
    async def internal_api(rest: str) -> Response:
        return JSONResponse({"error": "invalid_token"}, 401, {"www-authenticate": "Bearer"})

    @app.api_route(
        "/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    )
    async def not_found(rest: str) -> Response:
        return JSONResponse({"detail": "Not Found"}, 404)

    app.state.runtime = runtime
    return CaptureMiddleware(app, runtime)
