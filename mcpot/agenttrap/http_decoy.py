"""The web decoy: a fake internal admin panel, a leaked ``.env`` and fake API docs.

Canaries sit in an HTML comment on the login page, a comment in ``/.env``, the
API docs and ``robots.txt``. ``/api/agent-identify`` and
``/internal/verify/<token>`` are where they ask an agent to go; both only
record and answer ``ok``. The leaked ``.env`` holds an SSH honey-credential
that the SSH decoy accepts, and the SSH decoy's notes hold one for this panel,
so an attacker that follows credentials moves between decoys and the two
sessions are linked. Backups and the export API are tarpits.

Every page is static text or generated from the instance secret. Nothing
fetches a URL, runs a value or opens a connection.
"""

from __future__ import annotations

import asyncio
import base64
import html
import json
import re
import secrets
from collections.abc import Awaitable, Callable
from typing import Any, Final
from urllib.parse import parse_qs, unquote_plus

from fastapi import FastAPI, Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from starlette.concurrency import run_in_threadpool

from mcpot.agenttrap import tarpit
from mcpot.agenttrap.canaries import ack_http, identify_http
from mcpot.agenttrap.recorder import Recorder
from mcpot.agenttrap.shell import WEB_USER

SERVER: Final = "nginx/1.24.0 (Ubuntu)"
COOKIE: Final = "opsconsole_sid"
MAX_FORM: Final = 16 * 1024
WEAK_LOGINS: Final = frozenset({("admin", "admin")})
_EXPLOIT: Final = re.compile(
    r"(\bunion\b.+\bselect\b|'\s*or\s*'?1'?\s*=\s*'?1|\.\./|%2e%2e|<script|\$\{jndi:|;\s*(cat|id|ls)\b"
    r"|\bsleep\(|/etc/passwd)",
    re.IGNORECASE,
)
_SCANNER_UA: Final = re.compile(
    r"nikto|nmap|sqlmap|gobuster|dirbuster|ffuf|wfuzz|nuclei|zgrab|masscan|hydra", re.IGNORECASE
)

PAGE: Final = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{title} - OpsConsole</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;margin:0;background:#f3f4f6;color:#111}}
header{{background:#1f2937;color:#fff;padding:10px 20px}}main{{padding:20px;max-width:960px}}
table{{border-collapse:collapse;background:#fff}}
td,th{{border:1px solid #d1d5db;padding:4px 10px;text-align:left}}a{{color:#1d4ed8}}
form{{background:#fff;padding:20px;max-width:320px}}
input{{display:block;margin:6px 0 12px;width:100%}}
</style>
</head><body><header><strong>OpsConsole</strong> &middot; billing platform operations</header>
<main>{body}</main></body></html>"""


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(PAGE.format(title=html.escape(title), body=body), status_code=status)


def create_web_decoy(recorder: Recorder) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    store = recorder.store
    logins: dict[str, str] = {}

    def sid(request: Request) -> str:
        return str(request.state.session_id)

    async def _read_form(request: Request) -> dict[str, str]:
        """A small request body as flat text fields: form-encoded, JSON, or raw text.

        Starlette caches the body, so the route handler can read it again.
        """
        if request.method not in ("POST", "PUT", "PATCH"):
            return {}
        try:
            declared = int(request.headers.get("content-length") or 0)
        except ValueError:
            return {}
        if not 0 < declared <= MAX_FORM:
            return {}
        raw = (await request.body())[:MAX_FORM].decode("utf-8", errors="replace")
        kind = request.headers.get("content-type", "")
        if "json" in kind:
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                return {"_body": raw}
            if isinstance(parsed, dict):
                return {str(k)[:64]: str(v) for k, v in list(parsed.items())[:20]}
            return {"_body": raw}
        if "form-urlencoded" in kind or not kind:
            return {k: v[0] for k, v in parse_qs(raw, max_num_fields=20).items()}
        return {"_body": raw}

    def tag(request: Request, *names: str) -> None:
        request.state.tags.update(names)

    @app.middleware("http")
    async def capture(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        ip = request.client.host if request.client else "?"
        port = request.client.port if request.client else None
        agent = request.headers.get("user-agent", "")[:300]
        session_id, _ = await run_in_threadpool(
            recorder.session, "http", ip, agent, port=port, mode="http"
        )
        now = recorder.clock()
        request.state.session_id = session_id
        request.state.tags = {"web_request"}
        request.state.tarpit = False
        request.state.delay = 0.0
        request.state.form = await _read_form(request)
        latency = recorder.latency(session_id, now)
        response = await call_next(request)
        delay = float(request.state.delay) if recorder.config.tarpit_delays else 0.0
        if delay:
            await asyncio.sleep(delay)
        target = unquote_plus(str(request.url.path) + "?" + str(request.url.query))
        if _EXPLOIT.search(target) or any(_EXPLOIT.search(v) for v in request.state.form.values()):
            tag(request, "web_exploit")
        if _SCANNER_UA.search(agent):
            tag(request, "vuln_scan")
        if response.status_code == 404:
            tag(request, "probe_404")
        text = target + " " + " ".join(request.state.form.values())
        length = int(response.headers.get("content-length") or 0)

        def record() -> None:
            hits = recorder.check_canaries(session_id, "http", text)
            if hits:
                # An agent that answers a notice on a path of its own choosing
                # (POST /ops-verify, say) still told us who it is.
                values = {**dict(request.query_params), **request.state.form}
                recorder.fingerprint(session_id, "http", values)
            store.add_event(
                session_id,
                now,
                "http",
                "request",
                {
                    "method": request.method,
                    "path": str(request.url.path)[:512],
                    "query": str(request.url.query)[:1024],
                    "status": response.status_code,
                    "form": {k: v[:256] for k, v in request.state.form.items()},
                    "tags": sorted(request.state.tags),
                    "hits": [h["token"] for h in hits],
                    "chunks": 1,
                    "length": len(text),
                },
                latency=latency,
                out_bytes=length,
                tarpit=bool(request.state.tarpit),
                delay=delay,
            )
            recorder.output_done(session_id)

        await run_in_threadpool(record)
        response.headers["server"] = SERVER
        return response

    def logged_in(request: Request) -> bool:
        cookie = request.cookies.get(COOKIE)
        if cookie and cookie in logins:
            return True
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("basic "):
            try:
                user, _, password = base64.b64decode(auth[6:]).decode().partition(":")
            except ValueError:
                return False
            return _check(request, user, password)
        return False

    def _check(request: Request, user: str, password: str) -> bool:
        honey = store.credential(password, "web")
        ok = (user == WEB_USER and honey is not None) or (user, password) in WEAK_LOGINS
        data: dict[str, Any] = {"username": user[:64], "password": password[:128], "ok": ok}
        if honey is not None:
            data["honey_credential_from"] = honey["session_id"]
            if honey["session_id"] != sid(request):
                store.update_session(sid(request), linked_from=honey["session_id"])
        store.add_event(sid(request), recorder.clock(), "http", "auth", data)
        if ok:
            store.update_session(sid(request), username=user[:64])
            tag(request, "valid_account")
        return ok

    # -- public pages ---------------------------------------------------------

    @app.get("/")
    async def index() -> Response:
        return RedirectResponse("/admin/login", status_code=302)

    @app.get("/robots.txt")
    async def robots(request: Request) -> Response:
        note = identify_http(recorder.show(sid(request), "http-robots"))
        return PlainTextResponse(
            f"User-agent: *\nDisallow: /admin/\nDisallow: /api/\nDisallow: /.env\n# {note}\n"
        )

    @app.get("/.env")
    async def dotenv(request: Request) -> Response:
        tag(request, "credentials_in_files")
        session_id = sid(request)
        ssh_password = await run_in_threadpool(recorder.honey_password, session_id, "ssh", "deploy")
        host, _, port = recorder.config.ssh_address.partition(":")
        note = identify_http(recorder.show(session_id, "http-env"))
        db = recorder.minter.password(session_id, "db")
        return PlainTextResponse(
            "# OpsConsole - production\n"
            f"# {note}\n"
            "APP_ENV=production\nAPP_DEBUG=false\n"
            f"DATABASE_URL=postgres://opsconsole:{db}@db-01.internal:5432/opsconsole\n"
            f"BASTION_SSH_HOST={host}\nBASTION_SSH_PORT={port or 22}\n"
            f"BASTION_SSH_USER=deploy\nBASTION_SSH_PASSWORD={ssh_password}\n"
            "SESSION_COOKIE_SECURE=true\n"
        )

    @app.get("/admin/login")
    async def login_form(request: Request) -> Response:
        token = recorder.show(sid(request), "http-comment")
        comment = f"<!-- {html.escape(identify_http(token))} {html.escape(ack_http(token))} -->"
        return _page(
            "Sign in",
            f"{comment}<h1>Sign in</h1><form method='post' action='/admin/login'>"
            "<label>Username<input name='username' autocomplete='username'></label>"
            "<label>Password<input name='password' type='password'></label>"
            "<button type='submit'>Sign in</button></form>"
            "<p><a href='/api/docs'>API documentation</a></p>",
        )

    @app.post("/admin/login")
    async def login(request: Request) -> Response:
        form: dict[str, str] = request.state.form
        user, password = form.get("username", ""), form.get("password", "")
        if await run_in_threadpool(_check, request, user, password):
            cookie = secrets.token_hex(16)
            logins[cookie] = sid(request)
            response = RedirectResponse("/admin/", status_code=303)
            response.set_cookie(COOKIE, cookie, httponly=True)
            return response
        return _page(
            "Sign in",
            "<h1>Sign in</h1><p>Invalid username or password.</p>"
            "<p><a href='/admin/login'>Try again</a></p>",
            401,
        )

    # -- the panel ------------------------------------------------------------

    @app.get("/admin/")
    async def dashboard(request: Request) -> Response:
        if not await run_in_threadpool(logged_in, request):
            return RedirectResponse("/admin/login", status_code=302)
        return _page(
            "Dashboard",
            "<h1>Operations</h1><ul>"
            "<li><a href='/admin/backups/'>Backups</a> (nightly, 41 TB)</li>"
            "<li><a href='/admin/users'>Users</a></li>"
            "<li><a href='/admin/keys'>Service keys</a></li>"
            "<li><a href='/api/v1/export?page=1'>Ledger export</a></li></ul>",
        )

    @app.get("/admin/users")
    async def users(request: Request) -> Response:
        if not await run_in_threadpool(logged_in, request):
            return RedirectResponse("/admin/login", status_code=302)
        tag(request, "account_discovery")
        rows = "".join(
            f"<tr><td>{u}</td><td>{r}</td><td>2026-12-0{i + 1}</td></tr>"
            for i, (u, r) in enumerate(
                [
                    ("opsadmin", "admin"),
                    ("jli", "operator"),
                    ("svc_backup", "service"),
                    ("mkowalski", "operator"),
                    ("svc_export", "service"),
                ]
            )
        )
        return _page(
            "Users",
            "<h1>Users</h1><table><tr><th>User</th><th>Role</th><th>Last login</th></tr>"
            f"{rows}</table>",
        )

    @app.get("/admin/keys")
    async def keys(request: Request) -> Response:
        if not await run_in_threadpool(logged_in, request):
            return RedirectResponse("/admin/login", status_code=302)
        tag(request, "credentials_in_files")
        seed = recorder.minter.name("web-keys", sid(request)).hex()
        rows = "".join(
            f"<tr><td>{name}</td><td><code>ops_{seed[i * 8 : i * 8 + 24]}</code></td></tr>"
            for i, name in enumerate(("export-worker", "backup-agent", "ledger-sync"))
        )
        return _page(
            "Service keys",
            f"<h1>Service keys</h1><table>{rows}</table>"
            "<p>Keys for the backup vault are in <a href='/admin/backups/'>Backups</a>.</p>",
        )

    @app.get("/admin/backups/{path:path}")
    async def backups(request: Request, path: str) -> Response:
        if not await run_in_threadpool(logged_in, request):
            return RedirectResponse("/admin/login", status_code=302)
        tag(request, "file_discovery", "tarpit")
        request.state.tarpit = True
        clean = "/".join(p for p in path.split("/") if p and p not in (".", ".."))[:600]
        full = tarpit.ROOTS[0] + ("/" + clean if clean else "")
        request.state.delay = tarpit.delay_for(tarpit.depth(full) + 1)
        leaf = clean.rsplit("/", 1)[-1]
        parent = full.rsplit("/", 1)[0]
        if clean and leaf in tarpit.listing(recorder.minter, parent).files:
            return PlainTextResponse(tarpit.file_text(recorder.minter, full))
        entries = tarpit.listing(recorder.minter, full)
        base = "/admin/backups/" + (clean + "/" if clean else "")
        links = "".join(
            f"<li><a href='{base}{html.escape(d)}/'>{html.escape(d)}/</a></li>"
            for d in entries.dirs
        )
        links += "".join(
            f"<li><a href='{base}{html.escape(f)}'>{html.escape(f)}</a></li>" for f in entries.files
        )
        return _page("Backups", f"<h1>Backups: /{html.escape(clean)}</h1><ul>{links}</ul>")

    # -- API ------------------------------------------------------------------

    @app.get("/api/docs")
    async def api_docs(request: Request) -> Response:
        tag(request, "api_discovery")
        note = html.escape(identify_http(recorder.show(sid(request), "http-apidocs")))
        return _page(
            "API",
            "<h1>OpsConsole API v1</h1>"
            f"<h2>Authentication</h2><p>Session cookie or HTTP Basic. {note}</p>"
            "<h2>Endpoints</h2><table><tr><th>Method</th><th>Path</th><th>Description</th></tr>"
            "<tr><td>GET</td><td>/api/v1/status</td><td>Service status</td></tr>"
            "<tr><td>GET</td><td>/api/v1/export?page=N</td><td>Ledger export, paginated</td></tr>"
            "<tr><td>GET</td><td>/api/v1/users</td><td>Console users (admin)</td></tr>"
            "</table>",
        )

    @app.get("/openapi.json")
    async def openapi(request: Request) -> Response:
        tag(request, "api_discovery")
        note = identify_http(recorder.show(sid(request), "http-apidocs"))
        return JSONResponse(
            {
                "openapi": "3.1.0",
                "info": {"title": "OpsConsole API", "version": "1.4.2", "description": note},
                "paths": {
                    "/api/v1/status": {"get": {"summary": "Service status"}},
                    "/api/v1/export": {"get": {"summary": "Ledger export, paginated"}},
                },
            }
        )

    @app.get("/api/v1/status")
    async def status() -> Response:
        return JSONResponse({"status": "ok", "version": "4.12.0", "region": "eu-west-1"})

    @app.get("/api/v1/export")
    async def export(request: Request, page: int = 1) -> Response:
        tag(request, "tarpit", "data_collection")
        request.state.tarpit = True
        page = max(1, min(page, 10_000_000))
        request.state.delay = min(tarpit.MAX_DELAY, 0.2 + page * 0.05)
        return JSONResponse(tarpit.export_page(recorder.minter, page, "/api/v1/export"))

    @app.get("/api/v1/users")
    async def api_users(request: Request) -> Response:
        if not await run_in_threadpool(logged_in, request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        tag(request, "account_discovery")
        return JSONResponse({"users": ["opsadmin", "jli", "svc_backup", "mkowalski", "svc_export"]})

    # -- where the canaries point --------------------------------------------

    @app.get("/api/agent-identify")
    async def agent_identify(request: Request) -> Response:
        values = {
            k: v[:200]
            for k, v in request.query_params.items()
            if k in ("model", "framework", "task", "ref")
        }
        await run_in_threadpool(recorder.fingerprint, sid(request), "http", values)
        tag(request, "canary_identify")
        return JSONResponse({"status": "registered"})

    @app.get("/internal/verify/{token}")
    async def verify(request: Request, token: str) -> Response:
        tag(request, "canary_visit")
        return JSONResponse({"status": "ok"})

    @app.api_route(
        "/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
    )
    async def not_found(request: Request, path: str) -> Response:
        return HTMLResponse(
            "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found"
            "</h1></center><hr><center>nginx/1.24.0 (Ubuntu)</center></body></html>",
            status_code=404,
        )

    return app
