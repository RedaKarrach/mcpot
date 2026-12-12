"""The dashboard: sessions, candidate rules and audit reports, behind a token.

It reads the trap database read-only. The one thing it writes is the result
of a review: Promote and Reject move a candidate file, through the same
functions as ``mcpot rules promote`` and ``mcpot rules reject``.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qs, urlencode

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException

from mcpot import __version__
from mcpot.agenttrap.canaries import CHANNELS as CANARY_CHANNELS
from mcpot.audit.report import detail_of, location_text
from mcpot.dashboard import agenttrap_view as av
from mcpot.dashboard import data as d
from mcpot.dashboard import render as r
from mcpot.dashboard.agenttrap_view import AgentTrapReader
from mcpot.dashboard.auth import COOKIE, Auth, LoginLimiter
from mcpot.engine import RuleLoadError
from mcpot.engine.mitre import ATLAS_TECHNIQUES, ATTACK_TECHNIQUES, atlas_url, attack_url
from mcpot.engine.models import Precision, RuleStatus, Severity
from mcpot.engine.rulefiles import (
    CandidateError,
    candidate_files,
    promote,
    reject,
    reviewed_rules,
)
from mcpot.trap.extractor import SUGGESTED_MAPPING, Source
from mcpot.trap.store import TOKEN_REUSE_ATLAS, TOKEN_REUSE_ATTACK, Store

HERE: Final = Path(__file__).parent
VIA: Final = "the mcpot dashboard"
MAX_FORM_BYTES: Final = 16 * 1024
THEME_COOKIE: Final = "mcpot_theme"
_SESSION_ID = re.compile(r"[0-9a-f]{16}")
_AGENT_SESSION_ID = re.compile(r"[0-9a-f]{16}")
_CANDIDATE_ID = re.compile(r"MCPOT-C-[0-9a-f]{8}")
_RULE_ID = re.compile(r"MCPOT-\d{3}")

CSP: Final = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self';"
    " connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)
SECURITY_HEADERS: Final[Mapping[str, str]] = {
    "content-security-policy": CSP,
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "same-origin",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
}


@dataclass(frozen=True)
class DashboardSettings:
    data_dir: Path
    rules_dir: Path
    reports_dir: Path
    token: str
    name: str = "mcpot"


class Reader:
    """Opens ``trap.db`` read-only once it exists; until then pages show empty states."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._store: Store | None = None
        self._lock = threading.Lock()

    def store(self) -> Store | None:
        with self._lock:
            if self._store is None and self.db_path.is_file():
                try:
                    self._store = Store(self.db_path, readonly=True)
                except sqlite3.Error:
                    return None
            return self._store

    def close(self) -> None:
        with self._lock:
            if self._store is not None:
                self._store.close()
                self._store = None


def _templates() -> Environment:
    env = Environment(
        loader=FileSystemLoader(HERE / "templates"),
        autoescape=select_autoescape(default=True, default_for_string=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.globals.update(
        url=r.url,
        vis=r.vis,
        utc=r.utc,
        short_time=r.short_time,
        ago=r.ago,
        duration=r.duration,
        marked=r.marked,
        excerpt_marked=r.excerpt_marked,
        json_html=r.json_html,
        yaml_html=r.yaml_html,
        meter=r.meter,
        donut=r.donut,
        class_totals=r.class_totals,
        class_name=r.class_name,
        drop=r.drop,
        RANGE_LABELS=r.RANGE_LABELS,
        FILTER_LABELS=r.FILTER_LABELS,
        range_text=r.range_text,
        step_text=r.step_text,
        compact=r.compact,
        local_time=d.local_time,
        technique_name=d.technique_name,
        atlas_url=atlas_url,
        attack_url=attack_url,
        location_text=location_text,
        detail_of=detail_of,
        CLASSES=d.CLASSES,
        VERDICTS=av.VERDICTS,
        DECOYS=av.DECOYS,
        VERDICT_TEXT={
            "ai_agent": "Likely AI agent",
            "script": "Script",
            "human": "Human",
            "unknown": "Unknown",
            "pending": "Pending",
        },
        CHANNELS=CANARY_CHANNELS,
        RANGES=tuple(d.RANGES),
        SEVERITIES=tuple(s.value for s in reversed(Severity)),
        ATLAS=ATLAS_TECHNIQUES,
        ATTACK=ATTACK_TECHNIQUES,
        TOKEN_REUSE_IDS=(*TOKEN_REUSE_ATLAS, *TOKEN_REUSE_ATTACK),
        version=__version__,
    )
    return env


def _safe_next(value: str) -> str:
    """A local path to return to after login; anything else goes to the overview."""
    if value.startswith("/") and not value.startswith(("//", "/\\")) and "\n" not in value:
        return value[:2000]
    return "/"


async def _read_form(request: Request) -> dict[str, list[str]]:
    kind = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if kind != "application/x-www-form-urlencoded":
        raise HTTPException(415, "expected a form")
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_FORM_BYTES:
            raise HTTPException(413, "form too large")
    return parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True,
                    max_num_fields=200)  # fmt: skip


def _theme(request: Request) -> str:
    """``dark`` or ``light``, from the cookie the theme switch sets."""
    return "dark" if request.cookies.get(THEME_COOKIE) == "dark" else "light"


def _first(form: Mapping[str, list[str]], key: str) -> str:
    values = form.get(key) or [""]
    return values[0]


def create_dashboard(
    settings: DashboardSettings, *, clock: Callable[[], float] = time.time
) -> FastAPI:
    auth = Auth(settings.token)
    limiter = LoginLimiter()
    reader = Reader(settings.data_dir / "trap.db")
    agent_reader = AgentTrapReader(settings.data_dir / "agenttrap.db")
    env = _templates()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            reader.close()
            agent_reader.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    # -- plumbing ---------------------------------------------------------

    @app.middleware("http")
    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        path = request.url.path
        public = path == "/login" or path.startswith("/static/")
        if not public and not auth.authenticated(request):
            if request.method == "GET":
                target = path + (f"?{request.url.query}" if request.url.query else "")
                response: Response = RedirectResponse(
                    "/login?" + urlencode({"next": target}) if target != "/" else "/login",
                    status_code=303,
                )
            else:
                response = Response("sign in first", status_code=401, media_type="text/plain")
        elif request.method == "POST" and not _same_origin(request):
            response = Response("cross-origin form refused", status_code=403,
                                media_type="text/plain")  # fmt: skip
        else:
            response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        cache = "public, max-age=3600" if path.startswith("/static/") else "no-store"
        response.headers["cache-control"] = cache
        return response

    def _same_origin(request: Request) -> bool:
        """Browsers send Origin on every POST; with ``Referrer-Policy: same-origin`` a
        cross-site form arrives as ``Origin: null`` and is refused here. Scripts that
        send no Origin still need the token, and forms also carry a CSRF value."""
        origin = request.headers.get("origin")
        if origin is None:
            return True
        host = request.headers.get("host", "")
        return origin in (f"http://{host}", f"https://{host}")

    def page(
        request: Request, template: str, name: str, status: int = 200, **values: Any
    ) -> HTMLResponse:
        now = clock()
        query = dict(request.query_params)
        window = values.pop("window", None) or d.parse_range(query, now)
        context = {
            "theme": _theme(request),
            "page": name,
            "path": request.url.path,
            "query": query,
            "name": settings.name,
            "status": d.trap_status(reader.store(), now),
            "window": window,
            "range_params": window.params(),
            "csrf": auth.csrf,
            "now": now,
            "candidate_count": len(candidate_files(settings.rules_dir)),
            "settings": settings,
            **values,
        }
        html = env.get_template(template).render(context)
        return HTMLResponse(html, status_code=status)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> Response:
        if not auth.authenticated(request):
            return Response(str(exc.detail), status_code=exc.status_code, media_type="text/plain")
        return page(
            request, "error.html", "error", exc.status_code,
            code=exc.status_code, message=str(exc.detail),
        )  # fmt: skip

    # -- login ------------------------------------------------------------

    @app.get("/login")
    def login_form(request: Request) -> Response:
        if auth.authenticated(request):
            return RedirectResponse(_safe_next(request.query_params.get("next", "/")), 303)
        html = env.get_template("login.html").render(
            name=settings.name,
            next=_safe_next(request.query_params.get("next", "/")),
            error=None,
            theme=_theme(request),
        )
        return HTMLResponse(html)

    @app.post("/login")
    async def login(request: Request) -> Response:
        form = await _read_form(request)
        key = request.client.host if request.client else "-"
        target = _safe_next(_first(form, "next"))
        if limiter.blocked(key):
            error, status = "Too many failed attempts. Wait 15 minutes.", 429
        elif auth.matches(_first(form, "token")):
            limiter.succeeded(key)
            response = RedirectResponse(target, status_code=303)
            response.set_cookie(
                COOKIE,
                auth.session_value,
                httponly=True,
                samesite="strict",
                secure=request.url.scheme == "https",
                path="/",
            )
            return response
        else:
            limiter.failed(key)
            error, status = "That token is not the one this dashboard was started with.", 401
        html = env.get_template("login.html").render(
            name=settings.name, next=target, error=error, theme=_theme(request)
        )
        return HTMLResponse(html, status_code=status)

    @app.post("/logout")
    async def logout(request: Request) -> Response:
        form = await _read_form(request)
        if not auth.csrf_ok(_first(form, "csrf")):
            raise HTTPException(403, "the form was not sent from this dashboard")
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(COOKIE, path="/")
        return response

    # -- trap -------------------------------------------------------------

    @app.get("/")
    def overview_page(request: Request) -> Response:
        store = reader.store()
        window = d.parse_range(dict(request.query_params), clock())
        summary = d.overview(store, window) if store else None
        chart = (
            r.event_chart(summary.buckets, window, window.params())
            if summary and summary.totals["events"]
            else None
        )
        sets = d.rule_sets(settings.rules_dir)
        return page(
            request,
            "overview.html",
            "overview",
            window=window,
            summary=summary,
            chart=chart,
            candidates=sets.candidates[:6],
        )

    @app.get("/sessions")
    def sessions_page(request: Request) -> Response:
        store = reader.store()
        params = dict(request.query_params)
        window = d.parse_range(params, clock())
        query = d.SessionQuery.parse(params)
        result = d.session_page(store, window, query) if store else d.SessionPage([], 0, 1, 1)
        template = "_session_rows.html" if params.get("partial") == "rows" else "sessions.html"
        return page(request, template, "sessions", window=window, sq=query, result=result)

    @app.get("/sessions/{session_id}")
    def session_page(request: Request, session_id: str) -> Response:
        store = reader.store()
        if not _SESSION_ID.fullmatch(session_id) or store is None:
            raise HTTPException(404, f"no session {session_id[:40]}")
        detail = d.session_detail(store, session_id)
        if detail is None:
            raise HTTPException(404, f"no session {session_id}")
        return page(request, "session.html", "sessions", detail=detail)

    @app.get("/sessions/{session_id}/export.json")
    def session_export(session_id: str) -> Response:
        store = reader.store()
        detail = (
            d.session_detail(store, session_id)
            if store is not None and _SESSION_ID.fullmatch(session_id)
            else None
        )
        if detail is None:
            raise HTTPException(404, f"no session {session_id[:40]}")
        body = json.dumps(detail.export(), ensure_ascii=False, indent=2, default=str)
        return Response(
            body,
            media_type="application/json",
            headers={"content-disposition": f'attachment; filename="session-{session_id}.json"'},
        )

    # -- agent trap -----------------------------------------------------------

    @app.get("/agent-trap")
    def agent_trap_page(request: Request) -> Response:
        params = dict(request.query_params)
        window = d.parse_range(params, clock())
        filters = av.Filters.parse(params)
        result = av.listing(agent_reader.store(), window.start, window.end, filters)
        return page(
            request, "agenttrap.html", "agent-trap", window=window, af=filters, result=result,
            db_present=agent_reader.store() is not None,
        )  # fmt: skip

    @app.get("/agent-trap/{session_id}")
    def agent_trap_session(request: Request, session_id: str) -> Response:
        if not _AGENT_SESSION_ID.fullmatch(session_id):
            raise HTTPException(404, f"no agent-trap session {session_id[:40]}")
        found = av.detail(agent_reader.store(), session_id)
        if found is None:
            raise HTTPException(404, f"no agent-trap session {session_id}")
        return page(request, "agenttrap_session.html", "agent-trap", detail=found)

    @app.get("/agent-trap/{session_id}/record.json")
    def agent_trap_record(session_id: str) -> Response:
        found = (
            av.detail(agent_reader.store(), session_id)
            if _AGENT_SESSION_ID.fullmatch(session_id)
            else None
        )
        if found is None:
            raise HTTPException(404, f"no agent-trap session {session_id[:40]}")
        return Response(
            json.dumps(found["record"], ensure_ascii=False, indent=2),
            media_type="application/json",
            headers={"content-disposition": f'attachment; filename="agent-trap-{session_id}.json"'},
        )

    @app.get("/search")
    def search(request: Request) -> Response:
        ids = [p.name[:16] for p in candidate_files(settings.rules_dir)]
        target = d.search_target(reader.store(), request.query_params.get("q", "")[:300], ids)
        return RedirectResponse(target, status_code=303)

    # -- rules ------------------------------------------------------------

    def _candidate(cid: str) -> d.CandidateView:
        if not _CANDIDATE_ID.fullmatch(cid):
            raise HTTPException(404, f"no candidate {cid[:40]}")
        for view in d.rule_sets(settings.rules_dir).candidates:
            if view.id == cid:
                return view
        raise HTTPException(404, f"no candidate {cid} in {settings.rules_dir / 'candidates'}")

    @app.get("/rules")
    def rules_page(request: Request) -> Response:
        params = request.query_params
        flash = None
        cid, rid = params.get("promoted", ""), params.get("as", "")
        if _CANDIDATE_ID.fullmatch(cid) and _RULE_ID.fullmatch(rid):
            flash = ("promoted", cid, rid)
        elif _CANDIDATE_ID.fullmatch(params.get("rejected", "")):
            flash = ("rejected", params["rejected"], "")
        return page(
            request, "rules.html", "rules", sets=d.rule_sets(settings.rules_dir), flash=flash
        )

    def _review_page(
        request: Request,
        view: d.CandidateView,
        *,
        error: str | None = None,
        chosen: Mapping[str, Any] | None = None,
        status: int = 200,
    ) -> HTMLResponse:
        rule = view.rule
        rows: list[d.EvidenceRow] = []
        missing = 0
        labels: dict[str, str | None] = {}
        if rule is not None:
            rows, missing, labels = d.candidate_evidence(reader.store(), rule)
        source: Source = "path" if view.source == "probe path" else "tool_args"
        atlas, attack = SUGGESTED_MAPPING[source]
        defaults = {
            "atlas": list(rule.mapping.atlas) if rule and rule.mapping.atlas else list(atlas),
            "attack": list(rule.mapping.attack) if rule and rule.mapping.attack else list(attack),
            "severity": rule.severity.value if rule else "medium",
            "precision": rule.precision.value if rule else "low",
            "status": "experimental",
            "reason": "",
        }
        return page(
            request,
            "rule.html",
            "rules",
            status,
            view=view,
            text=d.candidate_text(view),
            rows=rows,
            missing=missing,
            labels=labels,
            error=error,
            form={**defaults, **(chosen or {})},
        )

    @app.get("/rules/{cid}")
    def rule_page(request: Request, cid: str) -> Response:
        return _review_page(request, _candidate(cid))

    @app.post("/rules/{cid}/promote")
    async def rule_promote(request: Request, cid: str) -> Response:
        form = await _read_form(request)
        if not auth.csrf_ok(_first(form, "csrf")):
            raise HTTPException(403, "the form was not sent from this dashboard")
        view = await run_in_threadpool(_candidate, cid)
        atlas = [v for v in form.get("atlas", []) if v]
        attack = [v for v in form.get("attack", []) if v]
        severity, precision, status = (
            _first(form, "severity"),
            _first(form, "precision"),
            _first(form, "status"),
        )
        chosen = {
            "atlas": atlas,
            "attack": attack,
            "severity": severity,
            "precision": precision,
            "status": status,
        }
        unknown = [i for i in atlas if i not in ATLAS_TECHNIQUES]
        unknown += [i for i in attack if i not in ATTACK_TECHNIQUES]
        problem = None
        if unknown:
            problem = f"not in the verified registry: {', '.join(i[:20] for i in unknown)}"
        elif not atlas and not attack:
            problem = "choose at least one ATLAS or ATT&CK technique"
        elif severity not in {s.value for s in Severity}:
            problem = "choose a severity"
        elif precision not in {p.value for p in Precision}:
            problem = "choose a precision"
        if problem is not None:
            return await run_in_threadpool(
                lambda: _review_page(request, view, error=problem, chosen=chosen, status=400)
            )

        def run() -> Response:
            try:
                done = promote(
                    settings.rules_dir,
                    cid,
                    reviewed_rules(settings.rules_dir),
                    today=datetime.now(UTC).date(),
                    atlas=atlas,
                    attack=attack,
                    severity=Severity(severity),
                    precision=Precision(precision),
                    status=RuleStatus.STABLE if status == "stable" else RuleStatus.EXPERIMENTAL,
                    via=VIA,
                )
            except (CandidateError, RuleLoadError) as exc:
                return _review_page(request, view, error=str(exc), chosen=chosen, status=400)
            return RedirectResponse(
                "/rules?" + urlencode({"promoted": done.candidate_id, "as": done.rule.id}), 303
            )

        return await run_in_threadpool(run)

    @app.post("/rules/{cid}/reject")
    async def rule_reject(request: Request, cid: str) -> Response:
        form = await _read_form(request)
        if not auth.csrf_ok(_first(form, "csrf")):
            raise HTTPException(403, "the form was not sent from this dashboard")
        view = await run_in_threadpool(_candidate, cid)

        def run() -> Response:
            try:
                reject(
                    settings.rules_dir,
                    view.id,
                    today=datetime.now(UTC).date(),
                    reason=_first(form, "reason"),
                    via=VIA,
                )
            except CandidateError as exc:
                return _review_page(request, view, error=str(exc), status=400)
            return RedirectResponse("/rules?" + urlencode({"rejected": view.id}), 303)

        return await run_in_threadpool(run)

    # -- audit ------------------------------------------------------------

    @app.get("/audit")
    def audit_page(request: Request) -> Response:
        return page(request, "audit.html", "audit", reports=d.list_reports(settings.reports_dir))

    @app.get("/audit/{name}")
    def report_page(request: Request, name: str) -> Response:
        report = d.find_report(settings.reports_dir, name)
        if report is None:
            raise HTTPException(404, f"no report {name[:60]}")
        groups, invalid = d.report_findings(report)
        return page(request, "report.html", "audit", report=report, groups=groups, invalid=invalid)

    return app
