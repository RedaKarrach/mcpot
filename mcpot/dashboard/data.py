"""What the dashboard reads: the trap database, rule files and audit reports.

The database is opened read-only (SQLite ``mode=ro``). Every value in it came
from a trap visitor; the templates escape it, and nothing here evaluates it.
Values reach SQL only as bound parameters.
"""

from __future__ import annotations

import json
import re
import statistics
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Final

from pydantic import ValidationError

from mcpot.engine import Finding, Rule, scan, text_item
from mcpot.engine.loader import (
    MAX_RULE_FILE_BYTES,
    RuleLoadError,
    read_rule_data,
    validate_rule_data,
)
from mcpot.engine.mitre import ATLAS_TECHNIQUES, ATTACK_TECHNIQUES
from mcpot.engine.models import Severity
from mcpot.engine.rulefiles import load_rejected, reviewed_rules
from mcpot.trap.extractor import SOURCE_TARGET, Stats, collect, existing_candidates
from mcpot.trap.store import SEVERITY_ORDER, TOKEN_REUSE_ATLAS, TOKEN_REUSE_ATTACK, Store

# ---------------------------------------------------------------------------
# Time range

RANGES: Final[Mapping[str, int]] = {"15m": 900, "1h": 3600, "24h": 86_400, "7d": 7 * 86_400}
DEFAULT_RANGE: Final = "24h"
MAX_BARS: Final = 72
_STEPS: Final = (10, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10_800, 21_600, 43_200, 86_400)
_LOCAL_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?")


@dataclass(frozen=True)
class TimeRange:
    key: str
    start: float
    end: float
    error: str | None = None

    @property
    def step(self) -> int:
        """Bar width in seconds: the smallest round step that gives at most MAX_BARS bars."""
        span = max(1.0, self.end - self.start)
        for step in _STEPS:
            if span / step <= MAX_BARS:
                return step
        days = -(-span // (MAX_BARS * 86_400))
        return int(days) * 86_400

    def params(self) -> dict[str, str]:
        if self.key != "custom":
            return {"range": self.key}
        return {"range": "custom", "from": local_time(self.start), "to": local_time(self.end)}


def local_time(ts: float) -> str:
    """The value of an ``<input type="datetime-local">`` for ``ts``, in UTC."""
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M")


def _parse_local(value: str) -> float | None:
    if not _LOCAL_TIME.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value).replace(tzinfo=UTC).timestamp()
    except ValueError:
        return None


def parse_range(query: Mapping[str, str], now: float) -> TimeRange:
    key = query.get("range", DEFAULT_RANGE)
    if key in RANGES:
        return TimeRange(key, now - RANGES[key], now)
    fallback = TimeRange(DEFAULT_RANGE, now - RANGES[DEFAULT_RANGE], now)
    if key != "custom":
        return TimeRange(fallback.key, fallback.start, fallback.end, f"unknown range {key[:20]!r}")
    start = _parse_local(query.get("from", ""))
    end = _parse_local(query.get("to", "")) if query.get("to") else now
    if start is None or end is None or end <= start:
        message = "custom range needs a start before its end (UTC, YYYY-MM-DDTHH:MM)"
        return TimeRange(fallback.key, fallback.start, fallback.end, message)
    return TimeRange("custom", start, end)


# ---------------------------------------------------------------------------
# Trap status


@dataclass(frozen=True)
class TrapStatus:
    state: str
    """``live``, ``stopped``, ``unknown`` (no heartbeat recorded) or ``missing`` (no database)."""
    heartbeat: float | None = None
    started: float | None = None
    server: str | None = None
    persona: str | None = None
    port: int | None = None

    @property
    def listening(self) -> str:
        return f":{self.port}/mcp" if self.port else "/mcp"


def trap_status(store: Store | None, now: float) -> TrapStatus:
    if store is None:
        return TrapStatus("missing")
    meta = store.meta("trap")
    if not meta:
        return TrapStatus("unknown")
    heartbeat = _number(meta.get("heartbeat"))
    interval = _number(meta.get("interval")) or 30.0
    port = meta.get("port")
    status = TrapStatus(
        "stopped",
        heartbeat=heartbeat,
        started=_number(meta.get("started")),
        server=str(meta["server"]) if meta.get("server") else None,
        persona=str(meta["persona"]) if meta.get("persona") else None,
        port=port if isinstance(port, int) and not isinstance(port, bool) else None,
    )
    if heartbeat is not None and not meta.get("stopped") and now - heartbeat <= 3 * interval:
        return replace(status, state="live")
    return status


def _number(value: Any) -> float | None:
    if isinstance(value, int | float) and not isinstance(value, bool):
        return float(value)
    return None


# ---------------------------------------------------------------------------
# Overview

CLASSES: Final = ("ai_agent", "mcp_client", "scanner", "human", "unknown")
"""Session classes in display order. Sessions not classified yet count as ``unknown``."""
_SEVERITY_RANK: Final = {name: i + 1 for i, name in enumerate(SEVERITY_ORDER)}
_SEV_RANK_SQL: Final = (
    "(SELECT MAX(CASE f.severity WHEN 'info' THEN 1 WHEN 'low' THEN 2 WHEN 'medium' THEN 3"
    " WHEN 'high' THEN 4 WHEN 'critical' THEN 5 ELSE 0 END)"
    " FROM findings f WHERE f.session_id = s.id)"
)
_ACTIVE: Final = "s.last_seen >= ? AND s.first_seen <= ?"


@dataclass(frozen=True)
class Bucket:
    start: float
    end: float
    counts: Mapping[str, int]

    @property
    def total(self) -> int:
        return sum(self.counts.values())


@dataclass
class Overview:
    totals: dict[str, int]
    buckets: list[Bucket]
    classes: list[dict[str, Any]]
    sources: list[dict[str, Any]]
    techniques: list[dict[str, Any]]
    rules: list[dict[str, Any]]


def technique_name(technique_id: str) -> str:
    return ATLAS_TECHNIQUES.get(technique_id) or ATTACK_TECHNIQUES.get(technique_id) or ""


def overview(store: Store, window: TimeRange) -> Overview:
    span = (window.start, window.end)

    def count(sql: str) -> int:
        return int(store.select(sql, span)[0][0])

    totals = {
        "events": count("SELECT COUNT(*) FROM events WHERE ts BETWEEN ? AND ?"),
        "sessions": count(
            "SELECT COUNT(*) FROM sessions s WHERE s.last_seen >= ? AND s.first_seen <= ?"
        ),
        "tool_calls": count(
            "SELECT COUNT(*) FROM events WHERE ts BETWEEN ? AND ? AND rpc_method = 'tools/call'"
        ),
        "canary": count(
            "SELECT COUNT(*) FROM events WHERE ts BETWEEN ? AND ? AND canary IS NOT NULL"
        ),
        "tokens_served": count("SELECT COUNT(*) FROM honeytokens WHERE issued_at BETWEEN ? AND ?"),
        "token_reuse": count("SELECT COUNT(*) FROM token_hits WHERE ts BETWEEN ? AND ?"),
        "high": 0,
    }
    if store.has_findings:
        totals["high"] = count(
            "SELECT COUNT(DISTINCT f.session_id) FROM findings f JOIN events e ON e.id = f.event_id"
            " WHERE e.ts BETWEEN ? AND ? AND f.severity IN ('high', 'critical')"
        )

    step = window.step
    first = int(window.start // step) * step
    rows = store.select(
        "SELECT CAST((e.ts - ?) / ? AS INTEGER) AS b, COALESCE(s.label, 'unknown') AS label,"
        " COUNT(*) AS n FROM events e JOIN sessions s ON s.id = e.session_id"
        " WHERE e.ts BETWEEN ? AND ? GROUP BY b, label",
        (first, step, *span),
    )
    per_bucket: dict[int, Counter[str]] = {}
    for row in rows:
        label = row["label"] if row["label"] in CLASSES else "unknown"
        per_bucket.setdefault(int(row["b"]), Counter())[label] += int(row["n"])
    count_buckets = int((window.end - first) // step) + 1
    buckets = [
        Bucket(first + i * step, first + (i + 1) * step, dict(per_bucket.get(i, Counter())))
        for i in range(count_buckets)
    ]

    classes = []
    by_label: dict[str, list[float]] = {}
    session_counts: Counter[str] = Counter()
    by_class = f"SELECT label, confidence FROM sessions s WHERE {_ACTIVE}"  # noqa: S608 - fixed SQL
    for row in store.select(by_class, span):
        label = row["label"] if row["label"] in CLASSES else "unknown"
        session_counts[label] += 1
        if row["confidence"] is not None and row["label"] in CLASSES:
            by_label.setdefault(label, []).append(float(row["confidence"]))
    for label in CLASSES:
        if session_counts[label]:
            confidences = by_label.get(label, [])
            classes.append(
                {
                    "label": label,
                    "sessions": session_counts[label],
                    "median": statistics.median(confidences) if confidences else None,
                }
            )

    sources = [
        dict(row)
        for row in store.select(
            "SELECT s.source_ip AS ip, COUNT(*) AS sessions, SUM(s.event_count) AS events,"  # noqa: S608
            " MAX(s.last_seen) AS last_seen FROM sessions s"
            f" WHERE {_ACTIVE} GROUP BY s.source_ip ORDER BY events DESC, sessions DESC LIMIT 8",
            span,
        )
    ]

    technique_sessions: dict[str, set[str]] = {}
    rule_sessions: dict[str, set[str]] = {}
    rule_severity: dict[str, str] = {}
    if store.has_findings:
        for row in store.select(
            "SELECT DISTINCT f.session_id, f.rule_id, f.severity, f.atlas, f.attack"
            " FROM findings f JOIN events e ON e.id = f.event_id WHERE e.ts BETWEEN ? AND ?",
            span,
        ):
            for technique in [*json.loads(row["atlas"]), *json.loads(row["attack"])]:
                technique_sessions.setdefault(technique, set()).add(row["session_id"])
            rule_sessions.setdefault(row["rule_id"], set()).add(row["session_id"])
            rule_severity[row["rule_id"]] = row["severity"]
    for row in store.select(
        "SELECT DISTINCT session_id FROM token_hits WHERE ts BETWEEN ? AND ?", span
    ):
        for technique in (*TOKEN_REUSE_ATLAS, *TOKEN_REUSE_ATTACK):
            technique_sessions.setdefault(technique, set()).add(row["session_id"])
    techniques = [
        {
            "id": tid,
            "name": technique_name(tid),
            "framework": "ATLAS" if tid.startswith("AML.") else "ATT&CK",
            "sessions": len(ids),
        }
        for tid, ids in sorted(
            technique_sessions.items(),
            key=lambda item: (-len(item[1]), not item[0].startswith("AML."), item[0]),
        )
    ]
    rules = [
        {"id": rid, "severity": rule_severity[rid], "sessions": len(ids)}
        for rid, ids in sorted(
            rule_sessions.items(),
            key=lambda item: (
                -_SEVERITY_RANK.get(rule_severity[item[0]], 0),
                -len(item[1]),
                item[0],
            ),
        )
    ]
    return Overview(totals, buckets, classes, sources, techniques, rules)


# ---------------------------------------------------------------------------
# Session list

PAGE_SIZE: Final = 50
SORTS: Final[Mapping[str, str]] = {
    "last_seen": "s.last_seen",
    "first_seen": "s.first_seen",
    "ip": "s.source_ip",
    "class": "COALESCE(s.label, '~')",
    "confidence": "COALESCE(s.confidence, -1)",
    "client": "LOWER(COALESCE(s.client_name, s.user_agent))",
    "methods": "s.rpc_count",
    "tools": "s.tool_calls",
    "canary": "s.canary_hits",
    "events": "s.event_count",
    "severity": "sev_rank",
}
_TECHNIQUE = re.compile(r"(?:AML\.T\d{4}|T\d{4})(?:\.\d{3})?")
_RULE_ID = re.compile(r"MCPOT-\d{3}")
_FILTERS: Final = ("q", "class", "severity", "ip", "canary", "technique", "rule", "tools", "tokens")


@dataclass(frozen=True)
class SessionQuery:
    q: str = ""
    label: str = ""
    severity: str = ""
    ip: str = ""
    canary: str = ""
    technique: str = ""
    rule: str = ""
    tools: str = ""
    tokens: str = ""
    sort: str = "last_seen"
    descending: bool = True
    page: int = 1
    problems: tuple[str, ...] = ()

    @classmethod
    def parse(cls, query: Mapping[str, str]) -> SessionQuery:
        problems: list[str] = []

        def pick(name: str, allowed: Sequence[str]) -> str:
            value = query.get(name, "")
            if value and value not in allowed:
                problems.append(f"{name}: {value[:40]!r} is not one of {', '.join(allowed)}")
                return ""
            return value

        def match(name: str, pattern: re.Pattern[str]) -> str:
            value = query.get(name, "").strip()
            if value and not pattern.fullmatch(value):
                problems.append(f"{name}: {value[:40]!r} is not a valid value")
                return ""
            return value

        ip = query.get("ip", "").strip()
        if ip:
            try:
                ip = str(ip_address(ip))
            except ValueError:
                problems.append(f"ip: {ip[:40]!r} is not an IP address")
                ip = ""
        sort = query.get("sort", "last_seen")
        if sort not in SORTS:
            sort = "last_seen"
        try:
            page = max(1, min(100_000, int(query.get("page", "1"))))
        except ValueError:
            page = 1
        return cls(
            q=query.get("q", "").strip()[:200],
            label=pick("class", (*CLASSES, "pending")),
            severity=pick("severity", SEVERITY_ORDER),
            ip=ip,
            canary=pick("canary", ("yes", "no")),
            technique=match("technique", _TECHNIQUE),
            rule=match("rule", _RULE_ID),
            tools=pick("tools", ("yes", "no")),
            tokens=pick("tokens", ("served", "reused")),
            sort=sort,
            descending=query.get("dir", "desc") != "asc",
            page=page,
            problems=tuple(problems),
        )

    def filters(self) -> dict[str, str]:
        """The active filters as query parameters."""
        values = {
            "q": self.q,
            "class": self.label,
            "severity": self.severity,
            "ip": self.ip,
            "canary": self.canary,
            "technique": self.technique,
            "rule": self.rule,
            "tools": self.tools,
            "tokens": self.tokens,
        }
        return {k: v for k, v in values.items() if v}

    def where(self, window: TimeRange, has_findings: bool) -> tuple[str, list[Any]]:
        clauses = [_ACTIVE]
        params: list[Any] = [window.start, window.end]
        if self.q:
            escaped = self.q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            clauses.append(
                "(s.id LIKE ? ESCAPE '\\' OR s.source_ip LIKE ? ESCAPE '\\'"
                " OR s.user_agent LIKE ? ESCAPE '\\'"
                " OR COALESCE(s.client_name, '') LIKE ? ESCAPE '\\')"
            )
            params += [escaped + "%", escaped + "%", f"%{escaped}%", f"%{escaped}%"]
        if self.label == "pending":
            clauses.append("s.label IS NULL")
        elif self.label:
            clauses.append("s.label = ?")
            params.append(self.label)
        if self.ip:
            clauses.append("s.source_ip = ?")
            params.append(self.ip)
        if self.canary:
            clauses.append("s.canary_hits > 0" if self.canary == "yes" else "s.canary_hits = 0")
        if self.tools:
            clauses.append("s.tool_calls > 0" if self.tools == "yes" else "s.tool_calls = 0")
        if self.tokens == "reused":
            clauses.append("s.token_hits > 0")
        elif self.tokens == "served":
            clauses.append("EXISTS (SELECT 1 FROM honeytokens h WHERE h.session_id = s.id)")
        if self.severity:
            if has_findings:
                levels = SEVERITY_ORDER[SEVERITY_ORDER.index(self.severity) :]
                marks = ",".join("?" * len(levels))
                clauses.append(
                    "EXISTS (SELECT 1 FROM findings f WHERE f.session_id = s.id"  # noqa: S608
                    f" AND f.severity IN ({marks}))"
                )
                params += list(levels)
            else:
                clauses.append("0")
        if self.rule:
            if has_findings:
                clauses.append(
                    "EXISTS (SELECT 1 FROM findings f WHERE f.session_id = s.id AND f.rule_id = ?)"
                )
                params.append(self.rule)
            else:
                clauses.append("0")
        if self.technique:
            quoted = f'%"{self.technique}"%'
            options = []
            if has_findings:
                options.append(
                    "EXISTS (SELECT 1 FROM findings f WHERE f.session_id = s.id"
                    " AND (f.atlas LIKE ? OR f.attack LIKE ?))"
                )
                params += [quoted, quoted]
            if self.technique in (*TOKEN_REUSE_ATLAS, *TOKEN_REUSE_ATTACK):
                options.append("s.token_hits > 0")
            clauses.append("(" + (" OR ".join(options) or "0") + ")")
        return " AND ".join(clauses), params


@dataclass
class SessionPage:
    rows: list[dict[str, Any]]
    total: int
    page: int
    pages: int

    @property
    def first(self) -> int:
        return (self.page - 1) * PAGE_SIZE + 1 if self.total else 0

    @property
    def last(self) -> int:
        return min(self.total, self.page * PAGE_SIZE)


def session_page(store: Store, window: TimeRange, query: SessionQuery) -> SessionPage:
    where, params = query.where(window, store.has_findings)
    total = int(store.select(f"SELECT COUNT(*) FROM sessions s WHERE {where}", params)[0][0])  # noqa: S608
    pages = max(1, -(-total // PAGE_SIZE))
    page = min(query.page, pages)
    rank = _SEV_RANK_SQL if store.has_findings else "NULL"
    direction = "DESC" if query.descending else "ASC"
    order = f"{SORTS[query.sort]} {direction}, s.last_seen DESC, s.id"
    rows = store.select(
        f"SELECT s.*, {rank} AS sev_rank FROM sessions s WHERE {where}"  # noqa: S608 - fixed SQL
        f" ORDER BY {order} LIMIT ? OFFSET ?",
        [*params, PAGE_SIZE, (page - 1) * PAGE_SIZE],
    )
    sessions = store.with_summaries([dict(r) for r in rows])
    return SessionPage(sessions, total, page, pages)


# ---------------------------------------------------------------------------
# Session detail


@dataclass(frozen=True)
class Step:
    label: str
    count: int
    kind: str


def method_steps(events: Sequence[Mapping[str, Any]]) -> list[Step]:
    """``initialize -> tools/list -> tools/call read_file``, repeats folded into one step."""
    steps: list[Step] = []
    for event in events:
        if event.get("rpc_method"):
            label = str(event["rpc_method"])
            if event.get("tool_name"):
                label += f" {event['tool_name']}"
            kind = "rpc"
        else:
            label = f"{event.get('http_method', '')} {event.get('path', '')}".strip()
            kind = "canary" if event.get("canary") else "web"
        if steps and steps[-1].label == label:
            steps[-1] = Step(label, steps[-1].count + 1, kind)
        else:
            steps.append(Step(label, 1, kind))
    return steps


MAX_DETAIL_EVENTS: Final = 2000


@dataclass
class SessionDetail:
    session: dict[str, Any]
    events: list[dict[str, Any]]
    steps: list[Step]
    tokens: list[dict[str, Any]]
    hits: list[dict[str, Any]]
    truncated: bool

    def export(self) -> dict[str, Any]:
        return {
            "session": self.session,
            "events": self.events,
            "honeytokens": self.tokens,
            "token_hits": self.hits,
        }


def session_detail(store: Store, session_id: str) -> SessionDetail | None:
    session = store.session(session_id)
    if session is None:
        return None
    events = store.events(session_id, limit=MAX_DETAIL_EVENTS + 1)
    truncated = len(events) > MAX_DETAIL_EVENTS
    events = events[:MAX_DETAIL_EVENTS]
    start = events[0]["ts"] if events else session["first_seen"]
    previous = start
    for event in events:
        event["offset"] = event["ts"] - start
        event["gap"] = event["ts"] - previous
        previous = event["ts"]
    tokens = store.tokens(session_id)
    hits = store.token_hits(session_id=session_id)
    return SessionDetail(session, events, method_steps(events), tokens, hits, truncated)


# ---------------------------------------------------------------------------
# Search


def search_target(store: Store | None, text: str, candidate_ids: Sequence[str]) -> str:
    """Where the top-bar search goes: a session, a candidate, or a filtered session list."""
    from urllib.parse import urlencode

    value = text.strip()
    if not value:
        return "/sessions"
    upper = value.upper()
    if re.fullmatch(r"MCPOT-C-[0-9A-F]{8}", upper):
        cid = "MCPOT-C-" + upper[8:].lower()
        if cid in candidate_ids:
            return f"/rules/{cid}"
    if _RULE_ID.fullmatch(upper):
        return "/sessions?" + urlencode({"rule": upper})
    if _TECHNIQUE.fullmatch(upper):
        return "/sessions?" + urlencode({"technique": upper})
    try:
        return "/sessions?" + urlencode({"ip": str(ip_address(value))})
    except ValueError:
        pass
    if store is not None:
        token = store.token(value)
        if token is None:
            rows = store.select("SELECT token FROM honeytokens WHERE value = ? LIMIT 1", (value,))
            token = store.token(rows[0]["token"]) if rows else None
        if token is not None:
            return f"/sessions/{token['session_id']}"
        if re.fullmatch(r"[0-9a-f]{4,16}", value.lower()):
            found = store.find_sessions(value.lower())
            if len(found) == 1:
                return f"/sessions/{found[0]}"
    return "/sessions?" + urlencode({"q": value})


# ---------------------------------------------------------------------------
# Candidate rules


@dataclass
class CandidateView:
    id: str
    name: str
    path: Path
    edited: bool
    rule: Rule | None
    error: str | None = None

    @property
    def source(self) -> str:
        if self.rule is None:
            return "-"
        return "probe path" if "probe-path" in self.rule.tags else "tool args"

    @property
    def pattern(self) -> str:
        if self.rule is None:
            return ""
        patterns = getattr(self.rule.match, "patterns", None) or ()
        return str(patterns[0]) if patterns else ""


@dataclass
class RuleSets:
    candidates: list[CandidateView]
    promoted: list[Rule]
    rejected: int
    errors: list[str] = field(default_factory=list)


def _candidate_view(
    path: Path, cid: str, name: str, edited: bool, rule: Rule | None
) -> CandidateView:
    """The candidate with its rule parsed. ``existing_candidates`` parses only edited
    files (all the extractor needs), so the generated ones are parsed here."""
    view = CandidateView(cid, name, path, edited, rule)
    if rule is None:
        try:
            view.rule = validate_rule_data(path, read_rule_data(path))
        except RuleLoadError as exc:
            view.error = "; ".join(e.message for e in exc.errors)
    return view


def rule_sets(rules_dir: Path) -> RuleSets:
    existing = existing_candidates(rules_dir)
    candidates = [
        _candidate_view(f.path, f.id, f.name, f.edited, f.rule) for f in existing.files.values()
    ]
    errors = [f"{e.path.name}: {e.message}" for e in existing.errors]
    errors += [f"{c.path.name}: {c.error}" for c in candidates if c.error and not c.edited]

    def recency(c: CandidateView) -> float:
        prov = c.rule.provenance if c.rule else None
        return -prov.last_seen.timestamp() if prov else 0.0

    candidates.sort(key=lambda c: (recency(c), c.id))
    try:
        promoted = [r for r in reviewed_rules(rules_dir) if r.provenance is not None]
    except RuleLoadError as exc:
        promoted = []
        errors += [f"{e.path.name}: {e.message}" for e in exc.errors]
    rejected, rejected_errors = load_rejected(rules_dir)
    errors += [f"{e.path.name}: {e.message}" for e in rejected_errors]
    return RuleSets(candidates, promoted, len(rejected), errors)


def candidate_text(view: CandidateView) -> str:
    with view.path.open("rb") as handle:
        raw = handle.read(MAX_RULE_FILE_BYTES + 1)
    text = raw[:MAX_RULE_FILE_BYTES].decode("utf-8", errors="replace")
    return text + (
        "\n# ... file cut at 256 KiB for display" if len(raw) > MAX_RULE_FILE_BYTES else ""
    )


@dataclass(frozen=True)
class EvidenceRow:
    event: dict[str, Any]
    field: str
    text: str
    start: int | None
    end: int | None


MAX_EVIDENCE: Final = 50


def candidate_evidence(
    store: Store | None, rule: Rule
) -> tuple[list[EvidenceRow], int, dict[str, str | None]]:
    """Captured payloads behind a candidate, with the match marked.

    Returns ``(rows, missing, labels)``: ``missing`` counts provenance events no
    longer in the database (purged by retention, or another database).
    """
    if store is None or rule.provenance is None:
        return [], len(rule.provenance.event_ids) if rule.provenance else 0, {}
    wanted = list(rule.provenance.event_ids)[:MAX_EVIDENCE]
    events = store.events_by_id(wanted)
    missing = len(wanted) - len(events)
    rows: list[EvidenceRow] = []
    for event in events:
        for payload in collect([event], Stats()):
            found = scan([rule], [text_item(SOURCE_TARGET[payload.source], payload.text)])
            if found:
                evidence = found[0].evidence[0]
                rows.append(
                    EvidenceRow(event, payload.field, payload.text, evidence.start, evidence.end)
                )
    labels = store.labels({e["session_id"] for e in events})
    return rows, missing, labels


# ---------------------------------------------------------------------------
# Audit reports

REPORT_NAME: Final = re.compile(r"[\w.-]{1,128}\.json")
MAX_REPORT_BYTES: Final = 20 * 1024 * 1024
SEVERITIES_DESC: Final = tuple(reversed(Severity))


@dataclass
class ReportFile:
    name: str
    path: Path
    modified: float
    data: dict[str, Any] | None = None
    error: str | None = None

    @property
    def command(self) -> str:
        return str((self.data or {}).get("command", "-"))

    @property
    def counts(self) -> dict[str, int]:
        by = ((self.data or {}).get("summary") or {}).get("by_severity") or {}
        return {s.value: int(by.get(s.value, 0) or 0) for s in Severity}

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    @property
    def scanned(self) -> list[dict[str, Any]]:
        value = (self.data or {}).get("scanned")
        return [s for s in value if isinstance(s, dict)] if isinstance(value, list) else []


def _read_report(path: Path) -> ReportFile:
    stat = path.stat()
    report = ReportFile(path.name, path, stat.st_mtime)
    if stat.st_size > MAX_REPORT_BYTES:
        report.error = "larger than 20 MiB"
        return report
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        report.error = f"not a JSON report: {type(exc).__name__}"
        return report
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        report.error = "not an mcpot JSON report (no findings list)"
        return report
    report.data = data
    return report


def list_reports(reports_dir: Path) -> list[ReportFile]:
    if not reports_dir.is_dir():
        return []
    files = [p for p in reports_dir.iterdir() if p.is_file() and REPORT_NAME.fullmatch(p.name)]
    return sorted((_read_report(p) for p in files), key=lambda r: -r.modified)


def find_report(reports_dir: Path, name: str) -> ReportFile | None:
    if not REPORT_NAME.fullmatch(name):
        return None
    path = reports_dir / name
    if not path.is_file() or path.resolve().parent != reports_dir.resolve():
        return None
    return _read_report(path)


@dataclass
class ReportFinding:
    finding: Finding
    line: int | None


def report_findings(
    report: ReportFile,
) -> tuple[list[tuple[Severity, list[ReportFinding]]], int]:
    """Findings grouped by severity, most severe first, and how many entries were unreadable."""
    groups: dict[Severity, list[ReportFinding]] = {s: [] for s in SEVERITIES_DESC}
    invalid = 0
    for raw in (report.data or {}).get("findings", []):
        if not isinstance(raw, dict):
            invalid += 1
            continue
        data = dict(raw)
        line = data.pop("line", None)
        try:
            finding = Finding.model_validate(data)
        except ValidationError:
            invalid += 1
            continue
        groups[finding.severity].append(
            ReportFinding(finding, line if isinstance(line, int) and line > 0 else None)
        )
    return [(s, items) for s, items in groups.items() if items], invalid
