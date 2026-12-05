"""SQLite event store for the trap.

One file, ``<data dir>/trap.db``, in WAL mode so the dashboard can read while
the trap writes. Tables:

* ``sessions``: one visitor (see :meth:`Store.resolve_session`), with running
  counts and, once the classifier has run, a label.
* ``events``: one row per HTTP request, with the raw headers and body as
  received (the body capped at the trap's size limit) and the parsed
  JSON-RPC fields.
* ``findings``: trap rule hits, one row per rule and event, with the rule's
  MITRE mapping as it was when the event was recorded.
* ``mcp_sessions``: ``Mcp-Session-Id`` values issued at ``initialize``.
* ``honeytokens`` and ``token_hits``: tokens served, and every later request
  that carried one.
* ``meta``: small JSON values the trap keeps about itself, such as its
  heartbeat, which the dashboard reads to show whether the trap is running.

Stored text comes from untrusted visitors. Readers must treat every column as
data: escape it for HTML and terminals, never evaluate it.
"""

from __future__ import annotations

import base64
import json
import secrets
import sqlite3
import threading
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from mcpot.trap.honeytokens import IssuedToken

SCHEMA_VERSION: Final = 1
MAX_HEADERS: Final = 100
MAX_HEADER_VALUE: Final = 8192

_SCHEMA: Final = """
CREATE TABLE IF NOT EXISTS sessions (
    id               TEXT PRIMARY KEY,
    first_seen       REAL NOT NULL,
    last_seen        REAL NOT NULL,
    source_ip        TEXT NOT NULL,
    user_agent       TEXT NOT NULL DEFAULT '',
    persona          TEXT NOT NULL,
    client_name      TEXT,
    client_version   TEXT,
    protocol_version TEXT,
    event_count      INTEGER NOT NULL DEFAULT 0,
    rpc_count        INTEGER NOT NULL DEFAULT 0,
    tool_calls       INTEGER NOT NULL DEFAULT 0,
    canary_hits      INTEGER NOT NULL DEFAULT 0,
    token_hits       INTEGER NOT NULL DEFAULT 0,
    label            TEXT,
    confidence       REAL,
    reasons          TEXT,
    classified_at    REAL
);
CREATE INDEX IF NOT EXISTS sessions_visitor ON sessions (source_ip, user_agent, last_seen);
CREATE INDEX IF NOT EXISTS sessions_last_seen ON sessions (last_seen);

CREATE TABLE IF NOT EXISTS events (
    id               INTEGER PRIMARY KEY,
    session_id       TEXT NOT NULL,
    ts               REAL NOT NULL,
    source_ip        TEXT NOT NULL,
    source_port      INTEGER,
    http_method      TEXT NOT NULL,
    path             TEXT NOT NULL,
    query            TEXT NOT NULL DEFAULT '',
    headers          TEXT NOT NULL,
    user_agent       TEXT NOT NULL DEFAULT '',
    body             BLOB,
    body_size        INTEGER NOT NULL DEFAULT 0,
    body_truncated   INTEGER NOT NULL DEFAULT 0,
    status           INTEGER NOT NULL,
    duration_ms      REAL NOT NULL,
    kind             TEXT NOT NULL,
    era              TEXT,
    rpc_method       TEXT,
    rpc_id           TEXT,
    tool_name        TEXT,
    tool_args        TEXT,
    client_name      TEXT,
    client_version   TEXT,
    protocol_version TEXT,
    mcp_session_id   TEXT,
    canary           TEXT,
    canary_model     TEXT,
    canary_framework TEXT
);
CREATE INDEX IF NOT EXISTS events_session ON events (session_id, ts);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);

CREATE TABLE IF NOT EXISTS findings (
    id               INTEGER PRIMARY KEY,
    event_id         INTEGER NOT NULL,
    session_id       TEXT NOT NULL,
    rule_id          TEXT NOT NULL,
    severity         TEXT NOT NULL,
    atlas            TEXT NOT NULL,
    attack           TEXT NOT NULL,
    field            TEXT NOT NULL,
    matched          TEXT NOT NULL,
    detail           TEXT
);
CREATE INDEX IF NOT EXISTS findings_event ON findings (event_id);
CREATE INDEX IF NOT EXISTS findings_session ON findings (session_id);

CREATE TABLE IF NOT EXISTS mcp_sessions (
    id               TEXT PRIMARY KEY,
    session_id       TEXT NOT NULL,
    protocol_version TEXT,
    created          REAL NOT NULL,
    closed           REAL
);
CREATE INDEX IF NOT EXISTS mcp_sessions_session ON mcp_sessions (session_id);

CREATE TABLE IF NOT EXISTS honeytokens (
    token            TEXT PRIMARY KEY,
    kind             TEXT NOT NULL,
    value            TEXT NOT NULL,
    session_id       TEXT NOT NULL,
    event_id         INTEGER NOT NULL,
    issued_at        REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS honeytokens_session ON honeytokens (session_id);

CREATE TABLE IF NOT EXISTS token_hits (
    id               INTEGER PRIMARY KEY,
    token            TEXT NOT NULL,
    event_id         INTEGER NOT NULL,
    session_id       TEXT NOT NULL,
    issued_to        TEXT,
    ts               REAL NOT NULL,
    location         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS token_hits_token ON token_hits (token);
CREATE INDEX IF NOT EXISTS token_hits_session ON token_hits (session_id);

CREATE TABLE IF NOT EXISTS meta (
    key              TEXT PRIMARY KEY,
    value            TEXT NOT NULL
);
"""


def new_session_id() -> str:
    return secrets.token_hex(8)


SEVERITY_ORDER: Final = ("info", "low", "medium", "high", "critical")

# A request that carries a honeytoken served to some visitor is a stolen
# application credential being used. Added to the session's techniques by
# :meth:`Store.session_summaries`; checked against the registry in the tests.
TOKEN_REUSE_ATLAS: Final = ("AML.T0091.000",)
TOKEN_REUSE_ATTACK: Final = ("T1550.001",)


@dataclass(frozen=True)
class TokenHit:
    token: str
    location: str
    """Where the token was found: ``path``, ``header:<name>`` or ``body``."""


@dataclass(frozen=True)
class TrapFinding:
    """One trap rule hit on one event, in the shape the store keeps."""

    rule_id: str
    severity: str
    atlas: tuple[str, ...]
    attack: tuple[str, ...]
    field: str
    """Field of the event that matched, e.g. ``tool_args.command`` or ``path``."""
    matched: str
    detail: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "atlas": list(self.atlas),
            "attack": list(self.attack),
            "field": self.field,
            "matched": self.matched,
            "detail": self.detail,
        }


@dataclass
class EventDraft:
    """One request as the trap saw it, filled in while the request is handled."""

    ts: float
    source_ip: str
    source_port: int | None
    http_method: str
    path: str
    query: str
    headers: list[tuple[str, str]]
    user_agent: str
    session_id: str = ""
    body: bytes = b""
    body_size: int = 0
    body_truncated: bool = False
    status: int = 0
    duration_ms: float = 0.0
    kind: str = "web"
    """``mcp``, ``web``, ``canary``, ``rate_limited`` or ``oversized``."""
    era: str | None = None
    """``modern`` (2026-07-28, stateless) or ``legacy`` (``initialize`` handshake)."""
    rpc_method: str | None = None
    rpc_id: str | None = None
    tool_name: str | None = None
    tool_args: Any = None
    client_name: str | None = None
    client_version: str | None = None
    protocol_version: str | None = None
    mcp_session_id: str | None = None
    canary: str | None = None
    canary_model: str | None = None
    canary_framework: str | None = None
    issued: list[IssuedToken] = field(default_factory=list)
    hits: list[TokenHit] = field(default_factory=list)
    findings: list[TrapFinding] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        name = name.lower()
        return next((v for k, v in self.headers if k == name), None)


@dataclass(frozen=True)
class PurgeResult:
    events: int
    sessions: int


def _clip(value: str | None, limit: int = 512) -> str | None:
    return None if value is None else value[:limit]


def _headers_json(headers: Sequence[tuple[str, str]]) -> str:
    kept = [[k, v[:MAX_HEADER_VALUE]] for k, v in list(headers)[:MAX_HEADERS]]
    return json.dumps(kept, ensure_ascii=False)


def body_text(body: bytes | None) -> tuple[str, bool]:
    """Decode a stored body for display. Returns ``(text, was_valid_utf8)``."""
    if not body:
        return "", True
    try:
        return body.decode("utf-8"), True
    except UnicodeDecodeError:
        return body.decode("utf-8", errors="replace"), False


def event_dict(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    """An event row as JSON-ready data (headers and tool args decoded)."""
    data = dict(row)
    data["headers"] = json.loads(data["headers"]) if data.get("headers") else []
    data["tool_args"] = json.loads(data["tool_args"]) if data.get("tool_args") else None
    text, valid = body_text(data.pop("body", None))
    data["body"] = text
    if not valid:
        data["body_base64"] = base64.b64encode(dict(row)["body"]).decode("ascii")
    data["body_truncated"] = bool(data.get("body_truncated"))
    return data


def _finding_dict(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data["atlas"] = json.loads(data["atlas"])
    data["attack"] = json.loads(data["attack"])
    return data


class Store:
    """Thread-safe access to the trap database. One connection, one lock."""

    def __init__(self, path: Path, *, readonly: bool = False) -> None:
        self.path = path
        self.readonly = readonly
        if readonly:
            uri = path.resolve().as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, check_same_thread=False, isolation_level=None)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
        if not readonly:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.executescript(_SCHEMA)
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            elif version != SCHEMA_VERSION:
                conn.close()
                raise RuntimeError(
                    f"{path} has schema version {version}; this mcpot expects {SCHEMA_VERSION}"
                )
        # A database written by an earlier development build has no findings
        # table; a writer creates it above, a reader treats it as empty.
        self._has_findings = bool(
            conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'findings'"
            ).fetchone()
        )
        self._conn = conn
        self._lock = threading.Lock()

    @property
    def has_findings(self) -> bool:
        """False on a database from a build before trap rules (read-only readers only)."""
        return self._has_findings

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def _query(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, params).fetchall())

    def select(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        """Run one read query (``SELECT`` or ``WITH``) for a reader such as the dashboard.

        Values go in ``params``, never into ``sql``.
        """
        head = sql.lstrip().split(None, 1)[0].upper() if sql.strip() else ""
        if head not in ("SELECT", "WITH") or ";" in sql:
            raise ValueError("select() runs a single SELECT or WITH query")
        return self._query(sql, params)

    # -- meta ---------------------------------------------------------------

    def set_meta(self, key: str, value: dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?)"
                " ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value, ensure_ascii=False)),
            )

    def meta(self, key: str) -> dict[str, Any] | None:
        """A stored value, or None (also on a database from a build without ``meta``)."""
        try:
            rows = self._query("SELECT value FROM meta WHERE key = ?", (key,))
        except sqlite3.OperationalError:
            return None
        if not rows:
            return None
        value = json.loads(rows[0]["value"])
        return value if isinstance(value, dict) else None

    # -- sessions -----------------------------------------------------------

    def resolve_session(
        self, *, ip: str, user_agent: str, now: float, idle_seconds: float, persona: str
    ) -> str:
        """The visitor session for this source: same IP and user agent, seen recently, or new."""
        user_agent = user_agent[:512]
        with self._tx() as conn:
            row = conn.execute(
                "SELECT id FROM sessions WHERE source_ip = ? AND user_agent = ? AND last_seen >= ?"
                " ORDER BY last_seen DESC LIMIT 1",
                (ip, user_agent, now - idle_seconds),
            ).fetchone()
            if row:
                return str(row["id"])
            session_id = new_session_id()
            conn.execute(
                "INSERT INTO sessions (id, first_seen, last_seen, source_ip, user_agent, persona)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, now, now, ip, user_agent, persona),
            )
            return session_id

    def session_exists(self, session_id: str) -> bool:
        return bool(self._query("SELECT 1 FROM sessions WHERE id = ?", (session_id,)))

    def mcp_session(self, mcp_session_id: str) -> tuple[str, float | None] | None:
        """``(visitor session, closed timestamp or None)`` for an issued ``Mcp-Session-Id``."""
        rows = self._query(
            "SELECT session_id, closed FROM mcp_sessions WHERE id = ?", (mcp_session_id[:128],)
        )
        return (str(rows[0]["session_id"]), rows[0]["closed"]) if rows else None

    def open_mcp_session(
        self, mcp_session_id: str, session_id: str, protocol_version: str, now: float
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO mcp_sessions (id, session_id, protocol_version, created)"
                " VALUES (?, ?, ?, ?)",
                (mcp_session_id, session_id, protocol_version, now),
            )

    def close_mcp_session(self, mcp_session_id: str, now: float) -> None:
        with self._tx() as conn:
            conn.execute(
                "UPDATE mcp_sessions SET closed = ? WHERE id = ? AND closed IS NULL",
                (now, mcp_session_id),
            )

    # -- events -------------------------------------------------------------

    def record(self, draft: EventDraft) -> int:
        """Insert one event with its served tokens and token hits; update the session."""
        args = None if draft.tool_args is None else json.dumps(draft.tool_args, ensure_ascii=False)
        with self._tx() as conn:
            cursor = conn.execute(
                "INSERT INTO events (session_id, ts, source_ip, source_port, http_method, path,"
                " query, headers, user_agent, body, body_size, body_truncated, status,"
                " duration_ms, kind, era, rpc_method, rpc_id, tool_name, tool_args, client_name,"
                " client_version, protocol_version, mcp_session_id, canary, canary_model,"
                " canary_framework)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,"
                " ?, ?, ?)",
                (
                    draft.session_id,
                    draft.ts,
                    draft.source_ip,
                    draft.source_port,
                    _clip(draft.http_method, 16),
                    _clip(draft.path, 2048),
                    _clip(draft.query, 4096),
                    _headers_json(draft.headers),
                    _clip(draft.user_agent),
                    draft.body or None,
                    draft.body_size,
                    int(draft.body_truncated),
                    draft.status,
                    round(draft.duration_ms, 3),
                    draft.kind,
                    draft.era,
                    _clip(draft.rpc_method, 128),
                    _clip(draft.rpc_id, 128),
                    _clip(draft.tool_name, 256),
                    args,
                    _clip(draft.client_name, 256),
                    _clip(draft.client_version, 128),
                    _clip(draft.protocol_version, 64),
                    _clip(draft.mcp_session_id, 128),
                    draft.canary,
                    _clip(draft.canary_model, 256),
                    _clip(draft.canary_framework, 256),
                ),
            )
            event_id = int(cursor.lastrowid or 0)
            self._insert_findings(conn, event_id, draft.session_id, draft.findings)
            for token in draft.issued:
                conn.execute(
                    "INSERT OR IGNORE INTO honeytokens (token, kind, value, session_id, event_id,"
                    " issued_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (token.token, token.kind, token.value, draft.session_id, event_id, draft.ts),
                )
            for hit in draft.hits:
                row = conn.execute(
                    "SELECT session_id FROM honeytokens WHERE token = ?", (hit.token,)
                ).fetchone()
                conn.execute(
                    "INSERT INTO token_hits (token, event_id, session_id, issued_to, ts, location)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        hit.token,
                        event_id,
                        draft.session_id,
                        row["session_id"] if row else None,
                        draft.ts,
                        hit.location[:128],
                    ),
                )
            conn.execute(
                "UPDATE sessions SET"
                " last_seen = MAX(last_seen, ?),"
                " event_count = event_count + 1,"
                " rpc_count = rpc_count + ?,"
                " tool_calls = tool_calls + ?,"
                " canary_hits = canary_hits + ?,"
                " token_hits = token_hits + ?,"
                " client_name = COALESCE(?, client_name),"
                " client_version = COALESCE(?, client_version),"
                " protocol_version = COALESCE(?, protocol_version)"
                " WHERE id = ?",
                (
                    draft.ts,
                    int(draft.rpc_method is not None),
                    int(draft.rpc_method == "tools/call"),
                    int(draft.canary is not None),
                    len(draft.hits),
                    _clip(draft.client_name, 256),
                    _clip(draft.client_version, 128),
                    _clip(draft.protocol_version, 64),
                    draft.session_id,
                ),
            )
        return event_id

    @staticmethod
    def _insert_findings(
        conn: sqlite3.Connection, event_id: int, session_id: str, findings: Sequence[TrapFinding]
    ) -> None:
        for finding in findings:
            conn.execute(
                "INSERT INTO findings (event_id, session_id, rule_id, severity, atlas, attack,"
                " field, matched, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    event_id,
                    session_id,
                    finding.rule_id[:32],
                    finding.severity,
                    json.dumps(list(finding.atlas)),
                    json.dumps(list(finding.attack)),
                    finding.field[:256],
                    finding.matched[:512],
                    _clip(finding.detail),
                ),
            )

    def replace_findings(self, batch: Sequence[tuple[int, str, Sequence[TrapFinding]]]) -> int:
        """Swap the stored findings of each ``(event_id, session_id, findings)``; returns rows."""
        written = 0
        with self._tx() as conn:
            for event_id, session_id, findings in batch:
                conn.execute("DELETE FROM findings WHERE event_id = ?", (event_id,))
                self._insert_findings(conn, event_id, session_id, findings)
                written += len(findings)
        return written

    # -- classification -----------------------------------------------------

    def pending_classification(self, limit: int = 200) -> list[str]:
        """Sessions never classified, or seen again since they were."""
        rows = self._query(
            "SELECT id FROM sessions WHERE classified_at IS NULL OR classified_at < last_seen"
            " ORDER BY last_seen LIMIT ?",
            (limit,),
        )
        return [str(r["id"]) for r in rows]

    def session_ids(self) -> list[str]:
        return [str(r["id"]) for r in self._query("SELECT id FROM sessions ORDER BY last_seen")]

    def labels(self, session_ids: Iterable[str]) -> dict[str, str | None]:
        """The stored class of each session (None until classified)."""
        out: dict[str, str | None] = {}
        ids = list(dict.fromkeys(session_ids))
        for start in range(0, len(ids), 500):
            chunk = ids[start : start + 500]
            marks = ",".join("?" * len(chunk))
            sql = f"SELECT id, label FROM sessions WHERE id IN ({marks})"  # noqa: S608 - placeholders only
            for row in self._query(sql, chunk):
                out[str(row["id"])] = row["label"]
        return out

    def set_classification(
        self,
        session_id: str,
        label: str,
        confidence: float,
        reasons: Sequence[dict[str, Any]],
        now: float,
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                "UPDATE sessions SET label = ?, confidence = ?, reasons = ?, classified_at = ?"
                " WHERE id = ?",
                (label, confidence, json.dumps(list(reasons), ensure_ascii=False), now, session_id),
            )

    # -- retention ----------------------------------------------------------

    def _drop_orphans(self, conn: sqlite3.Connection) -> int:
        removed = conn.execute(
            "DELETE FROM sessions WHERE NOT EXISTS"
            " (SELECT 1 FROM events WHERE events.session_id = sessions.id)"
        ).rowcount
        for table in ("mcp_sessions", "honeytokens", "token_hits", "findings"):
            conn.execute(
                f"DELETE FROM {table} WHERE session_id NOT IN (SELECT id FROM sessions)"  # noqa: S608 - fixed table names
            )
        return int(removed)

    def purge(self, before: float) -> PurgeResult:
        """Delete events older than ``before`` and sessions left without events."""
        with self._tx() as conn:
            conn.execute(
                "DELETE FROM findings WHERE event_id IN (SELECT id FROM events WHERE ts < ?)",
                (before,),
            )
            events = conn.execute("DELETE FROM events WHERE ts < ?", (before,)).rowcount
            conn.execute("DELETE FROM token_hits WHERE ts < ?", (before,))
            sessions = self._drop_orphans(conn)
        return PurgeResult(int(events), sessions)

    def trim(self, max_events: int) -> PurgeResult:
        """Keep at most ``max_events`` events: drop the oldest tenth beyond the cap."""
        with self._tx() as conn:
            count = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            if count <= max_events:
                return PurgeResult(0, 0)
            drop = count - int(max_events * 0.9)
            oldest = "SELECT id FROM events ORDER BY id LIMIT ?"
            conn.execute(f"DELETE FROM findings WHERE event_id IN ({oldest})", (drop,))  # noqa: S608 - fixed SQL
            events = conn.execute(f"DELETE FROM events WHERE id IN ({oldest})", (drop,)).rowcount  # noqa: S608 - fixed SQL
            sessions = self._drop_orphans(conn)
        return PurgeResult(int(events), sessions)

    def wipe(self) -> PurgeResult:
        """Delete everything the trap has recorded."""
        with self._tx() as conn:
            events = conn.execute("DELETE FROM events").rowcount
            sessions = conn.execute("DELETE FROM sessions").rowcount
            for table in ("mcp_sessions", "honeytokens", "token_hits", "findings"):
                conn.execute(f"DELETE FROM {table}")  # noqa: S608 - fixed table names
        with self._lock:
            self._conn.execute("VACUUM")
        return PurgeResult(int(events), int(sessions))

    # -- reads --------------------------------------------------------------

    def sessions(self, limit: int = 50, since: float | None = None) -> list[dict[str, Any]]:
        """Recent sessions with their stored classification and finding summary."""
        rows = self._query(
            "SELECT * FROM sessions WHERE last_seen >= ? ORDER BY last_seen DESC LIMIT ?",
            (since or 0.0, limit),
        )
        return self.with_summaries([dict(r) for r in rows])

    def session(self, session_id: str) -> dict[str, Any] | None:
        rows = self._query("SELECT * FROM sessions WHERE id = ?", (session_id,))
        return self.with_summaries([dict(rows[0])])[0] if rows else None

    def with_summaries(self, sessions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Add each session's decoded reasons, highest severity, rule ids and MITRE ids."""
        summaries = self.session_summaries([s["id"] for s in sessions])
        for session in sessions:
            session["reasons"] = json.loads(session["reasons"]) if session.get("reasons") else []
            session.update(summaries[session["id"]])
            if session.get("token_hits"):
                for key, ids in (("atlas", TOKEN_REUSE_ATLAS), ("attack", TOKEN_REUSE_ATTACK)):
                    session[key] = sorted({*session[key], *ids})
        return sessions

    def session_summaries(self, session_ids: Sequence[str]) -> dict[str, dict[str, Any]]:
        """Per session: highest finding severity, rule ids, ATLAS and ATT&CK ids."""
        out: dict[str, dict[str, Any]] = {
            sid: {"severity": None, "rules": [], "atlas": [], "attack": []} for sid in session_ids
        }
        if not session_ids or not self._has_findings:
            return out
        rank = {name: i for i, name in enumerate(SEVERITY_ORDER)}
        for start in range(0, len(session_ids), 500):
            chunk = list(session_ids[start : start + 500])
            marks = ",".join("?" * len(chunk))
            sql = "SELECT DISTINCT session_id, rule_id, severity, atlas, attack FROM findings"
            sql += f" WHERE session_id IN ({marks})"  # only "?" placeholders are formatted in
            rows = self._query(sql, chunk)
            for r in rows:
                summary = out[r["session_id"]]
                if summary["severity"] is None or rank.get(r["severity"], 0) > rank.get(
                    summary["severity"], 0
                ):
                    summary["severity"] = r["severity"]
                summary["rules"] = sorted({*summary["rules"], r["rule_id"]})
                summary["atlas"] = sorted({*summary["atlas"], *json.loads(r["atlas"])})
                summary["attack"] = sorted({*summary["attack"], *json.loads(r["attack"])})
        return out

    def findings(self, session_id: str) -> list[dict[str, Any]]:
        if not self._has_findings:
            return []
        rows = self._query(
            "SELECT * FROM findings WHERE session_id = ? ORDER BY event_id, id", (session_id,)
        )
        return [_finding_dict(r) for r in rows]

    def find_sessions(self, prefix: str) -> list[str]:
        """Session ids starting with ``prefix`` (for short ids on the command line)."""
        escaped = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        rows = self._query(
            "SELECT id FROM sessions WHERE id LIKE ? ESCAPE '\\' LIMIT 10", (escaped + "%",)
        )
        return [str(r["id"]) for r in rows]

    def events(
        self, session_id: str | None = None, *, after_id: int = 0, limit: int = 10_000
    ) -> list[dict[str, Any]]:
        if session_id is None:
            rows = self._query(
                "SELECT * FROM events WHERE id > ? ORDER BY id LIMIT ?", (after_id, limit)
            )
        else:
            rows = self._query(
                "SELECT * FROM events WHERE session_id = ? AND id > ? ORDER BY ts, id LIMIT ?",
                (session_id, after_id, limit),
            )
        events = [event_dict(r) for r in rows]
        if not events:
            return events
        # Same shape as events.jsonl: the tokens each event served and carried back.
        ids = [e["id"] for e in events]
        span = (min(ids), max(ids))
        served: dict[int, list[str]] = {}
        for r in self._query(
            "SELECT token, event_id FROM honeytokens WHERE event_id BETWEEN ? AND ?"
            " ORDER BY issued_at",
            span,
        ):
            served.setdefault(r["event_id"], []).append(r["token"])
        carried: dict[int, list[dict[str, str]]] = {}
        for r in self._query(
            "SELECT token, event_id, location FROM token_hits WHERE event_id BETWEEN ? AND ?"
            " ORDER BY id",
            span,
        ):
            carried.setdefault(r["event_id"], []).append(
                {"token": r["token"], "location": r["location"]}
            )
        found: dict[int, list[dict[str, Any]]] = {}
        if self._has_findings:
            for r in self._query(
                "SELECT * FROM findings WHERE event_id BETWEEN ? AND ? ORDER BY id", span
            ):
                found.setdefault(r["event_id"], []).append(_finding_dict(r))
        for event in events:
            event["tokens_served"] = served.get(event["id"], [])
            event["token_hits"] = carried.get(event["id"], [])
            event["findings"] = found.get(event["id"], [])
        return events

    def events_by_id(self, event_ids: Sequence[int]) -> list[dict[str, Any]]:
        """Events with these ids, oldest first; ids no longer stored are left out."""
        rows: list[sqlite3.Row] = []
        ids = [int(i) for i in event_ids]
        for start in range(0, len(ids), 500):
            chunk = ids[start : start + 500]
            marks = ",".join("?" * len(chunk))
            sql = f"SELECT * FROM events WHERE id IN ({marks})"  # noqa: S608 - placeholders only
            rows += self._query(sql, chunk)
        return sorted((event_dict(r) for r in rows), key=lambda e: (e["ts"], e["id"]))

    def tokens(self, session_id: str) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT * FROM honeytokens WHERE session_id = ? ORDER BY issued_at", (session_id,)
        )
        return [dict(r) for r in rows]

    def token(self, token: str) -> dict[str, Any] | None:
        rows = self._query("SELECT * FROM honeytokens WHERE token = ?", (token,))
        return dict(rows[0]) if rows else None

    def token_hits(
        self, *, token: str | None = None, session_id: str | None = None
    ) -> list[dict[str, Any]]:
        if token is not None:
            rows = self._query("SELECT * FROM token_hits WHERE token = ? ORDER BY ts", (token,))
        elif session_id is not None:
            rows = self._query(
                "SELECT * FROM token_hits WHERE session_id = ? OR issued_to = ? ORDER BY ts",
                (session_id, session_id),
            )
        else:
            rows = self._query("SELECT * FROM token_hits ORDER BY ts")
        return [dict(r) for r in rows]

    def counts(self) -> dict[str, int]:
        out = {}
        tables = ["sessions", "events", "honeytokens", "token_hits"]
        if self._has_findings:
            tables.append("findings")
        for table in tables:
            out[table] = int(self._query(f"SELECT COUNT(*) FROM {table}")[0][0])  # noqa: S608
        return out
