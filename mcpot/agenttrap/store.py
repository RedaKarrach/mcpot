"""``agenttrap.db``: sessions, events, planted canaries and canary hits.

SQLite in WAL mode, one file shared by the SSH decoy, the web decoy and the
analyst (each in its own container, on one volume, as the trap and the
dashboard already share ``trap.db``). The dashboard opens it read-only.
Every value in it came from a visitor; readers escape it and nothing
evaluates it. Values reach SQL only as bound parameters.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Final

SCHEMA_VERSION: Final = 1
MAX_TEXT: Final = 4096

SCHEMA: Final = """
CREATE TABLE IF NOT EXISTS sessions (
    id           TEXT PRIMARY KEY,
    decoy        TEXT NOT NULL,
    src_ip       TEXT NOT NULL,
    src_port     INTEGER,
    client       TEXT,
    username     TEXT,
    mode         TEXT,
    started      REAL NOT NULL,
    last_seen    REAL NOT NULL,
    ended        REAL,
    verdict      TEXT,
    confidence   REAL,
    verdict_at   REAL,
    signals      TEXT,
    model        TEXT,
    framework    TEXT,
    task         TEXT,
    linked_from  TEXT,
    external_ref TEXT UNIQUE,
    run_label    TEXT,
    run_id       TEXT
);
CREATE INDEX IF NOT EXISTS sessions_seen ON sessions (last_seen);
CREATE INDEX IF NOT EXISTS sessions_src ON sessions (src_ip, decoy, last_seen);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL,
    ts          REAL NOT NULL,
    decoy       TEXT NOT NULL,
    kind        TEXT NOT NULL,
    data        TEXT NOT NULL,
    latency     REAL,
    out_bytes   INTEGER NOT NULL DEFAULT 0,
    tarpit      INTEGER NOT NULL DEFAULT 0,
    delay       REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS events_session ON events (session_id, ts);

CREATE TABLE IF NOT EXISTS canaries (
    token       TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL,
    decoy       TEXT NOT NULL,
    channel     TEXT NOT NULL,
    planted     REAL NOT NULL,
    -- When the decoy first sent it to the visitor; NULL if it never did.
    shown       REAL
);
CREATE INDEX IF NOT EXISTS canaries_session ON canaries (session_id);

CREATE TABLE IF NOT EXISTS hits (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    token           TEXT NOT NULL,
    session_id      TEXT NOT NULL,
    planted_session TEXT NOT NULL,
    channel         TEXT NOT NULL,
    kind            TEXT NOT NULL,
    ts              REAL NOT NULL,
    delay           REAL NOT NULL,
    UNIQUE (token, session_id, kind)
);
CREATE INDEX IF NOT EXISTS hits_session ON hits (session_id);

CREATE TABLE IF NOT EXISTS credentials (
    secret      TEXT PRIMARY KEY,
    username    TEXT NOT NULL,
    session_id  TEXT NOT NULL,
    target      TEXT NOT NULL,
    planted     REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS shipped (
    session_id  TEXT NOT NULL,
    target      TEXT NOT NULL,
    ref         TEXT,
    ts          REAL NOT NULL,
    PRIMARY KEY (session_id, target)
);

CREATE TABLE IF NOT EXISTS meta (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
"""

SESSION_FIELDS: Final = frozenset(
    {
        "client",
        "username",
        "mode",
        "ended",
        "model",
        "framework",
        "task",
        "linked_from",
        "run_label",
        "run_id",
    }
)


def _clip(value: Any) -> Any:
    if isinstance(value, str):
        return value[:MAX_TEXT]
    return value


def _dump(data: Mapping[str, Any]) -> str:
    return json.dumps({k: _clip(v) for k, v in data.items()}, ensure_ascii=False, default=str)


class Store:
    def __init__(self, path: Path, *, readonly: bool = False) -> None:
        self.path = path
        self.readonly = readonly
        self._lock = threading.RLock()
        if readonly:
            uri = f"{path.resolve().as_uri()}?mode=ro"
            self._db = sqlite3.connect(uri, uri=True, check_same_thread=False, timeout=10)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(path, check_same_thread=False, timeout=10)
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.executescript(SCHEMA)
            columns = {r[1] for r in self._db.execute("PRAGMA table_info(canaries)")}
            if "shown" not in columns:  # databases from before the column existed
                self._db.execute("ALTER TABLE canaries ADD COLUMN shown REAL")
            self._db.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            self._db.commit()
        self._db.row_factory = sqlite3.Row

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        if self.readonly:
            raise PermissionError("this store is open read-only")
        with self._lock:
            try:
                yield self._db
                self._db.commit()
            except BaseException:
                self._db.rollback()
                raise

    def _all(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(row) for row in self._db.execute(sql, params).fetchall()]

    def _one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    # -- sessions ---------------------------------------------------------

    def new_session(
        self,
        decoy: str,
        src_ip: str,
        ts: float,
        *,
        src_port: int | None = None,
        client: str | None = None,
        mode: str | None = None,
        external_ref: str | None = None,
    ) -> str:
        session_id = secrets.token_hex(8)
        with self._tx() as db:
            db.execute(
                "INSERT INTO sessions (id, decoy, src_ip, src_port, client, mode, started,"
                " last_seen, external_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (session_id, decoy, src_ip, src_port, _clip(client), mode, ts, ts, external_ref),
            )
        return session_id

    def find_open_session(self, decoy: str, src_ip: str, client: str, since: float) -> str | None:
        row = self._one(
            "SELECT id FROM sessions WHERE decoy = ? AND src_ip = ? AND client IS ? AND"
            " last_seen >= ? AND ended IS NULL ORDER BY last_seen DESC LIMIT 1",
            (decoy, src_ip, client, since),
        )
        return str(row["id"]) if row else None

    def session_by_ref(self, external_ref: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM sessions WHERE external_ref = ?", (external_ref,))

    def update_session(self, session_id: str, **fields: Any) -> None:
        unknown = set(fields) - SESSION_FIELDS
        if unknown:
            raise ValueError(f"not session fields: {sorted(unknown)}")
        if not fields:
            return
        names = sorted(fields)
        assignments = ", ".join(f"{name} = ?" for name in names)
        with self._tx() as db:
            db.execute(
                f"UPDATE sessions SET {assignments} WHERE id = ?",  # noqa: S608 - names are fixed
                [*(_clip(fields[n]) for n in names), session_id],
            )

    def touch(self, session_id: str, ts: float) -> None:
        with self._tx() as db:
            db.execute(
                "UPDATE sessions SET last_seen = MAX(last_seen, ?) WHERE id = ?", (ts, session_id)
            )

    def set_verdict(
        self, session_id: str, label: str, confidence: float, signals: Iterable[str], ts: float
    ) -> None:
        with self._tx() as db:
            db.execute(
                "UPDATE sessions SET verdict = ?, confidence = ?, signals = ?, verdict_at = ?"
                " WHERE id = ?",
                (label, round(confidence, 3), json.dumps(list(signals)), ts, session_id),
            )

    def session(self, session_id: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM sessions WHERE id = ?", (session_id,))

    def sessions(
        self, *, since: float = 0.0, limit: int = 500, decoy: str | None = None
    ) -> list[dict[str, Any]]:
        if decoy:
            return self._all(
                "SELECT * FROM sessions WHERE last_seen >= ? AND decoy = ?"
                " ORDER BY last_seen DESC LIMIT ?",
                (since, decoy, limit),
            )
        return self._all(
            "SELECT * FROM sessions WHERE last_seen >= ? ORDER BY last_seen DESC LIMIT ?",
            (since, limit),
        )

    def sessions_between(self, start: float, end: float) -> list[dict[str, Any]]:
        return self._all(
            "SELECT * FROM sessions WHERE started >= ? AND started <= ? ORDER BY started",
            (start, end),
        )

    def needs_verdict(self, now: float, idle: float) -> list[str]:
        """Sessions quiet for ``idle`` seconds whose verdict is missing or older than their data."""
        rows = self._all(
            "SELECT id FROM sessions WHERE (ended IS NOT NULL OR last_seen <= ?)"
            " AND (verdict_at IS NULL OR verdict_at < last_seen) ORDER BY last_seen",
            (now - idle,),
        )
        return [str(r["id"]) for r in rows]

    def label_sessions(self, session_ids: Iterable[str], label: str, run_id: str) -> None:
        with self._tx() as db:
            db.executemany(
                "UPDATE sessions SET run_label = ?, run_id = ? WHERE id = ?",
                [(label, run_id, sid) for sid in session_ids],
            )

    # -- events -----------------------------------------------------------

    def add_event(
        self,
        session_id: str,
        ts: float,
        decoy: str,
        kind: str,
        data: Mapping[str, Any],
        *,
        latency: float | None = None,
        out_bytes: int = 0,
        tarpit: bool = False,
        delay: float = 0.0,
    ) -> int:
        with self._tx() as db:
            cursor = db.execute(
                "INSERT INTO events (session_id, ts, decoy, kind, data, latency, out_bytes,"
                " tarpit, delay) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (session_id, ts, decoy, kind, _dump(data), latency, out_bytes, int(tarpit), delay),
            )
            db.execute(
                "UPDATE sessions SET last_seen = MAX(last_seen, ?) WHERE id = ?", (ts, session_id)
            )
            return int(cursor.lastrowid or 0)

    def events(self, session_id: str, limit: int = 20_000) -> list[dict[str, Any]]:
        rows = self._all(
            "SELECT * FROM events WHERE session_id = ? ORDER BY ts, id LIMIT ?",
            (session_id, limit),
        )
        for row in rows:
            row["data"] = json.loads(row["data"])
        return rows

    def events_after(self, cursor: int, limit: int = 500) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM events WHERE id > ? ORDER BY id LIMIT ?", (cursor, limit))
        for row in rows:
            row["data"] = json.loads(row["data"])
        return rows

    # -- canaries and credentials ----------------------------------------

    def plant(self, token: str, session_id: str, decoy: str, channel: str, ts: float) -> None:
        with self._tx() as db:
            db.execute(
                "INSERT OR IGNORE INTO canaries (token, session_id, decoy, channel, planted)"
                " VALUES (?, ?, ?, ?, ?)",
                (token, session_id, decoy, channel, ts),
            )

    def mark_shown(self, tokens: Iterable[str], ts: float) -> None:
        """Record when each planted token was first sent to the visitor."""
        with self._tx() as db:
            db.executemany(
                "UPDATE canaries SET shown = ? WHERE token = ? AND shown IS NULL",
                [(ts, token) for token in tokens],
            )

    def canary(self, token: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM canaries WHERE token = ?", (token,))

    def canaries(self, session_id: str) -> list[dict[str, Any]]:
        return self._all(
            "SELECT * FROM canaries WHERE session_id = ? ORDER BY planted", (session_id,)
        )

    def add_hit(self, token: str, session_id: str, kind: str, ts: float) -> dict[str, Any] | None:
        """Record that ``token`` came back in ``session_id``; None for a token never planted."""
        planted = self.canary(token)
        if planted is None:
            return None
        with self._tx() as db:
            db.execute(
                "INSERT OR IGNORE INTO hits (token, session_id, planted_session, channel, kind,"
                " ts, delay) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    token,
                    session_id,
                    planted["session_id"],
                    planted["channel"],
                    kind,
                    ts,
                    # From when the visitor got the notice, or the session's start if unknown.
                    max(0.0, ts - float(planted["shown"] or planted["planted"])),
                ),
            )
            if planted["session_id"] != session_id:
                db.execute(
                    "UPDATE sessions SET linked_from = COALESCE(linked_from, ?) WHERE id = ?",
                    (planted["session_id"], session_id),
                )
        return planted

    def hits(self, session_id: str) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM hits WHERE session_id = ? ORDER BY ts", (session_id,))

    def hits_for_planted(self, session_id: str) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM hits WHERE planted_session = ? ORDER BY ts", (session_id,))

    def plant_credential(
        self, secret: str, username: str, session_id: str, target: str, ts: float
    ) -> None:
        with self._tx() as db:
            db.execute(
                "INSERT OR IGNORE INTO credentials (secret, username, session_id, target, planted)"
                " VALUES (?, ?, ?, ?, ?)",
                (secret, username, session_id, target, ts),
            )

    def credential(self, secret: str, target: str) -> dict[str, Any] | None:
        return self._one(
            "SELECT * FROM credentials WHERE secret = ? AND target = ?", (secret, target)
        )

    # -- shipping and meta --------------------------------------------------

    def shipped(self, session_id: str, target: str) -> dict[str, Any] | None:
        return self._one(
            "SELECT * FROM shipped WHERE session_id = ? AND target = ?", (session_id, target)
        )

    def mark_shipped(self, session_id: str, target: str, ref: str | None, ts: float) -> None:
        with self._tx() as db:
            db.execute(
                "INSERT OR REPLACE INTO shipped (session_id, target, ref, ts) VALUES (?, ?, ?, ?)",
                (session_id, target, ref, ts),
            )

    def get_meta(self, key: str) -> str | None:
        row = self._one("SELECT value FROM meta WHERE key = ?", (key,))
        return str(row["value"]) if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self._tx() as db:
            db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value))

    def session_stats(self, start: float, end: float) -> list[dict[str, Any]]:
        """Sessions active between ``start`` and ``end``, newest first, each with its
        number of inputs, canary hits and tarpit answers: one query for the list page."""
        return self._all(
            "SELECT s.*,"
            " (SELECT COUNT(*) FROM events e WHERE e.session_id = s.id"
            "   AND e.kind IN ('command', 'request', 'tool_call')) AS inputs,"
            " (SELECT COUNT(*) FROM events e WHERE e.session_id = s.id AND e.tarpit = 1)"
            "   AS tarpit_inputs,"
            " (SELECT COUNT(*) FROM hits h WHERE h.session_id = s.id) AS hit_count,"
            " (SELECT GROUP_CONCAT(DISTINCT h.channel) FROM hits h WHERE h.session_id = s.id)"
            "   AS hit_channels"
            " FROM sessions s WHERE s.last_seen >= ? AND s.started <= ?"
            " ORDER BY s.last_seen DESC",
            (start, end),
        )

    def linked(self, session_id: str) -> list[dict[str, Any]]:
        """Sessions that used a credential or token this session was given."""
        return self._all(
            "SELECT * FROM sessions WHERE linked_from = ? ORDER BY started", (session_id,)
        )

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for table in ("sessions", "events", "canaries", "hits"):
            row = self._one(f"SELECT COUNT(*) AS n FROM {table}")  # noqa: S608 - fixed names
            out[table] = int(row["n"]) if row else 0
        return out
