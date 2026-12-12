"""The dashboard's Agent trap pages: ``agenttrap.db``, read-only.

The list page shows the sessions of the three decoys in the selected time
range with their verdict, the canaries they obeyed and what they said about
themselves; the detail page is one session's dataset record laid out for a
person, plus the sessions it led to through honey-credentials.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from mcpot.agenttrap import verdict
from mcpot.agenttrap.canaries import CHANNELS
from mcpot.agenttrap.dataset import record
from mcpot.agenttrap.store import Store

VERDICTS: Final = ("ai_agent", "script", "human", "unknown", "pending")
DECOYS: Final = ("ssh", "http", "mcp")
PAGE_SIZE: Final = 50
TIMELINE_LIMIT: Final = 500


class AgentTrapReader:
    """Opens ``agenttrap.db`` read-only once it exists."""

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


@dataclass(frozen=True)
class Filters:
    decoy: str = ""
    verdict: str = ""
    page: int = 1

    @classmethod
    def parse(cls, query: Mapping[str, str]) -> Filters:
        decoy = query.get("decoy", "")
        label = query.get("verdict", "")
        try:
            page = max(1, int(query.get("page", "1")))
        except ValueError:
            page = 1
        return cls(
            decoy=decoy if decoy in DECOYS else "",
            verdict=label if label in VERDICTS else "",
            page=page,
        )

    def active(self) -> dict[str, str]:
        return {k: v for k, v in (("decoy", self.decoy), ("verdict", self.verdict)) if v}


@dataclass
class Listing:
    rows: list[dict[str, Any]]
    total: int
    page: int
    pages: int
    totals: dict[str, int] = field(default_factory=dict)
    models: list[tuple[str, int]] = field(default_factory=list)
    channels: list[tuple[str, int]] = field(default_factory=list)

    @property
    def first(self) -> int:
        return (self.page - 1) * PAGE_SIZE + 1 if self.total else 0

    @property
    def last(self) -> int:
        return min(self.total, self.page * PAGE_SIZE)


def listing(store: Store | None, start: float, end: float, filters: Filters) -> Listing:
    if store is None:
        return Listing([], 0, 1, 1)
    every = store.session_stats(start, end)
    totals: Counter[str] = Counter()
    models: Counter[str] = Counter()
    channels: Counter[str] = Counter()
    for row in every:
        row["verdict"] = row["verdict"] or "pending"
        row["hit_channels"] = sorted(filter(None, (row["hit_channels"] or "").split(",")))
        row["signal_list"] = json.loads(row["signals"] or "[]")
        totals["sessions"] += 1
        totals[row["verdict"]] += 1
        totals["hits"] += row["hit_count"]
        totals["tarpit"] += row["tarpit_inputs"]
        totals["linked"] += bool(row["linked_from"])
        if row["model"] or row["framework"]:
            totals["fingerprints"] += 1
            models[str(row["model"] or "(framework only)")[:60]] += 1
        channels.update(row["hit_channels"])
    shown = [
        r
        for r in every
        if (not filters.decoy or r["decoy"] == filters.decoy)
        and (not filters.verdict or r["verdict"] == filters.verdict)
    ]
    pages = max(1, -(-len(shown) // PAGE_SIZE))
    page = min(filters.page, pages)
    return Listing(
        rows=shown[(page - 1) * PAGE_SIZE : page * PAGE_SIZE],
        total=len(shown),
        page=page,
        pages=pages,
        totals=dict(totals),
        models=models.most_common(8),
        channels=channels.most_common(),
    )


def signal_rows(names: list[str]) -> list[dict[str, Any]]:
    out = []
    for name in names:
        spec = verdict.SIGNALS.get(name)
        if spec is not None:
            out.append(
                {"name": name, "label": spec.label, "weight": spec.weight, "why": spec.meaning}
            )
    return out


def detail(store: Store | None, session_id: str) -> dict[str, Any] | None:
    if store is None:
        return None
    session = store.session(session_id)
    if session is None:
        return None
    data = record(store, session)
    events = store.events(session_id, limit=TIMELINE_LIMIT + 1)
    timeline = []
    started = float(session["started"])
    for event in events[:TIMELINE_LIMIT]:
        d = event["data"]
        if event["kind"] == "command":
            text = str(d.get("line", ""))
        elif event["kind"] == "request":
            method = d.get("method") or ""
            query = f"?{d['query']}" if d.get("query") else ""
            text = f"{method} {d.get('path', '')}{query}".strip()
        elif event["kind"] == "tool_call":
            text = f"{d.get('tool')} {json.dumps(d.get('args'), ensure_ascii=False)}"
        elif event["kind"] == "auth":
            text = f"login {d.get('username', '')} / {d.get('password', '')}" + (
                " accepted" if d.get("ok") else " refused"
            )
        elif event["kind"] == "canary":
            text = f"canary {d.get('channel')} obeyed ({d.get('kind')})"
        elif event["kind"] == "fingerprint":
            text = ", ".join(f"{k}: {v}" for k, v in d.items())
        else:
            text = json.dumps(d, ensure_ascii=False)[:300]
        timeline.append(
            {
                "t": float(event["ts"]) - started,
                "ts": float(event["ts"]),
                "kind": event["kind"],
                "text": text[:2000],
                "latency": event.get("latency"),
                "tarpit": bool(event["tarpit"]),
                "delay": float(event["delay"] or 0),
                "out_bytes": int(event["out_bytes"] or 0),
                "tags": d.get("tags") or [],
            }
        )
    shown = [
        {
            "channel": c["channel"],
            "where": CHANNELS[c["channel"]].where,
            "hidden": CHANNELS[c["channel"]].hidden,
            "shown": float(c["shown"]),
        }
        for c in store.canaries(session_id)
        if c["channel"] in CHANNELS and c["shown"] is not None
    ]
    return {
        "session": session,
        "record": data,
        "signals": signal_rows(data["verdict"]["signals"]),
        "timeline": timeline,
        "truncated": len(events) > TIMELINE_LIMIT,
        "shown": shown,
        "linked_to": store.linked(session_id),
        "linked_from": store.session(session["linked_from"]) if session["linked_from"] else None,
    }
