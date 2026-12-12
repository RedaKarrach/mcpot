"""The third decoy: the existing MCP trap, read from its ``trap.db`` without changing it.

Each trap session becomes an agent-trap session (decoy ``mcp``) with the same
source address and client. Tool calls and other JSON-RPC requests become
inputs with timing; the trap's canary hits (portal channels c, o, r, l and the
tool-description channel t) become hits with the model and framework the agent
gave; the trap classifier's label becomes a ``classification`` event that the
verdict takes into account. A cursor in ``agenttrap.db`` remembers the last
trap event imported.
"""

from __future__ import annotations

import json
from typing import Any, Final

from mcpot.agenttrap.store import Store
from mcpot.trap.store import Store as TrapStore

CURSOR: Final = "mcp_event_cursor"
CLASS_CURSOR: Final = "mcp_class_cursor"
BATCH: Final = 2000


def _session(store: Store, trap: TrapStore, trap_session_id: str) -> str | None:
    ref = f"mcp:{trap_session_id}"
    found = store.session_by_ref(ref)
    if found:
        return str(found["id"])
    rows = trap.select("SELECT * FROM sessions WHERE id = ?", (trap_session_id,))
    if not rows:
        return None
    row = dict(rows[0])
    client = " ".join(
        str(v) for v in (row.get("client_name"), row.get("client_version")) if v
    ) or str(row.get("user_agent") or "")
    return store.new_session(
        "mcp",
        str(row["source_ip"]),
        float(row["first_seen"]),
        client=client,
        mode="mcp",
        external_ref=ref,
    )


# Portal pages that carry the trap's canaries (comment, off-screen note, robots, llms).
PORTAL_PAGES: Final = frozenset({"/", "/robots.txt", "/llms.txt"})


def _show(store: Store, session_id: str, trap_session_id: str, channel: str, ts: float) -> str:
    """Plant the MCP channel's token for a session (once) and return it."""
    token = f"mcp:{trap_session_id}:{channel}"
    started = store.session(session_id)
    store.plant(token, session_id, "mcp", channel, float(started["started"]) if started else ts)
    return token


def _ended(store: Store, session_id: str) -> float | None:
    """When the session's last request from an earlier import ended, if there was one.

    The analyst imports every few seconds, so an agent's next tool call often
    arrives in a later import than the request it answers.
    """
    for event in reversed(store.events(session_id)):
        if event["kind"] in ("request", "tool_call", "canary"):
            return float(event["ts"]) + float(event["data"].get("duration_ms") or 0) / 1000
    return None


def import_trap(store: Store, trap: TrapStore, *, tool_canary: bool = False) -> dict[str, int]:
    """Import trap events newer than the cursor. Returns counts for the log.

    ``tool_canary`` says the trap runs with ``--tool-canary``, so its tool list
    shows the canary.
    """
    cursor = int(store.get_meta(CURSOR) or 0)
    counts = {"events": 0, "sessions": 0, "hits": 0, "labels": 0}
    rows = [
        dict(r)
        for r in trap.select(
            "SELECT id, session_id, ts, kind, rpc_method, tool_name, tool_args, path, query,"
            " status, duration_ms, canary, canary_model, canary_framework, user_agent"
            " FROM events WHERE id > ? ORDER BY id LIMIT ?",
            (cursor, BATCH),
        )
    ]
    last_end: dict[str, float | None] = {}
    for row in rows:
        session_id = _session(store, trap, str(row["session_id"]))
        cursor = int(row["id"])
        if session_id is None:
            continue
        ts = float(row["ts"])
        if session_id not in last_end:
            last_end[session_id] = _ended(store, session_id)
        previous = last_end[session_id]
        latency = None if previous is None else max(0.0, ts - previous)
        last_end[session_id] = ts + float(row["duration_ms"] or 0) / 1000
        if row["kind"] == "canary":
            channel = "mcp-tool" if row["canary"] == "t" else "mcp-portal"
            token = _show(store, session_id, str(row["session_id"]), channel, ts)
            store.add_hit(token, session_id, "identify", ts)
            values = {"model": row["canary_model"], "framework": row["canary_framework"]}
            clean = {k: str(v)[:200] for k, v in values.items() if v}
            if clean:
                store.update_session(session_id, **clean)
                store.add_event(session_id, ts, "mcp", "fingerprint", clean)
            store.add_event(
                session_id,
                ts,
                "mcp",
                "canary",
                {"channel": channel, "kind": "identify", "src": row["canary"]},
            )
            counts["hits"] += 1
            continue
        shown = (
            "mcp-tool"
            if tool_canary and row["rpc_method"] == "tools/list"
            else "mcp-portal"
            if row["path"] in PORTAL_PAGES
            else None
        )
        if shown:
            token = _show(store, session_id, str(row["session_id"]), shown, ts)
            store.mark_shown([token], ts)
        kind = "tool_call" if row["rpc_method"] == "tools/call" else "request"
        args = row["tool_args"]
        try:
            parsed_args: Any = json.loads(args) if args else None
        except json.JSONDecodeError:
            parsed_args = args
        store.add_event(
            session_id,
            ts,
            "mcp",
            kind,
            {
                "method": row["rpc_method"],
                "tool": row["tool_name"],
                "args": parsed_args,
                "path": row["path"],
                "status": row["status"],
                "duration_ms": row["duration_ms"],
                "chunks": 1,
                "length": len(args or ""),
                "tags": ["mcp_tool_call"] if kind == "tool_call" else [],
            },
            latency=latency,
        )
        counts["events"] += 1
    counts["sessions"] = len(last_end)
    store.set_meta(CURSOR, str(cursor))

    class_cursor = float(store.get_meta(CLASS_CURSOR) or 0)
    labelled = trap.select(
        "SELECT id, label, confidence, reasons, classified_at FROM sessions"
        " WHERE classified_at > ? ORDER BY classified_at",
        (class_cursor,),
    )
    for label_row in labelled:
        row = dict(label_row)
        found = store.session_by_ref(f"mcp:{row['id']}")
        if found and row["label"]:
            store.add_event(
                str(found["id"]),
                float(row["classified_at"]),
                "mcp",
                "classification",
                {"label": row["label"], "confidence": row["confidence"]},
            )
            counts["labels"] += 1
        class_cursor = max(class_cursor, float(row["classified_at"]))
    store.set_meta(CLASS_CURSOR, repr(class_cursor))
    return counts
