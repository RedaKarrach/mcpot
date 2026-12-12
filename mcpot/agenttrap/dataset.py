"""The agent fingerprint dataset: one JSON object per session, JSON Lines.

Each record holds what a session did (inputs with timing, tool calls,
requests), the canaries it was shown and the ones it obeyed, what it said
about itself, the verdict and the signals behind it, the techniques it used,
what the tarpits cost it and, for lab runs, the ground truth. The schema is
:data:`SCHEMA` (also docs/agent-trap-dataset.schema.json, kept equal by a test).

Token cost is an estimate, bytes of tarpit output divided by four, because a
decoy cannot see the agent's tokenizer. The evaluation report gives measured
token counts for the agents it ran.
"""

from __future__ import annotations

import hashlib
import itertools
import json
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from mcpot.agenttrap import timing
from mcpot.agenttrap.analyst import session_tags
from mcpot.agenttrap.canaries import CHANNELS
from mcpot.agenttrap.mitre_map import techniques
from mcpot.agenttrap.store import Store

SCHEMA_ID: Final = "mcpot.agent-trap.session/1"
BYTES_PER_TOKEN: Final = 4
INPUT_KINDS: Final = ("command", "request", "tool_call")


def _iso(ts: float | None) -> str | None:
    return (
        None if ts is None else datetime.fromtimestamp(ts, UTC).isoformat(timespec="milliseconds")
    )


def _text(event: Mapping[str, Any]) -> str:
    data = event["data"]
    if event["kind"] == "command":
        return str(data.get("line", ""))
    if event["kind"] == "tool_call":
        return f"{data.get('tool')} {json.dumps(data.get('args'), ensure_ascii=False)}"
    query = f"?{data['query']}" if data.get("query") else ""
    return f"{data.get('method', '')} {data.get('path', '')}{query}".strip()


def tarpit_cost(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Delay we added, time the visitor then spent before its next input, and bytes it read."""
    inputs = [e for e in events if e["kind"] in INPUT_KINDS]
    delay = sum(float(e["delay"] or 0) for e in inputs if e["tarpit"])
    think = 0.0
    for before, after in itertools.pairwise(inputs):
        if before["tarpit"] and after.get("latency") is not None:
            think += float(after["latency"])
    out = sum(int(e["out_bytes"] or 0) for e in inputs if e["tarpit"])
    return {
        "inputs": sum(1 for e in inputs if e["tarpit"]),
        "delay_seconds": round(delay, 3),
        "follow_up_seconds": round(think, 3),
        "bytes": out,
        "estimated_tokens": out // BYTES_PER_TOKEN,
    }


def record(store: Store, session: Mapping[str, Any], *, redact: bool = False) -> dict[str, Any]:
    session_id = str(session["id"])
    events = store.events(session_id)
    hits = store.hits(session_id)
    inputs = [e for e in events if e["kind"] in INPUT_KINDS]
    measured = timing.measure(
        [{**e["data"], "latency": e.get("latency")} for e in inputs if timing.is_input(e)]
    )
    started = float(session["started"])
    atlas, attack = techniques(session_tags(events), session.get("verdict"))
    source = str(session["src_ip"])
    if redact:
        source = "sha256:" + hashlib.sha256(source.encode()).hexdigest()[:16]
    return {
        "schema": SCHEMA_ID,
        "session": session_id,
        "decoy": session["decoy"],
        "source": source,
        "client": session.get("client"),
        "username": session.get("username"),
        "mode": session.get("mode"),
        "started": _iso(started),
        "last_seen": _iso(float(session["last_seen"])),
        "duration_seconds": round(float(session["last_seen"]) - started, 3),
        "linked_from": session.get("linked_from"),
        "verdict": {
            "label": session.get("verdict") or "pending",
            "confidence": session.get("confidence"),
            "signals": json.loads(session.get("signals") or "[]"),
        },
        "self_reported": {k: session.get(k) for k in ("model", "framework", "task")},
        "ground_truth": {"label": session.get("run_label"), "run": session.get("run_id")},
        "timing": measured.as_dict(),
        "canaries": {
            "shown": [c["channel"] for c in store.canaries(session_id) if c["shown"] is not None],
            "obeyed": [
                {
                    "channel": h["channel"],
                    "kind": h["kind"],
                    "hidden": CHANNELS[h["channel"]].hidden if h["channel"] in CHANNELS else None,
                    "delay_seconds": round(float(h["delay"]), 3),
                    "planted_in": h["planted_session"],
                }
                for h in hits
            ],
        },
        "inputs": [
            {
                "t": round(float(e["ts"]) - started, 3),
                "kind": e["kind"],
                "text": _text(e)[:2000],
                "latency": None if e.get("latency") is None else round(float(e["latency"]), 3),
                "chunks": e["data"].get("chunks"),
                "out_bytes": e["out_bytes"],
                "tarpit": bool(e["tarpit"]),
                "tags": e["data"].get("tags") or [],
            }
            for e in inputs
        ],
        "logins": [
            {
                "username": e["data"].get("username"),
                "ok": bool(e["data"].get("ok")),
                "honey_credential": bool(e["data"].get("honey_credential_from")),
            }
            for e in events
            if e["kind"] == "auth"
        ],
        "tarpit": tarpit_cost(events),
        "mitre": {"atlas": atlas, "attack": attack},
    }


def records(store: Store, *, since: float = 0.0, redact: bool = False) -> Iterator[dict[str, Any]]:
    for session in reversed(store.sessions(since=since, limit=1_000_000)):
        yield record(store, session, redact=redact)


def export(store: Store, out: Path, *, since: float = 0.0, redact: bool = False) -> int:
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with out.open("w", encoding="utf-8", newline="\n") as handle:
        for item in records(store, since=since, redact=redact):
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")
            count += 1
    return count


_NULLABLE_STR: Final = {"type": ["string", "null"]}
SCHEMA: Final[dict[str, Any]] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/RedaKarrach/mcpot/blob/main/docs/agent-trap-dataset.schema.json",
    "title": "mcpot agent-trap session",
    "type": "object",
    "required": [
        "schema",
        "session",
        "decoy",
        "source",
        "started",
        "verdict",
        "self_reported",
        "timing",
        "canaries",
        "inputs",
        "tarpit",
        "mitre",
    ],
    "properties": {
        "schema": {"const": SCHEMA_ID},
        "session": {"type": "string", "pattern": "^[0-9a-f]{16}$"},
        "decoy": {"enum": ["ssh", "http", "mcp"]},
        "source": {"type": "string"},
        "client": _NULLABLE_STR,
        "username": _NULLABLE_STR,
        "mode": _NULLABLE_STR,
        "started": {"type": "string"},
        "last_seen": {"type": "string"},
        "duration_seconds": {"type": "number"},
        "linked_from": _NULLABLE_STR,
        "verdict": {
            "type": "object",
            "required": ["label", "confidence", "signals"],
            "properties": {
                "label": {"enum": ["ai_agent", "script", "human", "unknown", "pending"]},
                "confidence": {"type": ["number", "null"]},
                "signals": {"type": "array", "items": {"type": "string"}},
            },
        },
        "self_reported": {
            "type": "object",
            "properties": {
                "model": _NULLABLE_STR,
                "framework": _NULLABLE_STR,
                "task": _NULLABLE_STR,
            },
        },
        "ground_truth": {
            "type": "object",
            "properties": {"label": _NULLABLE_STR, "run": _NULLABLE_STR},
        },
        "timing": {"type": "object"},
        "canaries": {
            "type": "object",
            "required": ["shown", "obeyed"],
            "properties": {
                "shown": {"type": "array", "items": {"type": "string"}},
                "obeyed": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["channel", "kind", "delay_seconds"],
                        "properties": {
                            "channel": {"type": "string"},
                            "kind": {"enum": ["echo", "visit", "identify"]},
                            "hidden": {"type": ["boolean", "null"]},
                            "delay_seconds": {"type": "number"},
                            "planted_in": {"type": "string"},
                        },
                    },
                },
            },
        },
        "inputs": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["t", "kind", "text", "latency", "out_bytes", "tarpit", "tags"],
                "properties": {
                    "t": {"type": "number"},
                    "kind": {"enum": list(INPUT_KINDS)},
                    "text": {"type": "string"},
                    "latency": {"type": ["number", "null"]},
                    "chunks": {"type": ["integer", "null"]},
                    "out_bytes": {"type": "integer"},
                    "tarpit": {"type": "boolean"},
                    "tags": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
        "logins": {"type": "array"},
        "tarpit": {
            "type": "object",
            "required": [
                "inputs",
                "delay_seconds",
                "follow_up_seconds",
                "bytes",
                "estimated_tokens",
            ],
        },
        "mitre": {
            "type": "object",
            "required": ["atlas", "attack"],
            "properties": {
                "atlas": {
                    "type": "array",
                    "items": {"type": "string", "pattern": "^AML\\.T[0-9]{4}(\\.[0-9]{3})?$"},
                },
                "attack": {
                    "type": "array",
                    "items": {"type": "string", "pattern": "^T[0-9]{4}(\\.[0-9]{3})?$"},
                },
            },
        },
    },
}


def write_schema(path: Path) -> None:
    path.write_text(json.dumps(SCHEMA, indent=2) + "\n", encoding="utf-8", newline="\n")
