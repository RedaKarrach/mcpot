"""Pin what each server's tools look like, and report drift (rug pulls).

``mcpot lock`` stores a SHA-256 of every tool's canonical JSON per server.
``mcpot audit server --lock`` compares a fresh scan with it: tools that were
added, removed or changed since are reported under the ``lockfile_drift``
check (MCPOT-015). The lock holds hashes only, never descriptions, so it is
safe to commit.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from mcpot import __version__
from mcpot.audit.external import external_findings
from mcpot.audit.server_scan import Snapshot
from mcpot.engine import Evidence, Finding, Location, Rule
from mcpot.engine.text import excerpt_around

LOCK_VERSION: Final = 1
HASHED_PARTS: Final = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")
"""What a client shows the model or uses to decide on confirmation. ``_meta``
and ``icons`` are left out: they change without changing behaviour."""
_PREVIEW: Final = 200


def canonical_json(value: Any) -> bytes:
    """Sorted keys, no whitespace, UTF-8: equal JSON gives equal bytes."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8", "surrogatepass"
    )


def _sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


class ToolLock(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    parts: dict[str, str] = Field(default_factory=dict)
    """Hash of each part, to say what changed without storing the text."""


class ServerLock(BaseModel):
    """Tools of one server, keyed by the scan label (``--name`` or the derived one).

    The command line or URL is not stored: it can hold local paths, and the
    lock is meant to be committed and shared.
    """

    model_config = ConfigDict(extra="forbid")

    tools: dict[str, ToolLock] = Field(default_factory=dict)


class Lockfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = LOCK_VERSION
    generator: str = f"mcpot {__version__}"
    servers: dict[str, ServerLock] = Field(default_factory=dict)


def lock_tool(tool: Mapping[str, Any]) -> ToolLock:
    present = {part: tool[part] for part in HASHED_PARTS if tool.get(part) is not None}
    return ToolLock(
        sha256=_sha256(present), parts={part: _sha256(value) for part, value in present.items()}
    )


def lock_server(snapshot: Snapshot) -> ServerLock:
    tools: dict[str, ToolLock] = {}
    for tool in snapshot.tools:
        name = str(tool.get("name", ""))
        tools[name] = lock_tool(tool)
    return ServerLock(tools=dict(sorted(tools.items())))


def build_lock(snapshots: Iterable[Snapshot], base: Lockfile | None = None) -> Lockfile:
    """A lockfile for ``snapshots``; entries of ``base`` for other servers are kept."""
    servers = dict(base.servers) if base else {}
    for snapshot in snapshots:
        servers[snapshot.source] = lock_server(snapshot)
    return Lockfile(servers=dict(sorted(servers.items())))


def read_lock(path: Path) -> Lockfile:
    """Raises OSError, or ValueError with a printable message."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not valid JSON: {exc}") from None
    try:
        return Lockfile.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"]) or "top level"
        raise ValueError(f"{path}: not an mcpot lockfile ({where}: {first['msg']})") from None


def write_lock(lock: Lockfile, path: Path) -> None:
    text = json.dumps(lock.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


# ---------------------------------------------------------------------------
# Drift


@dataclass(frozen=True)
class Drift:
    source: str
    tool: str
    change: Literal["added", "removed", "changed"]
    parts: tuple[str, ...] = ()
    current: Mapping[str, Any] | None = None


def compare(lock: Lockfile, snapshots: Sequence[Snapshot]) -> tuple[list[Drift], list[str]]:
    """Drift per tool, plus notes for scanned servers the lockfile does not know."""
    drifts: list[Drift] = []
    notes: list[str] = []
    for snapshot in snapshots:
        pinned = lock.servers.get(snapshot.source)
        if pinned is None:
            notes.append(f"{snapshot.source}: not in the lockfile; run mcpot lock to pin it")
            continue
        current = {str(t.get("name", "")): t for t in snapshot.tools}
        for name in sorted(current.keys() - pinned.tools.keys()):
            drifts.append(Drift(snapshot.source, name, "added", current=current[name]))
        for name in sorted(pinned.tools.keys() - current.keys()):
            drifts.append(Drift(snapshot.source, name, "removed"))
        for name in sorted(current.keys() & pinned.tools.keys()):
            now = lock_tool(current[name])
            before = pinned.tools[name]
            if now.sha256 == before.sha256:
                continue
            parts = tuple(
                part for part in HASHED_PARTS if now.parts.get(part) != before.parts.get(part)
            )
            drifts.append(Drift(snapshot.source, name, "changed", parts, current[name]))
    return drifts, notes


def _evidence(drift: Drift) -> Evidence:
    part = drift.parts[0] if drift.parts else "name"
    target = {"description": "tool.description", "title": "tool.title"}.get(part, "tool.name")
    if drift.change == "removed":
        text, detail = drift.tool, "tool no longer listed"
    else:
        value = (drift.current or {}).get(part if drift.change == "changed" else "description")
        if value is None:
            value = drift.tool
        text = value if isinstance(value, str) else canonical_json(value).decode("utf-8")
        detail = "new tool" if drift.change == "added" else f"{', '.join(drift.parts)} changed"
    end = min(len(text), _PREVIEW)
    excerpt, offset = excerpt_around(text, 0, end)
    return Evidence(
        target=target,
        location=Location(source=drift.source, kind="tool", item=drift.tool, field=part),
        matched=text[:end],
        start=0,
        end=end,
        excerpt=excerpt,
        excerpt_offset=offset,
        detail=detail,
    )


def drift_findings(rules: Iterable[Rule], drifts: Sequence[Drift]) -> list[Finding]:
    return external_findings(rules, "lockfile_drift", [[_evidence(d)] for d in drifts])
