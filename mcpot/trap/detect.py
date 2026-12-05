"""Trap-side detection: the shared rule engine applied to each recorded event.

The trap loads every rule that reads a ``trap.*`` target (by default the
bundled ones, MCPOT-019 to MCPOT-024) and runs them on each event in the
worker thread that stores it. Hits are stored with the event, so every event
and session carries its MITRE ATLAS and ATT&CK mapping. Matching is regular
expressions over visitor text: nothing is evaluated or run.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from mcpot.engine import Finding, Rule, scan, trap_item
from mcpot.trap.store import EventDraft, Store, TrapFinding, body_text


def trap_rules(rules: Iterable[Rule]) -> tuple[Rule, ...]:
    """The rules that read at least one ``trap.*`` target."""
    return tuple(r for r in rules if any(t.startswith("trap.") for t in r.allowed_targets))


def draft_fields(draft: EventDraft) -> dict[str, Any]:
    """The fields of a draft that trap rules read, keyed like a stored event."""
    return {
        "rpc_method": draft.rpc_method,
        "tool_name": draft.tool_name,
        "tool_args": draft.tool_args,
        "user_agent": draft.user_agent,
        "path": draft.path,
        "query": draft.query,
        "body": body_text(draft.body)[0],
    }


def _stored(finding: Finding) -> TrapFinding:
    first = finding.evidence[0]
    return TrapFinding(
        rule_id=finding.rule_id,
        severity=finding.severity.value,
        atlas=finding.mapping.atlas,
        attack=finding.mapping.attack,
        field=first.location.field,
        matched=first.matched,
        detail=first.detail,
    )


def detect(rules: Sequence[Rule], session_id: str, event: Mapping[str, Any]) -> list[TrapFinding]:
    """Findings of ``rules`` on one event (a stored event dict or :func:`draft_fields`)."""
    if not rules:
        return []
    return [_stored(f) for f in scan(rules, [trap_item(session_id, event)])]


def rescan(store: Store, rules: Sequence[Rule], *, batch: int = 1000) -> tuple[int, int]:
    """Run ``rules`` again on every stored event, replacing its findings.

    Returns ``(events, findings)``. Used after a rule is added or changed.
    """
    events = written = 0
    after = 0
    while chunk := store.events(after_id=after, limit=batch):
        written += store.replace_findings(
            [(e["id"], e["session_id"], detect(rules, e["session_id"], e)) for e in chunk]
        )
        events += len(chunk)
        after = chunk[-1]["id"]
    return events, written
