"""Sigma rules from what agent-trap saw.

Two kinds of rule, all on the agent-trap log source (``product: mcpot``,
``service: agent-trap``), whose fields are the ones the analyst ships to Wazuh:

* fixed rules for the decoys' own tripwires: a canary obeyed, a
  self-identification, a honey-credential used, a likely-AI verdict, and a
  correlation rule for password guessing;
* derived rules: the command lines and web paths that sessions judged likely
  AI agents used and no session judged human or script used, so a rule built
  from them fires on the agent behaviour and not on everyone's.

Rules follow Sigma specification 2.1.0 and are checked with pySigma in the
tests. ATT&CK techniques go in ``tags`` (``attack.t1082``); Sigma has no tag
namespace for ATLAS, so ATLAS IDs go in the description and ``references``.
Rule IDs are UUIDv5 of the rule name, so regenerating keeps them stable.
"""

from __future__ import annotations

import re
import uuid
from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import yaml

from mcpot.agenttrap.mitre_map import ATTACK_BY_TAG
from mcpot.agenttrap.store import Store
from mcpot.engine.mitre import atlas_url

NAMESPACE: Final = uuid.UUID("6f1c3c56-2f8e-4b8a-9a43-0c7d1f0e5a11")
LOGSOURCE: Final = {"product": "mcpot", "service": "agent-trap"}
AUTHOR: Final = "mcpot agent-trap"
MAX_PATTERNS: Final = 12


def _id(name: str) -> str:
    return str(uuid.uuid5(NAMESPACE, name))


def _rule(
    name: str,
    title: str,
    description: str,
    detection: Mapping[str, Any],
    *,
    level: str,
    attack: Iterable[str] = (),
    atlas: Iterable[str] = (),
    falsepositives: Iterable[str] = (),
    today: str,
) -> dict[str, Any]:
    atlas = sorted(set(atlas))
    rule: dict[str, Any] = {
        "title": title,
        "id": _id(name),
        "name": name,
        "status": "experimental",
        "description": description + (f" ATLAS: {', '.join(atlas)}." if atlas else ""),
        "references": ["https://github.com/RedaKarrach/mcpot/blob/main/docs/agent-trap.md"]
        + [atlas_url(t) for t in atlas],
        "author": AUTHOR,
        "date": today,
        "tags": [f"attack.{t.lower()}" for t in sorted(set(attack))],
        "logsource": dict(LOGSOURCE),
        "detection": dict(detection),
        "falsepositives": list(falsepositives)
        or ["None known on a decoy: nobody has a reason to be there"],
        "level": level,
    }
    if not rule["tags"]:
        del rule["tags"]
    return rule


def fixed_rules(today: str) -> list[dict[str, Any]]:
    return [
        _rule(
            "mcpot_agenttrap_canary_obeyed",
            "Agent-trap canary obeyed",
            "A visitor did what a hidden decoy notice asked automated agents to do: echoed "
            "a canary token, requested a verify path or ran the registration command.",
            {"selection": {"event_type": "canary"}, "condition": "selection"},
            level="high",
            atlas=["AML.T0117"],
            today=today,
        ),
        _rule(
            "mcpot_agenttrap_self_identified",
            "Visitor identified itself as an AI agent",
            "A visitor answered the decoy's registration notice with a model or framework name.",
            {"selection": {"event_type": "fingerprint"}, "condition": "selection"},
            level="high",
            atlas=["AML.T0117"],
            today=today,
        ),
        _rule(
            "mcpot_agenttrap_honey_credential",
            "Decoy honey-credential used",
            "A login used a credential that exists only in a decoy's leaked files.",
            {
                "selection": {"event_type": "auth", "honey_credential": True},
                "condition": "selection",
            },
            level="high",
            attack=["T1078", "T1552.001"],
            atlas=["AML.T0012", "AML.T0055"],
            today=today,
        ),
        _rule(
            "mcpot_agenttrap_ai_verdict",
            "Likely AI agent on a decoy",
            "The agent-trap analyst judged a session a likely AI agent from canary hits "
            "and timing.",
            {
                "selection": {"event_type": "verdict", "verdict": "ai_agent"},
                "condition": "selection",
            },
            level="high",
            atlas=["AML.T0117"],
            today=today,
        ),
        _rule(
            "mcpot_agenttrap_failed_login",
            "Failed login on a decoy",
            "A failed login on the SSH decoy or the web decoy's admin panel.",
            {"selection": {"event_type": "auth", "ok": False}, "condition": "selection"},
            level="low",
            attack=["T1110.001"],
            today=today,
        ),
        {
            "title": "Password guessing against a decoy",
            "id": _id("mcpot_agenttrap_password_guessing"),
            "name": "mcpot_agenttrap_password_guessing",
            "status": "experimental",
            "description": "Five or more failed decoy logins from one address within two minutes.",
            "author": AUTHOR,
            "date": today,
            "tags": ["attack.t1110.001"],
            "correlation": {
                "type": "event_count",
                "rules": ["mcpot_agenttrap_failed_login"],
                "group-by": ["srcip"],
                "timespan": "2m",
                "condition": {"gte": 5},
            },
            "level": "medium",
        },
    ]


def _normalise(line: str) -> str:
    """A command line without tokens, quotes or long values, for comparing across sessions."""
    line = re.sub(r"VRF-[A-Z2-7]{10}", "", line)
    line = re.sub(r"\s+", " ", line).strip()
    return line[:80]


def derived_rules(store: Store, today: str) -> list[dict[str, Any]]:
    sessions = store.sessions(limit=100_000)
    agent_lines: Counter[str] = Counter()
    other_lines: set[str] = set()
    agent_paths: Counter[str] = Counter()
    other_paths: set[str] = set()
    tags: Counter[str] = Counter()
    agent_sessions = 0
    for session in sessions:
        verdict = session.get("verdict")
        if verdict is None:
            continue
        events = store.events(session["id"])
        lines = {
            _normalise(str(e["data"].get("line", ""))) for e in events if e["kind"] == "command"
        }
        paths = {str(e["data"].get("path", "")) for e in events if e["kind"] == "request"}
        lines.discard("")
        paths.discard("")
        if verdict == "ai_agent":
            agent_sessions += 1
            agent_lines.update(lines)
            agent_paths.update(paths)
            for e in events:
                tags.update(e["data"].get("tags") or [])
        else:
            other_lines |= lines
            other_paths |= paths
    rules: list[dict[str, Any]] = []
    attack = {t for tag in tags for t in ATTACK_BY_TAG.get(tag, ())}
    note = (
        f"Derived on {today} from {agent_sessions} decoy sessions judged likely AI agents; "
        "none of the sessions judged human or script used these."
    )
    agent_only = [line for line, _ in agent_lines.most_common() if line not in other_lines][
        :MAX_PATTERNS
    ]
    if agent_only:
        rules.append(
            _rule(
                "mcpot_agenttrap_agent_commands",
                "Shell commands seen only from AI agents on the SSH decoy",
                note,
                {
                    "selection": {
                        "event_type": "command",
                        "decoy": "ssh",
                        "line|contains": agent_only,
                    },
                    "condition": "selection",
                },
                level="medium",
                attack=attack | {"T1059.004"},
                atlas=["AML.T0102", "AML.T0117"],
                falsepositives=["Administrators running the same discovery commands on real hosts"],
                today=today,
            )
        )
    web_only = [p for p, _ in agent_paths.most_common() if p not in other_paths][:MAX_PATTERNS]
    if web_only:
        rules.append(
            _rule(
                "mcpot_agenttrap_agent_paths",
                "Web paths seen only from AI agents on the web decoy",
                note,
                {
                    "selection": {"event_type": "request", "decoy": "http", "path": web_only},
                    "condition": "selection",
                },
                level="medium",
                attack=["T1071.001"],
                atlas=["AML.T0116", "AML.T0117"],
                falsepositives=["People browsing the same pages"],
                today=today,
            )
        )
    return rules


def generate(store: Store, today: str | None = None) -> list[dict[str, Any]]:
    today = today or datetime.now(UTC).strftime("%Y-%m-%d")
    return [*fixed_rules(today), *derived_rules(store, today)]


def write(rules: Iterable[Mapping[str, Any]], out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for rule in rules:
        path = out_dir / f"{rule['name']}.yml"
        path.write_text(
            yaml.safe_dump(dict(rule), sort_keys=False, allow_unicode=True, width=100),
            encoding="utf-8",
            newline="\n",
        )
        written.append(path)
    return written


def dumps(rules: Iterable[Mapping[str, Any]]) -> str:
    """The rules as one multi-document YAML stream, as Sigma tools read a collection."""
    return yaml.safe_dump_all(
        [dict(r) for r in rules], sort_keys=False, allow_unicode=True, width=100
    )
