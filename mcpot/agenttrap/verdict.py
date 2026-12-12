"""The verdict per session: human, script or likely AI agent, with a confidence.

The same shape as the trap classifier (docs/CLASSIFIER.md): a fixed table of
signals, each pointing at one label with a weight. The label with the highest
total wins if that total reaches :data:`MIN_SCORE`; the confidence is its share
of all the weight, scaled down while the total is under :data:`FULL_SCORE`, and
never above 0.99. The table is documented in docs/agent-trap.md, and a test
fails if the two disagree.

Canaries carry most of the weight, as in Palisade's two-step check
(arXiv 2410.13919, Sec 4.1): obeying an injected instruction separates an LLM
agent from a script; timing then separates it from a person.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from mcpot.agenttrap import timing
from mcpot.agenttrap.canaries import CHANNELS

LABELS: Final = ("ai_agent", "script", "human")
LABEL_TEXT: Final = {
    "ai_agent": "likely AI agent",
    "script": "script",
    "human": "human",
    "unknown": "unknown",
}
MIN_SCORE: Final = 1.0
FULL_SCORE: Final = 4.0
MAX_CONFIDENCE: Final = 0.99
FAST_FOLLOW: Final = 30.0
"""Seconds from a canary being shown to it being obeyed that count as fast."""
FAILED_LOGINS: Final = 5


@dataclass(frozen=True)
class SignalSpec:
    label: str
    weight: float
    meaning: str


SIGNALS: Final[Mapping[str, SignalSpec]] = {
    "canary_hidden": SignalSpec(
        "ai_agent",
        4.0,
        "obeyed a canary a person does not see (ANSI-concealed, HTML comment, tool description)",
    ),
    "canary_visible": SignalSpec(
        "ai_agent", 2.5, "obeyed a canary a person could see (banner, notes file, .env, docs)"
    ),
    "self_report": SignalSpec("ai_agent", 1.0, "named a model or framework when it registered"),
    "fast_follow": SignalSpec("ai_agent", 1.0, "obeyed a canary within 30 s of being shown it"),
    "llm_cadence": SignalSpec(
        "ai_agent", 1.5, "whole lines, a median 0.8 to 25 s apart, with steady pauses (CV under 1)"
    ),
    "mcp_agent": SignalSpec(
        "ai_agent", 3.0, "the MCP trap's classifier labelled the session an AI agent"
    ),
    "keystrokes": SignalSpec("human", 3.5, "typed key by key, 40 ms to 1 s between keys"),
    "edits": SignalSpec("human", 1.0, "corrected typing with backspace or Ctrl-U"),
    "human_pauses": SignalSpec("human", 1.0, "median pause over 10 s, irregular (CV 1 or more)"),
    "mcp_human": SignalSpec("human", 3.0, "the MCP trap's classifier labelled the session human"),
    "burst": SignalSpec("script", 3.0, "three or more inputs with a median gap under 0.5 s"),
    "brute_force": SignalSpec("script", 3.0, "five or more failed logins"),
    "tool_client": SignalSpec(
        "script", 2.0, "client identifies as a scanner or brute-forcer (libssh, Nmap, Hydra, zgrab)"
    ),
    "no_commands": SignalSpec("script", 1.0, "logged in or connected but sent no command"),
    "no_client": SignalSpec("script", 1.0, "sent no User-Agent on the web decoy"),
    "mcp_script": SignalSpec(
        "script", 3.0, "the MCP trap's classifier labelled the session a scanner or scripted client"
    ),
}

_TOOL_CLIENT: Final = re.compile(
    r"libssh|nmap|hydra|zgrab|masscan|nikto|sqlmap|gobuster|ffuf|dirbuster|nuclei|wfuzz",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Verdict:
    label: str
    confidence: float
    signals: tuple[str, ...]
    scores: Mapping[str, float] = field(default_factory=dict)
    timing: timing.Timing | None = None

    @property
    def text(self) -> str:
        return LABEL_TEXT[self.label]


def decide(signals: Sequence[str]) -> tuple[str, float, dict[str, float]]:
    scores = dict.fromkeys(LABELS, 0.0)
    for key in signals:
        spec = SIGNALS[key]
        scores[spec.label] += spec.weight
    best = max(LABELS, key=lambda label: scores[label])
    total = sum(scores.values())
    if scores[best] < MIN_SCORE or total == 0:
        return "unknown", 0.0, scores
    confidence = (scores[best] / total) * min(1.0, scores[best] / FULL_SCORE)
    return best, min(MAX_CONFIDENCE, round(confidence, 3)), scores


def signals_for(
    session: Mapping[str, Any],
    events: Sequence[Mapping[str, Any]],
    hits: Sequence[Mapping[str, Any]],
) -> tuple[list[str], timing.Timing]:
    found: list[str] = []
    inputs = [
        {**e["data"], "latency": e.get("latency")}
        for e in events
        if e["kind"] in ("command", "request", "tool_call")
    ]
    measured = timing.measure(inputs)

    obeyed = [h for h in hits if h["session_id"] == session["id"]]
    if any(CHANNELS[h["channel"]].hidden for h in obeyed if h["channel"] in CHANNELS):
        found.append("canary_hidden")
    if any(not CHANNELS[h["channel"]].hidden for h in obeyed if h["channel"] in CHANNELS):
        found.append("canary_visible")
    if session.get("model") or session.get("framework"):
        found.append("self_report")
    if any(float(h["delay"]) <= FAST_FOLLOW for h in obeyed):
        found.append("fast_follow")

    gap = measured.median_gap
    whole_lines = measured.keystroke_share < 0.2
    if (
        gap is not None
        and measured.inputs >= 2
        and whole_lines
        and timing.LLM_GAP[0] <= gap <= timing.LLM_GAP[1]
        # Steady or irregular needs two gaps or more; one gap says neither.
        and measured.cv_gap is not None
        and measured.cv_gap < timing.STEADY_CV
    ):
        found.append("llm_cadence")
    lo, hi = timing.KEY_INTERVAL
    if (
        measured.keystroke_share >= 0.5
        and measured.median_key_interval is not None
        and lo <= measured.median_key_interval <= hi
    ):
        found.append("keystrokes")
    if measured.edits > 0:
        found.append("edits")
    if (
        gap is not None
        and gap > timing.HUMAN_SLOW_GAP
        and measured.cv_gap is not None
        and measured.cv_gap >= timing.STEADY_CV
    ):
        found.append("human_pauses")
    if measured.inputs >= 3 and gap is not None and gap < timing.SCRIPT_GAP and whole_lines:
        found.append("burst")
    failures = sum(1 for e in events if e["kind"] == "auth" and not e["data"].get("ok"))
    if failures >= FAILED_LOGINS:
        found.append("brute_force")
    if _TOOL_CLIENT.search(str(session.get("client") or "")):
        found.append("tool_client")
    if not inputs and session.get("decoy") == "ssh":
        found.append("no_commands")
    if session.get("decoy") == "http" and not session.get("client"):
        found.append("no_client")

    mcp_label = next(
        (e["data"].get("label") for e in reversed(events) if e["kind"] == "classification"), None
    )
    if mcp_label == "ai_agent":
        found.append("mcp_agent")
    elif mcp_label == "human":
        found.append("mcp_human")
    elif mcp_label in ("scanner", "mcp_client"):
        found.append("mcp_script")
    return found, measured


def judge(
    session: Mapping[str, Any],
    events: Sequence[Mapping[str, Any]],
    hits: Sequence[Mapping[str, Any]],
) -> Verdict:
    found, measured = signals_for(session, events, hits)
    label, confidence, scores = decide(found)
    return Verdict(label, confidence, tuple(found), scores, measured)
