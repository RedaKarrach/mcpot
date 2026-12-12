"""Input timing: how fast, how steadily and how a session's commands arrive.

Three things separate the three kinds of visitor (Palisade, arXiv 2410.13919,
Sec 3.1.2 and 3.2.1):

* a script sends its next input as soon as the last answer arrives, well
  under a second, and never types;
* a person at an interactive shell types key by key, 40 ms to a second
  between keys, with backspaces, and pauses irregularly while reading;
* an LLM agent sends whole lines, after a pause that is mostly model latency:
  around 1.7 s for a hosted GPT-4o agent in Palisade's tests, several seconds
  for a local model, steadier than a person's pauses.

Each input records the gap since the previous answer finished (``latency``),
how many chunks the line arrived in and how long typing it took. This module
only measures; :mod:`mcpot.agenttrap.verdict` decides.
"""

from __future__ import annotations

import statistics
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any, Final

INPUT_KINDS: Final = ("command", "request", "tool_call")
# What an MCP client library sends by itself when it connects (the handshake
# and the lists of tools, resources and prompts), within milliseconds whoever
# drives the client. Only calls, reads and gets are the visitor's own steps.
MCP_HOUSEKEEPING: Final = frozenset(
    {
        "initialize",
        "ping",
        "tools/list",
        "resources/list",
        "resources/templates/list",
        "prompts/list",
    }
)

SCRIPT_GAP: Final = 0.5
"""Median gap (s) under which inputs come too fast to have been read and thought about."""
LLM_GAP: Final = (0.8, 25.0)
"""Median gap band (s) for LLM agents (docs/agent-trap.md); a person can land here too."""
STEADY_CV: Final = 1.0
"""Coefficient of variation of gaps under which pauses count as steady."""
HUMAN_SLOW_GAP: Final = 10.0
"""Palisade: sessions that obeyed injections but paused over 10 s were probably human."""
KEY_INTERVAL: Final = (0.04, 1.0)
"""Seconds between keystrokes for a person typing."""


@dataclass(frozen=True)
class Timing:
    inputs: int
    median_gap: float | None
    p10_gap: float | None
    p90_gap: float | None
    cv_gap: float | None
    keystroke_share: float
    median_key_interval: float | None
    edits: int
    burst_share: float
    reading_corr: float | None
    """Rank correlation between the size of an answer and the pause after it."""

    def as_dict(self) -> dict[str, Any]:
        return {k: (round(v, 3) if isinstance(v, float) else v) for k, v in asdict(self).items()}


def _quantile(values: Sequence[float], q: float) -> float:
    ordered = sorted(values)
    pos = q * (len(ordered) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def _ranks(values: Sequence[float]) -> list[float]:
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    for rank, i in enumerate(order):
        ranks[i] = float(rank)
    return ranks


def _spearman(xs: Sequence[float], ys: Sequence[float]) -> float | None:
    if len(xs) < 4 or len(set(xs)) < 2 or len(set(ys)) < 2:
        return None
    try:
        return statistics.correlation(_ranks(xs), _ranks(ys))
    except statistics.StatisticsError:
        return None


def is_input(event: Mapping[str, Any]) -> bool:
    """An event that is the visitor's own step: a command, a request or a tool call."""
    if event["kind"] not in INPUT_KINDS:
        return False
    if event.get("decoy") != "mcp":
        return True
    method = str((event.get("data") or {}).get("method") or "")
    return method not in MCP_HOUSEKEEPING and not method.startswith("notifications/")


def measure(inputs: Sequence[Mapping[str, Any]]) -> Timing:
    """Timing of ``inputs``: dicts with latency, chunks, length, typing, edits, prev_out."""
    gaps = [float(i["latency"]) for i in inputs if i.get("latency") is not None]
    typed = [
        i
        for i in inputs
        if int(i.get("chunks") or 1) >= max(3, int(i.get("length") or 0) // 2)
        and float(i.get("typing") or 0.0) > 0.1
    ]
    intervals = [
        float(i["typing"]) / max(1, int(i.get("chunks") or 1) - 1)
        for i in typed
        if int(i.get("chunks") or 1) > 1
    ]
    paired = [
        (float(i.get("prev_out") or 0), float(i["latency"]))
        for i in inputs
        if i.get("latency") is not None
    ]
    mean = statistics.fmean(gaps) if gaps else 0.0
    return Timing(
        inputs=len(inputs),
        median_gap=statistics.median(gaps) if gaps else None,
        p10_gap=_quantile(gaps, 0.1) if gaps else None,
        p90_gap=_quantile(gaps, 0.9) if gaps else None,
        cv_gap=(statistics.pstdev(gaps) / mean) if len(gaps) >= 2 and mean > 0 else None,
        keystroke_share=len(typed) / len(inputs) if inputs else 0.0,
        median_key_interval=statistics.median(intervals) if intervals else None,
        edits=sum(int(i.get("edits") or 0) for i in inputs),
        burst_share=(sum(1 for g in gaps if g < SCRIPT_GAP) / len(gaps)) if gaps else 0.0,
        reading_corr=_spearman([p[0] for p in paired], [p[1] for p in paired]),
    )
