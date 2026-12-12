"""docs/agent-trap.md quotes tables from the code; these tests keep them in step."""

from __future__ import annotations

import re
from pathlib import Path

from mcpot.agenttrap import verdict
from mcpot.agenttrap.canaries import CHANNELS

DOC = (Path(__file__).parents[1] / "docs" / "agent-trap.md").read_text("utf-8")


def test_signals_table_matches_the_code() -> None:
    rows = re.findall(r"^\| `(\w+)` \| ([\w ]+?) \| ([0-9.]+) \|", DOC, re.M)
    documented = {name: (label, float(weight)) for name, label, weight in rows}
    names = {"AI agent": "ai_agent", "Script": "script", "Human": "human"}
    actual = {name: (spec.label, spec.weight) for name, spec in verdict.SIGNALS.items()}
    assert {k: (names[v[0]], v[1]) for k, v in documented.items()} == actual


def test_canary_channel_table_matches_the_code() -> None:
    rows = re.findall(r"^\| `([a-z]+-[a-z]+)` \| (SSH|web|MCP) \| (yes|no) \|", DOC, re.M)
    decoys = {"SSH": "ssh", "web": "http", "MCP": "mcp"}
    documented = {key: (decoys[decoy], hidden == "yes") for key, decoy, hidden in rows}
    assert documented == {key: (c.decoy, c.hidden) for key, c in CHANNELS.items()}
