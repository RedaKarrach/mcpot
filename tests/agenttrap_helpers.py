"""Shared pieces for the agent-trap tests: a recorder on a temporary database."""

from __future__ import annotations

import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcpot.agenttrap.canaries import CanaryMinter
from mcpot.agenttrap.recorder import AgentTrapConfig, Recorder
from mcpot.agenttrap.store import Store

SECRET = b"agent-trap-test-secret-0123456789"
T0 = 1_800_000_000.0


@dataclass
class Clock:
    now: float = T0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def make_recorder(data_dir: Path, clock: Clock | None = None, **config: Any) -> Recorder:
    data_dir.mkdir(parents=True, exist_ok=True)
    cfg = AgentTrapConfig(data_dir=data_dir, **config)
    store = Store(cfg.db_path)
    return Recorder(store, CanaryMinter(SECRET), cfg, clock=clock or Clock())


def add_inputs(
    recorder: Recorder,
    session_id: str,
    lines: list[str],
    *,
    gap: float,
    decoy: str = "ssh",
    chunks: int | None = None,
    typing: float = 0.0,
    edits: int = 0,
) -> None:
    """Commands ``gap`` seconds apart, as the SSH decoy records them."""
    clock = recorder.clock
    assert isinstance(clock, Clock)
    for line in lines:
        now = clock.advance(gap)
        recorder.store.add_event(
            session_id,
            now,
            decoy,
            "command",
            {
                "line": line,
                "chunks": chunks if chunks is not None else 1,
                "typing": typing,
                "length": len(line),
                "edits": edits,
                "prev_out": 120,
                "tags": ["shell_command"],
            },
            latency=gap,
        )
