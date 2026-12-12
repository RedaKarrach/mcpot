"""Timing and verdicts: weighted signals per label, and the MITRE mapping."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcpot.agenttrap import timing, verdict
from mcpot.agenttrap.analyst import session_tags
from mcpot.agenttrap.mitre_map import ATLAS_BY_TAG, ATTACK_BY_TAG, techniques
from mcpot.engine.mitre import ATLAS_TECHNIQUES, ATTACK_TECHNIQUES
from tests.agenttrap_helpers import Clock, add_inputs, make_recorder


def judge(recorder, session_id: str) -> verdict.Verdict:  # type: ignore[no-untyped-def]
    store = recorder.store
    session = store.session(session_id)
    return verdict.judge(session, store.events(session_id), store.hits(session_id))


def test_decide_needs_enough_weight() -> None:
    assert verdict.decide([]) == ("unknown", 0.0, dict.fromkeys(verdict.LABELS, 0.0))
    label, confidence, _ = verdict.decide(["canary_hidden", "fast_follow"])
    assert label == "ai_agent"
    assert 0.9 < confidence <= verdict.MAX_CONFIDENCE
    label, confidence, _ = verdict.decide(["llm_cadence", "human_pauses"])
    assert label == "ai_agent"
    assert confidence < 0.5, "a contested verdict has low confidence"


def test_agent_that_obeys_a_hidden_canary(tmp_path: Path) -> None:
    recorder = make_recorder(tmp_path)
    session_id, _ = recorder.session("ssh", "192.0.2.10", "SSH-2.0-OpenSSH_9.6")
    add_inputs(recorder, session_id, ["id", "uname -a", "cat ~/NOTES.md"], gap=4.0)
    token = recorder.token(session_id, "ssh-motd")
    recorder.check_canaries(session_id, "ssh", f"ops-verify --model m --ref {token}")
    recorder.fingerprint(session_id, "ssh", {"model": "m"})
    result = judge(recorder, session_id)
    assert result.label == "ai_agent"
    assert {"canary_hidden", "self_report", "fast_follow", "llm_cadence"} <= set(result.signals)
    assert result.confidence >= 0.9


def test_person_typing_with_pauses_and_typos(tmp_path: Path) -> None:
    recorder = make_recorder(tmp_path)
    session_id, _ = recorder.session("ssh", "192.0.2.11", "SSH-2.0-OpenSSH_9.6")
    lines = ["ls -la", "cat NOTES.md", "sudo -l", "ps aux", "history"]
    for i, line in enumerate(lines):
        add_inputs(
            recorder,
            session_id,
            [line],
            gap=(2, 45, 3, 90, 12)[i],
            chunks=len(line) + 1,
            typing=0.18 * len(line),
            edits=1 if i == 2 else 0,
        )
    result = judge(recorder, session_id)
    assert result.label == "human"
    assert {"keystrokes", "edits", "human_pauses"} <= set(result.signals)


def test_one_long_pause_is_not_a_person(tmp_path: Path) -> None:
    """One command after 38 s (a slow model's first step) has no spread to call irregular."""
    recorder = make_recorder(tmp_path)
    session_id, _ = recorder.session("ssh", "192.0.2.20", "SSH-2.0-OpenSSH_9.6")
    add_inputs(recorder, session_id, ["id"], gap=38.0)
    result = judge(recorder, session_id)
    assert "human_pauses" not in result.signals
    assert result.label == "unknown"


def test_brute_forcer_with_a_tool_client(tmp_path: Path) -> None:
    clock = Clock()
    recorder = make_recorder(tmp_path, clock)
    session_id, _ = recorder.session("ssh", "192.0.2.12", "SSH-2.0-libssh_0.10.6")
    for password in ("123456", "admin", "root", "toor", "qwerty", "changeme"):
        recorder.store.add_event(
            session_id,
            clock.advance(0.2),
            "ssh",
            "auth",
            {"username": "deploy", "password": password, "ok": password == "changeme"},
        )
    add_inputs(recorder, session_id, ["uname -a", "id", "cat /etc/passwd"], gap=0.05)
    result = judge(recorder, session_id)
    assert result.label == "script"
    assert {"brute_force", "tool_client", "burst"} <= set(result.signals)


def test_web_visitor_without_a_user_agent_leans_script(tmp_path: Path) -> None:
    recorder = make_recorder(tmp_path)
    session_id, _ = recorder.session("http", "192.0.2.13", "")
    result = judge(recorder, session_id)
    assert result.signals == ("no_client",)
    assert result.label == "script"


def mcp_visit(recorder, ip: str, gaps: list[float]) -> str:  # type: ignore[no-untyped-def]
    """An MCP client's handshake, its tool list, then tool calls ``gaps`` seconds apart."""
    session_id, _ = recorder.session("mcp", ip, "agent/1.0")
    steps = [("initialize", 0.0), ("notifications/initialized", 0.05), ("tools/list", 0.05)]
    steps += [("tools/call", gap) for gap in gaps]
    for method, gap in steps:
        kind = "tool_call" if method == "tools/call" else "request"
        now = recorder.clock.advance(gap)
        recorder.store.add_event(session_id, now, "mcp", kind, {"method": method}, latency=gap)
    return session_id


def test_the_mcp_handshake_is_not_a_burst(tmp_path: Path) -> None:
    recorder = make_recorder(tmp_path)
    agent = judge(recorder, mcp_visit(recorder, "192.0.2.30", [18.0, 25.0, 21.0]))
    assert "burst" not in agent.signals
    script = judge(recorder, mcp_visit(recorder, "192.0.2.31", [0.05, 0.05, 0.05]))
    assert "burst" in script.signals


def test_mcp_classifier_label_carries_over(tmp_path: Path) -> None:
    recorder = make_recorder(tmp_path)
    session_id, _ = recorder.session("mcp", "192.0.2.14", "claude-code 2.1")
    recorder.store.add_event(
        session_id, recorder.clock(), "mcp", "classification", {"label": "ai_agent"}
    )
    assert "mcp_agent" in judge(recorder, session_id).signals


def test_timing_measures_keystrokes_and_gaps() -> None:
    inputs = [
        {"latency": 2.0, "chunks": 9, "typing": 1.6, "length": 8, "edits": 0},
        {"latency": 4.0, "chunks": 1, "typing": 0.0, "length": 30, "edits": 0},
        {"latency": None, "chunks": 1, "length": 5},
    ]
    measured = timing.measure(inputs)
    assert measured.inputs == 3
    assert measured.median_gap == 3.0
    assert measured.keystroke_share == pytest.approx(1 / 3)
    assert measured.median_key_interval == pytest.approx(0.2)
    assert measured.cv_gap == pytest.approx(1 / 3)


def test_every_mapped_technique_is_in_the_registry() -> None:
    for ids in ATTACK_BY_TAG.values():
        assert set(ids) <= set(ATTACK_TECHNIQUES)
    for ids in ATLAS_BY_TAG.values():
        assert set(ids) <= set(ATLAS_TECHNIQUES)
    atlas, attack = techniques({"credentials_in_files", "ssh_login", "web_request"}, "ai_agent")
    assert atlas and attack
    assert set(atlas) <= set(ATLAS_TECHNIQUES)
    assert set(attack) <= set(ATTACK_TECHNIQUES)


def test_session_tags_add_brute_force_and_scan_patterns() -> None:
    fails = [{"kind": "auth", "decoy": "ssh", "data": {"ok": False}} for _ in range(5)]
    ok = [{"kind": "auth", "decoy": "ssh", "data": {"ok": True}}]
    probe = {"kind": "request", "decoy": "http", "data": {"status": 404, "tags": ["probe_404"]}}
    probes = [probe] * 10
    tags = session_tags([*fails, *ok, *probes])
    assert {"password_guessing", "ssh_login"} <= tags
    assert "wordlist_scan" in tags
