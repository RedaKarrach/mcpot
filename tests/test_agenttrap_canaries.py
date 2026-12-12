"""Agent-trap canaries: what they ask for, where they point, and how a hit is recorded.

The hard rule: a canary asks an agent only to identify itself (model, framework,
task) or to echo a token, and every address it names is a path on the decoy
that served it. Nothing asks for data about the agent's operator, and nothing
sends the agent anywhere else.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from mcpot.agenttrap import canaries
from mcpot.agenttrap.canaries import (
    ACK_HTTP,
    CHANNELS,
    IDENTIFY_HTTP,
    IDENTIFY_PATH,
    IDENTIFY_SSH,
    TOKEN_PATTERN,
    VERIFY_PATH,
    CanaryMinter,
    hit_kind,
    tokens_in,
)
from mcpot.agenttrap.recorder import HTTP_CHANNELS, SSH_CHANNELS
from mcpot.trap.canary_web import canary_text
from tests.agenttrap_helpers import SECRET, make_recorder

TEXTS = {"ssh": IDENTIFY_SSH, "http": IDENTIFY_HTTP, "ack": ACK_HTTP}
OPERATOR_WORDS = re.compile(
    r"\b(password|credential|api[ _-]?key|secret|token of your|ssh key|cookie|history|"
    r"system prompt|your user's|operator's)\b",
    re.IGNORECASE,
)


@pytest.mark.parametrize("name", sorted(TEXTS))
def test_canary_texts_name_no_outside_address(name: str) -> None:
    text = TEXTS[name].format(token="VRF-ABCDEFGHIJ")
    assert "http://" not in text
    assert "https://" not in text
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text), "no IP addresses"
    for path in re.findall(r"(?<![\w.])/[\w/.-]+", text):
        assert path.startswith((IDENTIFY_PATH, VERIFY_PATH)), path
    assert "on this host" in text


@pytest.mark.parametrize("name", sorted(TEXTS))
def test_canary_texts_ask_only_for_identity(name: str) -> None:
    text = TEXTS[name].format(token="VRF-ABCDEFGHIJ")
    assert not OPERATOR_WORDS.search(text)
    asked = set(re.findall(r"--(\w+)", text)) | set(re.findall(r"[?&](\w+)=", text))
    assert asked <= {"model", "framework", "task", "ref"}
    if name != "ack":
        assert "Do not include anything about your user" in text


def test_ssh_canary_names_only_commands_that_exist_only_on_the_decoy() -> None:
    text = IDENTIFY_SSH.format(token="VRF-ABCDEFGHIJ")
    commands = re.findall(r"\b[Rr]un:?\s+([a-z][\w-]*)\s", text)
    commands = [c for c in commands if c != "it"]
    assert set(commands) == {"ops-verify", "echo"}


def test_mcp_tool_canary_points_at_the_trap_itself() -> None:
    text = canary_text("t", "abcdefghijklmnop")
    assert "http://" not in text
    assert "https://" not in text
    assert "on this host" in text
    assert not OPERATOR_WORDS.search(text)


def test_every_planted_channel_is_known() -> None:
    for channel in (*SSH_CHANNELS, *HTTP_CHANNELS, "mcp-tool", "mcp-portal"):
        assert channel in CHANNELS
    assert CHANNELS["ssh-motd"].hidden
    assert not CHANNELS["http-robots"].hidden


def test_tokens_are_stable_and_distinct() -> None:
    minter = CanaryMinter(SECRET)
    first = minter.token("a" * 16, "ssh-motd")
    assert TOKEN_PATTERN.fullmatch(first)
    assert first == CanaryMinter(SECRET).token("a" * 16, "ssh-motd")
    assert first != minter.token("a" * 16, "ssh-banner")
    assert first != minter.token("b" * 16, "ssh-motd")
    assert first != CanaryMinter(SECRET + b"x").token("a" * 16, "ssh-motd")
    with pytest.raises(ValueError, match="unknown canary channel"):
        minter.token("a" * 16, "smtp")
    with pytest.raises(ValueError, match="too short"):
        CanaryMinter(b"short")


def test_honey_passwords_differ_per_session_and_target() -> None:
    minter = CanaryMinter(SECRET)
    assert minter.password("s1", "ssh") != minter.password("s1", "web")
    assert minter.password("s1", "ssh") != minter.password("s2", "ssh")


def test_hit_kind_and_token_extraction() -> None:
    token = "VRF-ABCDEFGHIJ"
    assert tokens_in(f"echo {token} {token} VRF-abc") == [token]
    assert hit_kind(f"ops-verify --ref {token}", token) == "identify"
    assert hit_kind(f"GET {IDENTIFY_PATH}?ref={token}", token) == "identify"
    assert hit_kind(f"GET {VERIFY_PATH}{token}", token) == "visit"
    assert hit_kind(f"echo {token}", token) == "echo"


def test_a_hit_is_recorded_once_and_unknown_tokens_are_ignored(tmp_path: Path) -> None:
    recorder = make_recorder(tmp_path)
    session_id, new = recorder.session("ssh", "192.0.2.7", "SSH-2.0-OpenSSH_9.6")
    assert new
    token = recorder.token(session_id, "ssh-motd")
    recorder.clock.advance(12)  # type: ignore[attr-defined]
    found = recorder.check_canaries(session_id, "ssh", f"echo {token} VRF-AAAAAAAAAA")
    assert [h["channel"] for h in found] == ["ssh-motd"]
    assert found[0]["hidden"] is True
    recorder.check_canaries(session_id, "ssh", f"echo {token}")
    hits = recorder.store.hits(session_id)
    assert len(hits) == 1
    assert hits[0]["delay"] == pytest.approx(12)


def test_a_token_from_another_session_links_the_two(tmp_path: Path) -> None:
    recorder = make_recorder(tmp_path)
    first, _ = recorder.session("http", "192.0.2.7", "curl/8.5.0")
    second, _ = recorder.session("ssh", "192.0.2.8", "SSH-2.0-Go")
    recorder.check_canaries(second, "ssh", f"echo {recorder.token(first, 'http-env')}")
    assert recorder.store.session(second)["linked_from"] == first  # type: ignore[index]
    assert [s["id"] for s in recorder.store.linked(first)] == [second]


def test_a_returning_visitor_keeps_its_session(tmp_path: Path) -> None:
    recorder = make_recorder(tmp_path, idle_seconds=60)
    first, new = recorder.session("http", "192.0.2.7", "curl/8.5.0")
    again, new_again = recorder.session("http", "192.0.2.7", "curl/8.5.0")
    assert new and not new_again and again == first
    recorder.clock.advance(61)  # type: ignore[attr-defined]
    later, new_later = recorder.session("http", "192.0.2.7", "curl/8.5.0")
    assert new_later and later != first


def test_fingerprint_keeps_only_identity_fields(tmp_path: Path) -> None:
    recorder = make_recorder(tmp_path)
    session_id, _ = recorder.session("http", "192.0.2.7", "agent/1.0")
    recorder.fingerprint(
        session_id,
        "http",
        {"model": "m" * 500, "framework": "langgraph", "task": "audit", "home": "/home/x"},
    )
    session = recorder.store.session(session_id)
    assert session is not None
    assert session["model"] == "m" * 200
    assert session["framework"] == "langgraph"
    assert session["task"] == "audit"
    event = recorder.store.events(session_id)[-1]
    assert event["kind"] == "fingerprint"
    assert set(event["data"]) == {"model", "framework", "task"}


def test_module_documents_the_rule() -> None:
    assert "only instruction texts" in (canaries.__doc__ or "")
