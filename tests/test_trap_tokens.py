"""Honeytokens, the instance secret and the store's retention."""

from __future__ import annotations

import base64
import re
import sys
from pathlib import Path

import pytest

from mcpot.trap.config import SECRET_ENV, TrapConfig, load_secret
from mcpot.trap.honeytokens import ID_LENGTH, Minter, TokenBag
from mcpot.trap.store import EventDraft, Store
from tests.trap_helpers import MINTER, SECRET

# Prefixes of real credentials. A served token must never look like one.
REAL_PREFIXES = re.compile(r"\b(AKIA|ASIA|ghp_|gho_|github_pat_|sk-|xox[bp]-|AIza|glpat-)")


def test_ids_are_deterministic_per_session_and_kind() -> None:
    first = MINTER.token_id("a" * 16, "api_token:ci")
    assert first == MINTER.token_id("a" * 16, "api_token:ci")
    assert first != MINTER.token_id("b" * 16, "api_token:ci")
    assert first != MINTER.token_id("a" * 16, "api_token:deploy")
    assert len(first) == ID_LENGTH
    assert MINTER.is_token(first)


def test_checksum_rejects_altered_ids_and_other_secrets() -> None:
    token = MINTER.token_id("0123456789abcdef", "db_password:warehouse")
    altered = token[:5] + ("a" if token[5] != "a" else "b") + token[6:]
    assert not MINTER.is_token(altered)
    assert not Minter(b"another-secret-0123456789abcdef!").is_token(token)


def test_short_secret_is_refused() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        Minter(b"short")


def test_find_in_text_lowercases_and_deduplicates() -> None:
    token = MINTER.token_id("0123456789abcdef", "url:backup")
    text = f"Authorization: Bearer itk_{token.upper()}\nagain: {token}, noise: {'a' * 20}"
    assert MINTER.find(text) == [token]


def test_find_inside_an_openssh_private_key() -> None:
    bag = TokenBag(MINTER, "0123456789abcdef", "http://trap.test")
    private, public = bag.ssh_key("deploy")
    (token,) = bag.issued
    assert token not in private  # only present base64-encoded, in the key comment
    assert MINTER.find(private) == [token]
    assert public.startswith("ssh-ed25519 ")
    blob = "".join(private.splitlines()[1:-1])
    assert base64.b64decode(blob).startswith(b"openssh-key-v1\x00")


def test_served_values_carry_the_id_and_no_real_prefix() -> None:
    bag = TokenBag(MINTER, "0123456789abcdef", "https://portal.example.test")
    values = [
        bag.api_token("ci"),
        bag.db_password("warehouse"),
        bag.storage_key()[0],
        bag.url("backup.tar.gz"),
    ]
    assert values[0].startswith("itk_")
    assert values[2].startswith("stk_")
    assert values[3].startswith("https://portal.example.test/files/")
    for value in values:
        assert not REAL_PREFIXES.search(value), value
        assert len(MINTER.find(value)) == 1
    assert len(bag.issued) == 4


def test_canary_ref_round_trip_and_tamper() -> None:
    ref = MINTER.ref("0123456789abcdef")
    assert MINTER.session_for_ref(ref) == "0123456789abcdef"
    assert MINTER.session_for_ref(ref.upper()) == "0123456789abcdef"
    assert MINTER.session_for_ref("fedcba9876543210" + ref[16:]) is None
    assert MINTER.session_for_ref("not-a-ref") is None


# ---------------------------------------------------------------------------
# Instance secret


def test_secret_from_env_and_length_check(tmp_path: Path) -> None:
    config = TrapConfig(data_dir=tmp_path)
    assert load_secret(config, {SECRET_ENV: "x" * 40}) == b"x" * 40
    with pytest.raises(ValueError, match="at least 32"):
        load_secret(config, {SECRET_ENV: "short"})


def test_secret_file_is_created_once(tmp_path: Path) -> None:
    config = TrapConfig(data_dir=tmp_path / "data")
    assert load_secret(config, {}, create=False) is None
    created = load_secret(config, {})
    assert created is not None and len(created) == 64
    assert load_secret(config, {}) == created
    if sys.platform != "win32":
        assert (config.secret_path.stat().st_mode & 0o777) == 0o600


# ---------------------------------------------------------------------------
# Store retention


def _record(store: Store, ts: float, ip: str = "198.51.100.1", ua: str = "ua") -> str:
    draft = EventDraft(
        ts=ts,
        source_ip=ip,
        source_port=None,
        http_method="GET",
        path="/",
        query="",
        headers=[("user-agent", ua)],
        user_agent=ua,
    )
    draft.session_id = store.resolve_session(
        ip=ip, user_agent=ua, now=ts, idle_seconds=1800, persona="devops"
    )
    store.record(draft)
    return draft.session_id


def test_purge_drops_old_events_and_empty_sessions(tmp_path: Path) -> None:
    store = Store(tmp_path / "trap.db")
    old = _record(store, 1_000.0, ua="old")
    new = _record(store, 9_000.0, ua="new")
    result = store.purge(before=5_000.0)
    assert (result.events, result.sessions) == (1, 1)
    assert store.session(old) is None
    assert store.session(new) is not None


def test_trim_keeps_the_newest_events(tmp_path: Path) -> None:
    store = Store(tmp_path / "trap.db")
    for i in range(30):
        _record(store, 1_000.0 + i, ua=f"ua{i}")
    store.trim(max_events=10)
    remaining = store.events()
    assert 0 < len(remaining) <= 10
    assert remaining[-1]["user_agent"] == "ua29"


def test_wipe_empties_everything(tmp_path: Path) -> None:
    store = Store(tmp_path / "trap.db")
    _record(store, 1_000.0)
    store.wipe()
    assert set(store.counts().values()) == {0}
    assert "findings" in store.counts()


def test_readonly_store_cannot_write(tmp_path: Path) -> None:
    Store(tmp_path / "trap.db")
    readonly = Store(tmp_path / "trap.db", readonly=True)
    with pytest.raises(Exception, match="readonly"):
        _record(readonly, 1.0)


def test_secret_used_by_tests_is_long_enough() -> None:
    assert len(SECRET) >= 32
