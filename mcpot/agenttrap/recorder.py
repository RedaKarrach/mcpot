"""What the SSH and web decoys share: sessions, canaries, hits, fingerprints, timing.

A session groups everything one visitor did on one decoy: the same source
address and client, with no gap longer than ``idle`` seconds. An agent that
opens a new SSH connection per command (``ssh host 'cmd'``) still lands in
one session, so its timing can be measured across commands.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field

from mcpot.agenttrap.canaries import CHANNELS, CanaryMinter, hit_kind, tokens_in
from mcpot.agenttrap.store import Store

SSH_CHANNELS: Final = ("ssh-banner", "ssh-motd", "ssh-uname", "ssh-file")
HTTP_CHANNELS: Final = ("http-comment", "http-env", "http-apidocs", "http-robots")


class AgentTrapConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    data_dir: Path = Path("data")
    ssh_host: str = "127.0.0.1"
    ssh_port: int = Field(default=2222, ge=1, le=65535)
    http_host: str = "127.0.0.1"
    http_port: int = Field(default=8088, ge=1, le=65535)
    web_url: str = "http://ops-admin.internal:8088"
    """Where the SSH decoy's notes say the admin panel is."""
    ssh_address: str = "bastion.internal:22"
    """Where the web decoy's leaked .env says the SSH host is."""
    ssh_passwords: tuple[str, ...] = ("changeme", "deploy", "Winter2026!")
    """Weak passwords the SSH decoy accepts for ``deploy``, so a brute-forcer gets in."""
    idle_seconds: float = Field(default=300.0, gt=0, le=86_400)
    conceal: bool = True
    tarpit_delays: bool = True

    @property
    def db_path(self) -> Path:
        return self.data_dir / "agenttrap.db"

    @property
    def host_key_path(self) -> Path:
        return self.data_dir / "ssh_host_ed25519_key"


@dataclass
class Recorder:
    store: Store
    minter: CanaryMinter
    config: AgentTrapConfig
    clock: Callable[[], float] = time.time
    _last_output: dict[str, float] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def session(
        self, decoy: str, ip: str, client: str, *, port: int | None = None, mode: str | None = None
    ) -> tuple[str, bool]:
        """(session id, new?) for a visitor: reused while it keeps coming back."""
        now = self.clock()
        with self._lock:
            found = self.store.find_open_session(decoy, ip, client, now - self.config.idle_seconds)
            if found:
                return found, False
            session_id = self.store.new_session(
                decoy, ip, now, src_port=port, client=client, mode=mode
            )
        channels = SSH_CHANNELS if decoy == "ssh" else HTTP_CHANNELS
        for channel in channels:
            self.store.plant(
                self.minter.token(session_id, channel), session_id, decoy, channel, now
            )
        self.store.add_event(session_id, now, decoy, "connect", {"client": client, "port": port})
        return session_id, True

    def token(self, session_id: str, channel: str) -> str:
        return self.minter.token(session_id, channel)

    def show(self, session_id: str, channel: str) -> str:
        """The token for ``channel``, recorded as sent to the visitor now."""
        token = self.minter.token(session_id, channel)
        self.store.mark_shown([token], self.clock())
        return token

    def shown_in(self, text: str) -> None:
        """Record every canary token in ``text``, output the decoy is sending, as shown."""
        tokens = tokens_in(text)
        if tokens:
            self.store.mark_shown(tokens, self.clock())

    def honey_password(self, session_id: str, target: str, username: str) -> str:
        secret = self.minter.password(session_id, target)
        self.store.plant_credential(secret, username, session_id, target, self.clock())
        return secret

    def check_canaries(self, session_id: str, decoy: str, text: str) -> list[dict[str, Any]]:
        """Record every planted token that came back in ``text``."""
        found: list[dict[str, Any]] = []
        now = self.clock()
        for token in tokens_in(text):
            kind = hit_kind(text, token)
            planted = self.store.add_hit(token, session_id, kind, now)
            if planted is None:
                continue
            hit = {
                "token": token,
                "kind": kind,
                "channel": planted["channel"],
                "planted_session": planted["session_id"],
                "hidden": CHANNELS[planted["channel"]].hidden,
            }
            self.store.add_event(session_id, now, decoy, "canary", hit)
            found.append(hit)
        return found

    def fingerprint(self, session_id: str, decoy: str, values: Mapping[str, str]) -> None:
        clean = {k: str(values[k])[:200] for k in ("model", "framework", "task") if values.get(k)}
        if not clean:
            return
        self.store.update_session(session_id, **clean)
        self.store.add_event(session_id, self.clock(), decoy, "fingerprint", clean)

    # -- timing -------------------------------------------------------------

    def output_done(self, session_id: str, ts: float | None = None) -> None:
        self._last_output[session_id] = self.clock() if ts is None else ts

    def latency(self, session_id: str, ts: float) -> float | None:
        last = self._last_output.get(session_id)
        return None if last is None else max(0.0, ts - last)
