"""Trap settings and the instance secret.

Every setting has a command-line option and an ``MCPOT_*`` environment
variable (see ``mcpot trap serve --help``). The instance secret keys the
honeytokens; it is read from ``MCPOT_TRAP_SECRET`` or from
``<data dir>/secret.key``, which is created on first start.
"""

from __future__ import annotations

import os
import re
import secrets
from collections.abc import Mapping
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

SECRET_ENV: Final = "MCPOT_TRAP_SECRET"  # noqa: S105 - the variable name, not a value
MIN_SECRET_LENGTH: Final = 32
_ORG_NAME = re.compile(r"[\w .,&'()-]{1,60}")


class TrapConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65535)
    data_dir: Path = Path("data")
    persona: str = "devops"
    public_url: str | None = None
    """Base URL that honeytoken URLs point to. Default: the request's Host header."""
    org_name: str = "Platform Engineering"
    """Team name shown on the fake developer portal."""
    retention_days: int = Field(default=30, ge=1, le=3650)
    max_body_bytes: int = Field(default=64 * 1024, ge=1024, le=8 * 1024 * 1024)
    rate_per_second: float = Field(default=5.0, gt=0, le=1000)
    burst: int = Field(default=60, ge=1, le=10_000)
    trusted_proxies: tuple[IPv4Network | IPv6Network, ...] = ()
    """Peers whose ``X-Forwarded-For`` header is believed (the reverse proxy)."""
    session_idle_minutes: int = Field(default=30, ge=1, le=24 * 60)
    max_events: int = Field(default=2_000_000, ge=1_000)
    """Oldest events are dropped past this count, whatever their age."""
    jsonl: bool = True
    tool_canary: bool = False
    """Append the canary text to one MCP tool description (agent-trap lab only)."""
    """Also append every event to ``events.jsonl``, rotated daily, kept ``retention_days``."""

    @field_validator("public_url")
    @classmethod
    def _public_url(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        parts = urlsplit(value.strip())
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("public_url must be an http:// or https:// URL")
        if parts.query or parts.fragment or parts.username or parts.password:
            raise ValueError("public_url must not have a query, fragment or credentials")
        return value.strip().rstrip("/")

    @field_validator("org_name")
    @classmethod
    def _org_name(cls, value: str) -> str:
        if not _ORG_NAME.fullmatch(value):
            raise ValueError("org_name: up to 60 letters, digits, spaces and . , & ' ( ) -")
        return value

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def _networks(cls, value: object) -> object:
        if isinstance(value, str):
            value = [v for v in re.split(r"[,\s]+", value) if v]
        if isinstance(value, list | tuple):
            return tuple(ip_network(str(v), strict=False) for v in value)
        return value

    @property
    def db_path(self) -> Path:
        return self.data_dir / "trap.db"

    @property
    def jsonl_path(self) -> Path:
        return self.data_dir / "events.jsonl"

    @property
    def secret_path(self) -> Path:
        return self.data_dir / "secret.key"

    @property
    def retention_seconds(self) -> float:
        return self.retention_days * 86_400.0

    @property
    def session_idle_seconds(self) -> float:
        return self.session_idle_minutes * 60.0


def load_secret(
    config: TrapConfig, env: Mapping[str, str] | None = None, *, create: bool = True
) -> bytes | None:
    """The instance secret: ``MCPOT_TRAP_SECRET``, else ``secret.key``.

    With ``create`` (the default, used by ``trap serve``) a missing key file is
    generated. Without it, a missing key returns ``None``.
    """
    env = os.environ if env is None else env
    value = env.get(SECRET_ENV, "").strip()
    if value:
        if len(value) < MIN_SECRET_LENGTH:
            raise ValueError(f"{SECRET_ENV} must be at least {MIN_SECRET_LENGTH} characters")
        return value.encode()
    path = config.secret_path
    if path.exists():
        stored = path.read_text(encoding="ascii").strip()
        if len(stored) < MIN_SECRET_LENGTH:
            raise ValueError(f"{path} is too short; delete it to generate a new one")
        return stored.encode()
    if not create:
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as handle:
        handle.write(generated + "\n")
    return generated.encode()
