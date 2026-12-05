"""Scan targets: a command to launch over stdio or a Streamable HTTP URL.

Labels name a target in findings (``poisoned_server › add_numbers › ...``).
They come from the command line or URL the user gave, not from the name the
server reports about itself, because that name is untrusted.
"""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Iterable, Mapping
from typing import Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field

from mcpot.engine.checks import launched_package
from mcpot.engine.items import config_item

TargetKind = Literal["stdio", "http"]

_SCRIPT_SUFFIXES = (".py", ".pyz", ".js", ".mjs", ".cjs", ".ts", ".mts", ".exe", ".cmd", ".bat")
_LAUNCHERS = frozenset(
    {"python", "python3", "py", "node", "deno", "bun", "tsx", "ts-node", "uv", "cmd", "sh",
     "bash", "pwsh", "powershell"}
)  # fmt: skip
_LAUNCHER_WORDS = frozenset({"run", "/c", "--"})
_VALUE_FLAGS = frozenset(
    {"-c", "--with", "--python", "-p", "--from", "--directory", "--project", "-e", "--env",
     "--env-file", "--cwd"}
)  # fmt: skip
_VERSION_SUFFIX = re.compile(r"(?<=.)@[^/@]*$|(?:==|>=|<=|~=|!=|>|<).*$")
_SENSITIVE_QUERY = re.compile(r"key|token|secret|auth|sig|password|pass|code", re.IGNORECASE)


class Target(BaseModel):
    """One server to scan."""

    model_config = ConfigDict(frozen=True)

    kind: TargetKind
    label: str
    command: str | None = None
    args: tuple[str, ...] = ()
    env: Mapping[str, str] = Field(default_factory=dict)
    url: str | None = None
    headers: Mapping[str, str] = Field(default_factory=dict)

    @property
    def display(self) -> str:
        """The command line or URL, safe to print: no credentials, no env values."""
        if self.kind == "http":
            return safe_url(self.url or "")
        return join_command([self.command or "", *self.args])


def split_command(command_line: str, *, windows: bool | None = None) -> list[str]:
    """Split a command line the way the platform's shell would hand it to a program."""
    if windows if windows is not None else os.name == "nt":
        return _split_windows(command_line)
    return shlex.split(command_line, posix=True)


def _split_windows(command_line: str) -> list[str]:
    """CommandLineToArgvW rules: quotes group, backslashes are literal unless before a quote."""
    args: list[str] = []
    current: list[str] = []
    in_quotes = False
    has_token = False
    i = 0
    while i < len(command_line):
        ch = command_line[i]
        if ch == "\\":
            run = 0
            while i < len(command_line) and command_line[i] == "\\":
                run += 1
                i += 1
            if i < len(command_line) and command_line[i] == '"':
                current.append("\\" * (run // 2))
                if run % 2:
                    current.append('"')
                    i += 1
            else:
                current.append("\\" * run)
            has_token = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            has_token = True
        elif ch in " \t" and not in_quotes:
            if has_token:
                args.append("".join(current))
                current, has_token = [], False
        else:
            current.append(ch)
            has_token = True
        i += 1
    if has_token:
        args.append("".join(current))
    return args


def join_command(parts: Iterable[str]) -> str:
    return " ".join(shlex.quote(p) if p and re.search(r"[\s\"'$`]", p) else p for p in parts)


def safe_url(url: str) -> str:
    """Drop user:password and mask query values whose names look like credentials."""
    parts = urlsplit(url)
    netloc = parts.netloc.rpartition("@")[2]
    query = parts.query
    if query:
        pairs = [
            (key, "****" if _SENSITIVE_QUERY.search(key) else value)
            for key, value in parse_qsl(query, keep_blank_values=True)
        ]
        query = urlencode(pairs, safe="*")
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def _strip_version(spec: str) -> str:
    return _VERSION_SUFFIX.sub("", spec)


def _basename(token: str) -> str:
    name = re.split(r"[\\/]", token.rstrip("\\/"))[-1]
    lowered = name.lower()
    for suffix in _SCRIPT_SUFFIXES:
        if lowered.endswith(suffix):
            return name[: -len(suffix)]
    return name


def stdio_label(command: str, args: Iterable[str]) -> str:
    """A short name for a launched server.

    ``poisoned_server`` for ``python poisoned_server.py``, ``server-x`` for
    ``npx -y @s/server-x``.
    """
    args = list(args)
    found = launched_package(config_item("cli", "target", {"command": command, "args": args}))
    if found is not None:
        spec = found.token.text
        if found.kind == "docker":
            return _strip_version(spec.rsplit("/", 1)[-1].partition(":")[0].partition("@")[0])
        if spec.startswith(("git+", "http://", "https://")):
            return _basename(spec.removesuffix(".git"))
        return _basename(_strip_version(spec))
    words = [command, *args]
    for i, word in enumerate(words):
        if i == 0 and _basename(word).lower() in _LAUNCHERS:
            continue
        previous = words[i - 1] if i > 0 else ""
        if previous == "-m":
            return word
        if word in _LAUNCHER_WORDS or word.startswith("-") or previous in _VALUE_FLAGS:
            continue
        return _basename(word) or word
    return _basename(command) or "server"


def http_label(url: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname or "server"
    return f"{host}:{parts.port}" if parts.port else host


def stdio_target(
    command_line: str | None = None,
    *,
    command: str | None = None,
    args: Iterable[str] = (),
    env: Mapping[str, str] | None = None,
    label: str | None = None,
) -> Target:
    """A stdio target from a command line string, or from a command plus arguments."""
    if command_line is not None:
        parts = split_command(command_line)
        if not parts:
            raise ValueError("empty command")
        command, args = parts[0], parts[1:]
    if not command:
        raise ValueError("empty command")
    args = tuple(args)
    return Target(
        kind="stdio",
        label=label or stdio_label(command, args),
        command=command,
        args=args,
        env=dict(env or {}),
    )


def http_target(
    url: str, *, headers: Mapping[str, str] | None = None, label: str | None = None
) -> Target:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not an http(s) URL: {safe_url(url)!r}")
    return Target(kind="http", label=label or http_label(url), url=url, headers=dict(headers or {}))


def unique_labels(targets: list[Target]) -> list[Target]:
    """Append ``#2``, ``#3`` to repeated labels so every finding location is unambiguous."""
    seen: dict[str, int] = {}
    out = []
    for target in targets:
        count = seen.get(target.label, 0) + 1
        seen[target.label] = count
        out.append(
            target if count == 1 else target.model_copy(update={"label": f"{target.label}#{count}"})
        )
    return out


def parse_header(raw: str) -> tuple[str, str]:
    """``"Authorization: Bearer x"`` to ``("Authorization", "Bearer x")``."""
    name, sep, value = raw.partition(":")
    if not sep or not name.strip():
        raise ValueError(f"header must look like 'Name: value', got {raw.split(':')[0]!r}")
    return name.strip(), value.strip()
