"""Find MCP client config files and read the server entries in them.

Paths and formats were checked against each client's documentation on
2026-12-05 (see docs/DECISIONS.md). Reading is static: nothing in a config is
launched or contacted here.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

from mcpot.engine.items import Item, config_item

MAX_CONFIG_BYTES: Final = 32 * 1024 * 1024
"""Claude Code's ~/.claude.json also stores per-project history and can be large."""

Scope = Literal["user", "project", "managed"]
System = Literal["windows", "darwin", "linux"]

_SERVER_KEYS: Final = (
    "mcpServers",
    "servers",
    "context_servers",
    "mcp_servers",
    "managedMcpServers",
)
_ENTRY_KEYS: Final = frozenset(
    {"command", "url", "serverUrl", "httpUrl", "args", "type", "transport"}
)


@dataclass(frozen=True)
class Candidate:
    client: str
    path: Path
    scope: Scope


@dataclass(frozen=True)
class ServerEntry:
    name: str
    entry: Mapping[str, Any]


@dataclass(frozen=True)
class ConfigFile:
    path: Path
    display: str
    client: str
    servers: tuple[ServerEntry, ...]
    text: str = field(default="", repr=False)

    def items(self) -> list[Item]:
        return [config_item(self.display, s.name, s.entry) for s in self.servers]

    def line_of(self, server: str, field_name: str) -> int | None:
        """Best-effort line number of a server entry's field, for SARIF regions."""
        entry = next((s.entry for s in self.servers if s.name == server), None)
        if entry is None or not self.text:
            return None
        base = re.sub(r" \[[^\]]*\]$", "", server)  # Claude Code's "name [project]"
        quoted = re.escape(json.dumps(base))
        bare = re.escape(base)
        start = re.search(
            rf"{quoted}\s*[:=]|\[[\w.]*\.(?:{bare}|{quoted})\]|^\s*{bare}\s*[:=]",
            self.text,
            re.MULTILINE,
        )
        if start is None:
            return None
        needles: list[str] = []
        index = re.fullmatch(r"args\[(\d+)\]", field_name)
        args = entry.get("args")
        if index and isinstance(args, list) and int(index[1]) < len(args):
            value = str(args[int(index[1])])
            needles += [json.dumps(value), "'" + value + "'"]
        else:
            key = field_name.rsplit(".", 1)[-1]
            needles += [json.dumps(key), key]
        rest = self.text[start.start() :]
        hits = [rest.find(n) for n in needles]
        found = min((h for h in hits if h >= 0), default=0)
        return self.text.count("\n", 0, start.start() + found) + 1


@dataclass(frozen=True)
class ConfigError:
    display: str
    message: str


@dataclass
class ConfigScan:
    files: list[ConfigFile] = field(default_factory=list)
    errors: list[ConfigError] = field(default_factory=list)

    def items(self) -> list[Item]:
        return [item for f in self.files for item in f.items()]


# ---------------------------------------------------------------------------
# Locations


def current_system() -> System:
    if sys.platform.startswith("win"):
        return "windows"
    return "darwin" if sys.platform == "darwin" else "linux"


def user_candidates(home: Path, env: Mapping[str, str], system: System) -> list[Candidate]:
    """User-level and managed config files for every documented client."""
    appdata = Path(env["APPDATA"]) if env.get("APPDATA") else home / "AppData" / "Roaming"
    local = Path(env["LOCALAPPDATA"]) if env.get("LOCALAPPDATA") else home / "AppData" / "Local"
    xdg = Path(env["XDG_CONFIG_HOME"]) if env.get("XDG_CONFIG_HOME") else home / ".config"
    support = home / "Library" / "Application Support"
    out: list[Candidate] = []

    def add(client: str, path: Path, scope: Scope = "user") -> None:
        out.append(Candidate(client, path, scope))

    # Claude Desktop
    if system == "windows":
        add("Claude Desktop", appdata / "Claude" / "claude_desktop_config.json")
        packages = local / "Packages"
        if packages.is_dir():
            for package in sorted(packages.glob("Claude_*")):
                add(
                    "Claude Desktop",
                    package / "LocalCache" / "Roaming" / "Claude" / "claude_desktop_config.json",
                )
    elif system == "darwin":
        add("Claude Desktop", support / "Claude" / "claude_desktop_config.json")
    else:
        add("Claude Desktop", xdg / "Claude" / "claude_desktop_config.json")

    # Claude Code
    claude_dir = Path(env["CLAUDE_CONFIG_DIR"]) if env.get("CLAUDE_CONFIG_DIR") else None
    add("Claude Code", (claude_dir or home) / ".claude.json")
    managed = {
        "windows": Path("C:/Program Files/ClaudeCode/managed-mcp.json"),
        "darwin": Path("/Library/Application Support/ClaudeCode/managed-mcp.json"),
        "linux": Path("/etc/claude-code/managed-mcp.json"),
    }[system]
    add("Claude Code", managed, "managed")

    # Cursor (Grok Build editor) and the Grok terminal UI
    add("Cursor", home / ".cursor" / "mcp.json")
    add("Grok Build", home / ".grok" / "config.toml")

    # VS Code: native Copilot config, and the deprecated editor-managed profile file
    copilot = Path(env["COPILOT_HOME"]) if env.get("COPILOT_HOME") else home / ".copilot"
    add("VS Code / Copilot", copilot / "mcp-config.json")
    code_user = {
        "windows": appdata / "Code" / "User",
        "darwin": support / "Code" / "User",
        "linux": xdg / "Code" / "User",
    }[system]
    add("VS Code", code_user / "mcp.json")
    cline_legacy = code_user / "globalStorage" / "saoudrizwan.claude-dev" / "settings"
    add("Cline", cline_legacy / "cline_mcp_settings.json")
    add("Cline", home / ".cline" / "data" / "settings" / "cline_mcp_settings.json")

    # Windsurf / Devin
    devin = appdata / "devin" if system == "windows" else xdg / "devin"
    add("Windsurf / Devin", devin / "mcp_config.json")
    add("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json")
    add("Windsurf Next", home / ".codeium" / "windsurf-next" / "mcp_config.json")

    # Gemini CLI and Antigravity
    gemini = Path(env["GEMINI_CLI_HOME"]) if env.get("GEMINI_CLI_HOME") else home
    add("Gemini CLI", gemini / ".gemini" / "settings.json")
    add("Antigravity", home / ".gemini" / "config" / "mcp_config.json")

    # Zed
    if system == "windows":
        add("Zed", appdata / "Zed" / "settings.json")
    else:
        add("Zed", (xdg if system == "linux" else home / ".config") / "zed" / "settings.json")

    # Codex (CLI, IDE extension, ChatGPT desktop)
    codex = Path(env["CODEX_HOME"]) if env.get("CODEX_HOME") else home / ".codex"
    add("Codex", codex / "config.toml")
    if system != "windows":
        add("Codex", Path("/etc/codex/config.toml"), "managed")

    # Kiro (and the Amazon Q Developer CLI file it migrated from)
    add("Kiro", home / ".kiro" / "settings" / "mcp.json")
    add("Amazon Q", home / ".aws" / "amazonq" / "mcp.json")
    return out


PROJECT_FILES: Final[tuple[tuple[str, str], ...]] = (
    ("Claude Code / Copilot", ".mcp.json"),
    ("Cursor", ".cursor/mcp.json"),
    ("VS Code", ".vscode/mcp.json"),
    ("Copilot CLI", ".github/mcp.json"),
    ("Gemini CLI", ".gemini/settings.json"),
    ("Antigravity", ".agents/mcp_config.json"),
    ("Codex", ".codex/config.toml"),
    ("Grok Build", ".grok/config.toml"),
    ("Kiro", ".kiro/settings/mcp.json"),
    ("Amazon Q", ".amazonq/mcp.json"),
    ("Zed", ".zed/settings.json"),
    ("Devin", ".devin/mcp_config.json"),
    ("Devin", ".devin/mcp_config.local.json"),
)


def project_candidates(root: Path) -> list[Candidate]:
    return [Candidate(client, root / rel, "project") for client, rel in PROJECT_FILES]


def discover(
    root: Path | None,
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    system: System | None = None,
    include_user: bool = True,
) -> list[Candidate]:
    """Existing config files: the user's own (optional) and those under ``root``."""
    candidates: list[Candidate] = []
    if include_user:
        candidates += user_candidates(
            home or Path.home(), env if env is not None else os.environ, system or current_system()
        )
    if root is not None:
        candidates += project_candidates(root)
    seen: set[Path] = set()
    found = []
    for candidate in candidates:
        try:
            if not candidate.path.is_file():
                continue
            resolved = candidate.path.resolve()
        except OSError:
            continue
        if resolved not in seen:
            seen.add(resolved)
            found.append(candidate)
    return found


# ---------------------------------------------------------------------------
# Parsing


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings (VS Code, Zed)."""
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end == -1 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        elif ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1  # trailing comma
            else:
                out.append(ch)
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_config_text(text: str, suffix: str) -> Any:
    text = text.removeprefix("\ufeff")
    if suffix == ".toml":
        return tomllib.loads(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(strip_jsonc(text))


def _normalize(entry: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(entry)
    command = out.get("command")
    if isinstance(command, Mapping):  # Zed's older {"command": {"path", "args", "env"}}
        out["command"] = command.get("path")
        out.setdefault("args", command.get("args"))
        out.setdefault("env", command.get("env"))
    headers: dict[str, Any] = {}
    for key in ("http_headers", "headers"):  # Codex uses http_headers
        if isinstance(out.get(key), Mapping):
            headers.update(out[key])
    # Codex reads these headers from the environment; show them as references so
    # auth checks see them and secret rules skip them.
    env_headers = out.get("env_http_headers")
    if isinstance(env_headers, Mapping):
        headers.update({name: f"${{{var}}}" for name, var in env_headers.items()})
    bearer_var = out.get("bearer_token_env_var")
    if isinstance(bearer_var, str) and bearer_var:
        headers.setdefault("Authorization", f"Bearer ${{{bearer_var}}}")
    if isinstance(out.get("headersHelper"), str):  # Claude Code runs a command for headers
        headers.setdefault("Authorization", "${headersHelper}")
    if headers:
        out["headers"] = headers
    return out


def _entries(value: Any) -> list[ServerEntry]:
    if isinstance(value, Mapping):
        return [
            ServerEntry(str(name), _normalize(entry))
            for name, entry in value.items()
            if isinstance(entry, Mapping)
        ]
    if isinstance(value, list):  # managedMcpServers arrays, Continue-style lists
        return [
            ServerEntry(str(entry.get("name") or f"#{i}"), _normalize(entry))
            for i, entry in enumerate(value)
            if isinstance(entry, Mapping)
        ]
    return []


def extract_servers(doc: Any) -> list[ServerEntry]:
    """Server entries from any supported layout, including Claude Code's per-project ones."""
    if not isinstance(doc, Mapping):
        return []
    servers: list[ServerEntry] = []
    for key in _SERVER_KEYS:
        servers += _entries(doc.get(key))
    legacy = doc.get("mcp")
    if isinstance(legacy, Mapping):  # VS Code settings.json, before mcp.json existed
        servers += _entries(legacy.get("servers"))
    projects = doc.get("projects")
    if isinstance(projects, Mapping):
        for project, data in projects.items():
            if isinstance(data, Mapping):
                label = Path(str(project)).name or str(project)
                servers += [
                    ServerEntry(f"{s.name} [{label}]", s.entry)
                    for s in _entries(data.get("mcpServers"))
                ]
    if (
        not servers
        and doc
        and all(isinstance(v, Mapping) and _ENTRY_KEYS & set(v) for v in doc.values())
    ):
        servers = _entries(doc)  # Copilot's bare project format
    return servers


_CLIENT_FILES: Final[tuple[tuple[str, str], ...]] = (
    ("claude_desktop_config.json", "Claude Desktop"),
    (".claude.json", "Claude Code"),
    ("managed-mcp.json", "Claude Code"),
    ("etc/codex/config.toml", "Codex"),
    ("mcp-config.json", "VS Code / Copilot"),
    ("cline_mcp_settings.json", "Cline"),
    (".codeium/windsurf/mcp_config.json", "Windsurf"),
    (".codeium/windsurf-next/mcp_config.json", "Windsurf Next"),
    ("devin/mcp_config.json", "Windsurf / Devin"),
    (".gemini/config/mcp_config.json", "Antigravity"),
    (".kiro/settings/mcp.json", "Kiro"),
    ("amazonq/mcp.json", "Amazon Q"),
    ("Code/User/mcp.json", "VS Code"),
    ("zed/settings.json", "Zed"),
    ("Zed/settings.json", "Zed"),
    *((rel, client) for client, rel in PROJECT_FILES),
)


def guess_client(path: Path) -> str:
    """Name the client a config file belongs to from its path, or ``unknown``."""
    posix = path.as_posix()
    for suffix, client in _CLIENT_FILES:
        if posix == suffix or posix.endswith("/" + suffix):
            return client
    return "unknown"


def display_path(path: Path, home: Path | None = None, cwd: Path | None = None) -> str:
    home = home or Path.home()
    cwd = cwd or Path.cwd()
    try:
        return path.resolve().relative_to(cwd.resolve()).as_posix()
    except (ValueError, OSError):
        pass
    try:
        return "~/" + path.resolve().relative_to(home.resolve()).as_posix()
    except (ValueError, OSError):
        return path.as_posix()


def read_config(path: Path, client: str = "unknown", *, display: str | None = None) -> ConfigFile:
    """Parse one config file. Raises OSError or ValueError with a printable message."""
    size = path.stat().st_size
    if size > MAX_CONFIG_BYTES:
        raise ValueError(f"larger than {MAX_CONFIG_BYTES // (1024 * 1024)} MiB, skipped")
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        doc = parse_config_text(text, path.suffix.lower())
    except (json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"not valid {path.suffix.lstrip('.') or 'JSON'}: {exc}") from None
    shown = display or display_path(path)
    return ConfigFile(path, shown, client, tuple(extract_servers(doc)), text)


def scan_configs(candidates: Iterable[Candidate]) -> ConfigScan:
    result = ConfigScan()
    for candidate in candidates:
        shown = display_path(candidate.path)
        try:
            result.files.append(read_config(candidate.path, candidate.client, display=shown))
        except (OSError, ValueError) as exc:
            result.errors.append(ConfigError(shown, str(exc)))
    return result


def scan_path(path: Path, *, include_user: bool = False) -> ConfigScan:
    """A file is read as a config; a directory is searched for project-level configs."""
    if path.is_dir():
        return scan_configs(discover(path, include_user=include_user))
    return scan_configs([Candidate(guess_client(path), path, "project")])
