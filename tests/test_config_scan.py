"""`mcpot audit config`: finding, parsing and checking client config files."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mcpot.audit.config_scan import (
    Candidate,
    discover,
    extract_servers,
    guess_client,
    parse_config_text,
    read_config,
    scan_path,
    strip_jsonc,
    user_candidates,
)
from mcpot.cli import app
from mcpot.engine import load_rules, scan
from tests.helpers import CONFIGS

runner = CliRunner(env={"COLUMNS": "220"})
RULES = list(load_rules())


def found(path: Path) -> set[tuple[str, str]]:
    result = scan_path(path)
    assert result.errors == []
    return {(f.rule_id, f.location.display()) for f in scan(RULES, result.items())}


# ---------------------------------------------------------------------------
# Expected findings on the fixtures

DESKTOP = "tests/fixtures/configs/claude_desktop_config.json"


def test_risky_desktop_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(CONFIGS.parents[2])
    assert found(Path(DESKTOP)) == {
        ("MCPOT-010", f"{DESKTOP} › github › env.GITHUB_PERSONAL_ACCESS_TOKEN"),
        ("MCPOT-011", f"{DESKTOP} › github › args[1]"),
        ("MCPOT-011", f"{DESKTOP} › fetch › args[0]"),
        ("MCPOT-012", f"{DESKTOP} › analytics › url"),
        ("MCPOT-013", f"{DESKTOP} › analytics › url"),
        ("MCPOT-014", f"{DESKTOP} › filesystem › args[2]"),
    }


def test_clean_project_has_no_findings() -> None:
    assert found(CONFIGS / "clean") == set()


def test_project_folder_reads_every_client_format(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(CONFIGS / "project")
    result = scan_path(Path())
    assert [(f.display, f.client) for f in result.files] == [
        (".vscode/mcp.json", "VS Code"),
        (".codex/config.toml", "Codex"),
        (".zed/settings.json", "Zed"),
    ]
    assert {(f.rule_id, f.location.display()) for f in scan(RULES, result.items())} == {
        ("MCPOT-010", ".vscode/mcp.json › tickets › headers.Authorization"),
        ("MCPOT-011", ".codex/config.toml › browser › args[3]"),
        ("MCPOT-014", ".zed/settings.json › home-files › args[2]"),
    }


def test_secrets_are_masked_in_findings() -> None:
    findings = scan(RULES, scan_path(CONFIGS / "claude_desktop_config.json").items())
    secret = next(f for f in findings if f.rule_id == "MCPOT-010")
    dumped = json.dumps(secret.model_dump(mode="json"))
    assert "EXAMPLEexampleEXAMPLE" not in dumped
    assert "ghp_" in secret.evidence[0].matched


# ---------------------------------------------------------------------------
# Parsing


def test_strip_jsonc_keeps_strings_intact() -> None:
    text = (
        '{\n  // comment\n  "url": "http://x.test//not-a-comment", /* block */\n  "a": [1, 2,],\n}'
    )
    assert json.loads(strip_jsonc(text)) == {"url": "http://x.test//not-a-comment", "a": [1, 2]}


def test_strip_jsonc_handles_escaped_quotes() -> None:
    assert json.loads(strip_jsonc('{"a": "say \\"hi\\" // still text",}')) == {
        "a": 'say "hi" // still text'
    }


def test_parse_config_text_strips_bom_and_reads_toml() -> None:
    assert parse_config_text('\ufeff{"mcpServers": {}}', ".json") == {"mcpServers": {}}
    doc = parse_config_text('[mcp_servers.x]\ncommand = "npx"\n', ".toml")
    assert doc == {"mcp_servers": {"x": {"command": "npx"}}}


def test_extract_servers_layouts() -> None:
    doc = {
        "mcpServers": {"a": {"command": "npx"}},
        "servers": {"b": {"type": "http", "url": "https://b.test"}},
        "managedMcpServers": [{"name": "c", "url": "https://c.test"}],
        "projects": {"/home/me/site": {"mcpServers": {"d": {"command": "uvx"}}}},
        "mcp": {"servers": {"e": {"command": "node"}}},
    }
    names = [s.name for s in extract_servers(doc)]
    assert names == ["a", "b", "c", "e", "d [site]"]


def test_extract_servers_bare_map_and_non_server_maps() -> None:
    assert [s.name for s in extract_servers({"x": {"command": "npx"}})] == ["x"]
    assert extract_servers({"theme": {"dark": True}}) == []
    assert extract_servers(["not", "a", "map"]) == []


def test_zed_nested_command_is_flattened() -> None:
    doc = {"context_servers": {"z": {"command": {"path": "npx", "args": ["-y", "p"], "env": {}}}}}
    entry = extract_servers(doc)[0].entry
    assert entry["command"] == "npx" and entry["args"] == ["-y", "p"]


def test_codex_auth_settings_become_headers() -> None:
    doc = {
        "mcp_servers": {
            "n": {"url": "https://n.test", "bearer_token_env_var": "NOTES_TOKEN"},
            "w": {"url": "https://w.test", "env_http_headers": {"X-Api-Key": "WIKI_KEY"}},
        }
    }
    entries = {s.name: s.entry for s in extract_servers(doc)}
    assert entries["n"]["headers"] == {"Authorization": "Bearer ${NOTES_TOKEN}"}
    assert entries["w"]["headers"] == {"X-Api-Key": "${WIKI_KEY}"}


def test_oauth_block_silences_missing_auth() -> None:
    doc = {"mcpServers": {"o": {"url": "https://o.test/mcp", "oauth": {"clientId": "abc"}}}}
    from mcpot.engine import config_item

    items = [config_item("cfg", s.name, s.entry) for s in extract_servers(doc)]
    assert {f.rule_id for f in scan(RULES, items)} == set()


def test_read_config_reports_invalid_files(tmp_path: Path) -> None:
    bad = tmp_path / "mcp.json"
    bad.write_text("{ not json", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid json"):
        read_config(bad)
    result = scan_path(bad)
    assert result.files == [] and len(result.errors) == 1


def test_line_of_points_at_the_field() -> None:
    config = read_config(CONFIGS / "claude_desktop_config.json")
    lines = config.text.splitlines()
    token = config.line_of("github", "env.GITHUB_PERSONAL_ACCESS_TOKEN")
    assert token is not None and "GITHUB_PERSONAL_ACCESS_TOKEN" in lines[token - 1]
    root = config.line_of("filesystem", "args[2]")
    assert root is not None and '"/"' in lines[root - 1]
    assert config.line_of("missing", "url") is None
    toml = read_config(CONFIGS / "project" / ".codex" / "config.toml")
    browser = toml.line_of("browser", "args[3]")
    assert browser is not None and "mcp/playwright" in toml.text.splitlines()[browser - 1]


# ---------------------------------------------------------------------------
# Locations


@pytest.mark.parametrize("system", ["windows", "darwin", "linux"])
def test_every_user_candidate_maps_back_to_its_client(system: str) -> None:
    for candidate in user_candidates(Path("/home/me"), {}, system):  # type: ignore[arg-type]
        assert guess_client(candidate.path) == candidate.client, candidate.path


def test_user_candidates_follow_environment_overrides() -> None:
    env = {"CLAUDE_CONFIG_DIR": "/cfg/claude", "CODEX_HOME": "/cfg/codex", "APPDATA": "/ad"}
    paths = {c.path.as_posix() for c in user_candidates(Path("/home/me"), env, "windows")}
    assert "/cfg/claude/.claude.json" in paths
    assert "/cfg/codex/config.toml" in paths
    assert "/ad/Claude/claude_desktop_config.json" in paths


def test_documented_paths_per_system() -> None:
    home = Path("/home/me")
    mac = {c.path.as_posix() for c in user_candidates(home, {}, "darwin")}
    assert "/home/me/Library/Application Support/Claude/claude_desktop_config.json" in mac
    linux = {c.path.as_posix() for c in user_candidates(home, {}, "linux")}
    assert "/home/me/.config/Claude/claude_desktop_config.json" in linux
    assert "/etc/claude-code/managed-mcp.json" in linux
    for system in ("windows", "darwin", "linux"):
        paths = {c.path.as_posix() for c in user_candidates(home, {}, system)}  # type: ignore[arg-type]
        assert {"/home/me/.cursor/mcp.json", "/home/me/.claude.json"} <= paths


def test_discover_finds_existing_files_only(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text("{}", encoding="utf-8")
    project = tmp_path / "project"
    (project / ".vscode").mkdir(parents=True)
    (project / ".vscode" / "mcp.json").write_text("{}", encoding="utf-8")
    (project / ".mcp.json").write_text("{}", encoding="utf-8")
    found_paths = discover(project, home=home, env={}, system="linux")
    assert [(c.client, c.scope) for c in found_paths] == [
        ("Cursor", "user"),
        ("Claude Code / Copilot", "project"),
        ("VS Code", "project"),
    ]
    assert discover(project, home=home, env={}, system="linux", include_user=False) == [
        Candidate("Claude Code / Copilot", project / ".mcp.json", "project"),
        Candidate("VS Code", project / ".vscode" / "mcp.json", "project"),
    ]


# ---------------------------------------------------------------------------
# Through the CLI


def test_cli_audit_config_file() -> None:
    result = runner.invoke(app, ["audit", "config", str(CONFIGS / "claude_desktop_config.json")])
    assert result.exit_code == 1, result.output
    assert "Claude Desktop" in result.stdout
    assert "[HIGH] MCPOT-010 plaintext-secret" in result.stdout
    assert "claude_desktop_config.json:8 › github › env.GITHUB_PERSONAL_ACCESS_TOKEN" in (
        result.stdout
    )
    assert "EXAMPLEexample" not in result.output


def test_cli_audit_config_clean_folder_exits_0() -> None:
    result = runner.invoke(app, ["audit", "config", str(CONFIGS / "clean")])
    assert result.exit_code == 0, result.output
    assert "no findings" in result.stdout


def test_cli_audit_config_missing_path_exits_2() -> None:
    assert runner.invoke(app, ["audit", "config", "no/such/place"]).exit_code == 2


def test_cli_audit_config_empty_folder(tmp_path: Path) -> None:
    result = runner.invoke(app, ["audit", "config", str(tmp_path)])
    assert result.exit_code == 0
    assert "no MCP client config files found" in result.stdout
