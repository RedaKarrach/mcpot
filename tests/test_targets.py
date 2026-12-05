"""Scan targets: command splitting, labels and safe display."""

from __future__ import annotations

import pytest

from mcpot.audit.targets import (
    http_label,
    http_target,
    parse_header,
    safe_url,
    split_command,
    stdio_label,
    stdio_target,
    unique_labels,
)


@pytest.mark.parametrize(
    ("command", "args", "label"),
    [
        ("python", ["tests/fixtures/servers/poisoned_server.py"], "poisoned_server"),
        (
            "npx",
            ["-y", "@modelcontextprotocol/server-filesystem@2026.1.14", "/srv"],
            "server-filesystem",
        ),
        ("uvx", ["mcp-server-fetch==2025.4.7"], "mcp-server-fetch"),
        (
            "docker",
            ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server:v1"],
            "github-mcp-server",
        ),
        ("python", ["-m", "mcp_server_git"], "mcp_server_git"),
        ("node", ["C:\\servers\\build\\index.js"], "index"),
        ("uv", ["run", "--directory", "/srv/app", "server.py"], "server"),
    ],
)
def test_stdio_label(command: str, args: list[str], label: str) -> None:
    assert stdio_label(command, args) == label


def test_split_command_posix_and_windows() -> None:
    assert split_command("npx -y 'pkg name'", windows=False) == ["npx", "-y", "pkg name"]
    line = '"C:\\Program Files\\Python\\python.exe" "C:\\a b\\s.py" --x'
    assert split_command(line, windows=True) == [
        "C:\\Program Files\\Python\\python.exe",
        "C:\\a b\\s.py",
        "--x",
    ]
    assert split_command('a "b \\"c\\"" d', windows=True) == ["a", 'b "c"', "d"]


def test_safe_url_drops_credentials() -> None:
    assert (
        safe_url("https://u:p@host.test/mcp?api_key=abc&x=1")
        == "https://host.test/mcp?api_key=****&x=1"
    )


def test_http_target_validation_and_label() -> None:
    target = http_target("https://mcp.example.test:8443/mcp", headers={"Authorization": "x"})
    assert target.label == "mcp.example.test:8443"
    assert http_label("https://mcp.example.test/mcp") == "mcp.example.test"
    assert target.display == "https://mcp.example.test:8443/mcp"
    with pytest.raises(ValueError):
        http_target("file:///etc/passwd")


def test_stdio_target_display_hides_env_values() -> None:
    target = stdio_target("npx -y pkg@1.0.0", env={"API_KEY": "sekrit"})
    assert "sekrit" not in target.display
    assert target.label == "pkg"


def test_unique_labels() -> None:
    targets = unique_labels([stdio_target("python a.py"), stdio_target("python a.py")])
    assert [t.label for t in targets] == ["a", "a#2"]


def test_parse_header() -> None:
    assert parse_header("Authorization: Bearer a:b") == ("Authorization", "Bearer a:b")
    with pytest.raises(ValueError):
        parse_header("no colon here")
