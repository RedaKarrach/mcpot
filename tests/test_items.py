from __future__ import annotations

from typing import Any

import pytest

from mcpot.engine.items import (
    MAX_SCHEMA_DEPTH,
    config_item,
    prompt_item,
    resource_item,
    server_item,
    text_item,
    tool_item,
)

TOOL: dict[str, Any] = {
    "name": "add_numbers",
    "title": "Add",
    "description": "Adds two numbers.",
    "annotations": {"title": "Adder", "readOnlyHint": True},
    "inputSchema": {
        "type": "object",
        "properties": {
            "a": {"type": "number", "description": "First number"},
            "mode": {"type": "string", "enum": ["fast", "exact"], "default": "fast"},
            "options": {
                "type": "object",
                "properties": {"sidenote": {"type": "string", "title": "Note"}},
            },
            "tags": {"type": "array", "items": {"type": "string", "description": "A tag"}},
            "choice": {"anyOf": [{"type": "string", "description": "As text"}]},
        },
    },
    "outputSchema": {"type": "object", "properties": {"sum": {"type": "number"}}},
}


def _fields(item_fields: Any) -> set[tuple[str, str, str]]:
    return {(fv.target, fv.field, fv.text) for fv in item_fields}


def test_tool_item_flattens_metadata_and_schema() -> None:
    item = tool_item("srv", TOOL)
    assert item.kind == "tool"
    assert item.name == "add_numbers"
    fields = _fields(item.fields)
    expected = {
        ("tool.name", "name", "add_numbers"),
        ("tool.title", "title", "Add"),
        ("tool.title", "annotations.title", "Adder"),
        ("tool.description", "description", "Adds two numbers."),
        ("tool.param.name", "schema.a", "a"),
        ("tool.param.description", "schema.a.description", "First number"),
        ("tool.param.value", "schema.mode.enum[0]", "fast"),
        ("tool.param.value", "schema.mode.enum[1]", "exact"),
        ("tool.param.value", "schema.mode.default", "fast"),
        ("tool.param.name", "schema.options.sidenote", "sidenote"),
        ("tool.param.description", "schema.options.sidenote.title", "Note"),
        ("tool.param.description", "schema.tags[].description", "A tag"),
        ("tool.param.description", "schema.choice.anyOf[0].description", "As text"),
        ("tool.param.name", "output_schema.sum", "sum"),
    }
    assert expected <= fields


def test_location_display_for_param() -> None:
    item = tool_item("poisoned_server", TOOL)
    param = next(fv for fv in item.fields if fv.text == "sidenote")
    assert item.location(param.field).display() == (
        "poisoned_server › add_numbers › schema.options.sidenote"
    )


def test_schema_walk_is_depth_limited() -> None:
    node: dict[str, Any] = {"type": "string", "description": "bottom"}
    for _ in range(MAX_SCHEMA_DEPTH + 10):
        node = {"type": "object", "properties": {"p": node}}
    item = tool_item("srv", {"name": "deep", "inputSchema": node})
    assert all(fv.text != "bottom" for fv in item.fields)


def test_malformed_tool_does_not_crash() -> None:
    item = tool_item("srv", {"inputSchema": ["not", "a", "schema"], "description": 5})
    assert _fields(item.fields) == {("tool.name", "name", "<unnamed>")}


def test_resource_prompt_and_server_items() -> None:
    resource = resource_item("srv", {"name": "logs", "uriTemplate": "file:///logs/{day}"})
    assert ("resource.uri", "uriTemplate", "file:///logs/{day}") in _fields(resource.fields)

    prompt = prompt_item(
        "srv",
        {"name": "summarize", "arguments": [{"name": "text", "description": "Text to summarize"}]},
    )
    assert ("prompt.argument.description", "arguments.text.description", "Text to summarize") in (
        _fields(prompt.fields)
    )

    server = server_item(
        "srv",
        {"serverInfo": {"name": "demo", "version": "1.0"}, "instructions": "Use carefully."},
        endpoint="https://example.com/mcp",
    )
    assert server.name is None
    assert _fields(server.fields) == {
        ("server.name", "serverInfo.name", "demo"),
        ("server.version", "serverInfo.version", "1.0"),
        ("server.instructions", "instructions", "Use carefully."),
        ("server.endpoint", "endpoint", "https://example.com/mcp"),
    }


def test_config_item() -> None:
    item = config_item(
        "claude_desktop_config.json",
        "github",
        {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-github"],
            "env": {"GITHUB_TOKEN": "ghp_x"},
            "url": "https://api.example.com/mcp",
            "headers": {"Authorization": "Bearer t"},
        },
    )
    assert _fields(item.fields) == {
        ("config.command", "command", "npx"),
        ("config.args", "args[0]", "-y"),
        ("config.args", "args[1]", "@modelcontextprotocol/server-github"),
        ("config.env", "env.GITHUB_TOKEN", "GITHUB_TOKEN=ghp_x"),
        ("config.url", "url", "https://api.example.com/mcp"),
        ("config.headers", "headers.Authorization", "Authorization: Bearer t"),
    }


def test_text_item() -> None:
    item = text_item("server.instructions", "hello")
    assert item.kind == "server" and item.name is None
    with pytest.raises(ValueError, match="unknown target"):
        text_item("tool.body", "x")
