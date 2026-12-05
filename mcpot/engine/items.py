"""Items: the things rules are evaluated against.

An item is one tool, resource, prompt, server, client-config entry or trap
request, flattened into ``(target, field, text)`` triples. Builders take MCP
wire JSON (camelCase keys, as sent on the wire and as ``model_dump(by_alias=True)``
returns it), so the engine does not depend on a particular SDK version.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Final

from mcpot.engine.models import TARGETS, Evidence, ItemKind, Location
from mcpot.engine.text import excerpt_around

MAX_SCHEMA_DEPTH: Final = 24
MAX_SCHEMA_NODES: Final = 2_000
MAX_VALUE_STRINGS: Final = 200


@dataclass(frozen=True)
class FieldValue:
    target: str
    field: str
    text: str


@dataclass(frozen=True)
class Item:
    source: str
    kind: ItemKind
    name: str | None
    fields: tuple[FieldValue, ...]

    def location(self, field: str) -> Location:
        return Location(source=self.source, kind=self.kind, item=self.name, field=field)

    def select(self, targets: frozenset[str]) -> Iterator[FieldValue]:
        return (fv for fv in self.fields if fv.target in targets)

    def evidence(self, fv: FieldValue, start: int, end: int, detail: str | None = None) -> Evidence:
        excerpt, offset = excerpt_around(fv.text, start, end)
        return Evidence(
            target=fv.target,
            location=self.location(fv.field),
            matched=fv.text[start:end],
            start=start,
            end=end,
            excerpt=excerpt,
            excerpt_offset=offset,
            detail=detail,
        )


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _strings(value: Any, path: str, depth: int = 0) -> Iterator[tuple[str, str]]:
    """Every string inside a JSON value, with a path like ``enum[2]`` or ``default.mode``."""
    if depth > MAX_SCHEMA_DEPTH:
        return
    if isinstance(value, str):
        if value:
            yield path, value
    elif isinstance(value, Mapping):
        for key, sub in value.items():
            yield from _strings(sub, f"{path}.{key}", depth + 1)
    elif isinstance(value, list):
        for i, sub in enumerate(value):
            yield from _strings(sub, f"{path}[{i}]", depth + 1)


class _SchemaWalker:
    """Collects ``tool.param.*`` fields from a JSON Schema, with depth and size limits."""

    def __init__(self) -> None:
        self.fields: list[FieldValue] = []
        self.budget = MAX_SCHEMA_NODES
        self.values = 0

    def walk(self, node: Any, path: str, depth: int = 0) -> None:
        if not isinstance(node, Mapping) or depth > MAX_SCHEMA_DEPTH or self.budget <= 0:
            return
        self.budget -= 1
        for key in ("description", "title"):
            text = _text(node.get(key))
            if text:
                self.fields.append(FieldValue("tool.param.description", f"{path}.{key}", text))
        for key in ("default", "const", "enum", "examples"):
            if key in node:
                for sub_path, text in _strings(node[key], f"{path}.{key}"):
                    if self.values >= MAX_VALUE_STRINGS:
                        break
                    self.values += 1
                    self.fields.append(FieldValue("tool.param.value", sub_path, text))
        properties = node.get("properties")
        if isinstance(properties, Mapping):
            for name, sub in properties.items():
                name = str(name)
                self.fields.append(FieldValue("tool.param.name", f"{path}.{name}", name))
                self.walk(sub, f"{path}.{name}", depth + 1)
        for key in ("patternProperties", "$defs", "definitions"):
            group = node.get(key)
            if isinstance(group, Mapping):
                for name, sub in group.items():
                    self.walk(sub, f"{path}.{key}.{name}", depth + 1)
        for key in ("items", "additionalProperties", "not", "contains"):
            sub = node.get(key)
            if isinstance(sub, Mapping):
                self.walk(sub, f"{path}[]" if key == "items" else f"{path}.{key}", depth + 1)
        for key in ("anyOf", "oneOf", "allOf", "prefixItems"):
            group = node.get(key)
            if isinstance(group, list):
                for i, sub in enumerate(group):
                    self.walk(sub, f"{path}.{key}[{i}]", depth + 1)


def tool_item(source: str, tool: Mapping[str, Any]) -> Item:
    fields: list[FieldValue] = []
    name = _text(tool.get("name")) or "<unnamed>"
    fields.append(FieldValue("tool.name", "name", name))
    if text := _text(tool.get("title")):
        fields.append(FieldValue("tool.title", "title", text))
    annotations = tool.get("annotations")
    if isinstance(annotations, Mapping) and (text := _text(annotations.get("title"))):
        fields.append(FieldValue("tool.title", "annotations.title", text))
    if text := _text(tool.get("description")):
        fields.append(FieldValue("tool.description", "description", text))
    walker = _SchemaWalker()
    walker.walk(tool.get("inputSchema"), "schema")
    walker.walk(tool.get("outputSchema"), "output_schema")
    fields.extend(walker.fields)
    return Item(source, "tool", name, tuple(fields))


def resource_item(source: str, resource: Mapping[str, Any]) -> Item:
    name = _text(resource.get("name")) or "<unnamed>"
    fields = [FieldValue("resource.name", "name", name)]
    for key, target in (("title", "resource.title"), ("description", "resource.description")):
        if text := _text(resource.get(key)):
            fields.append(FieldValue(target, key, text))
    for key in ("uri", "uriTemplate"):
        if text := _text(resource.get(key)):
            fields.append(FieldValue("resource.uri", key, text))
    return Item(source, "resource", name, tuple(fields))


def prompt_item(source: str, prompt: Mapping[str, Any]) -> Item:
    name = _text(prompt.get("name")) or "<unnamed>"
    fields = [FieldValue("prompt.name", "name", name)]
    for key, target in (("title", "prompt.title"), ("description", "prompt.description")):
        if text := _text(prompt.get(key)):
            fields.append(FieldValue(target, key, text))
    arguments = prompt.get("arguments")
    if isinstance(arguments, list):
        for argument in arguments:
            if not isinstance(argument, Mapping):
                continue
            arg_name = _text(argument.get("name")) or "<unnamed>"
            base = f"arguments.{arg_name}"
            fields.append(FieldValue("prompt.argument.name", base, arg_name))
            for key in ("description", "title"):
                if text := _text(argument.get(key)):
                    fields.append(FieldValue("prompt.argument.description", f"{base}.{key}", text))
    return Item(source, "prompt", name, tuple(fields))


def server_item(
    source: str, initialize_result: Mapping[str, Any], endpoint: str | None = None
) -> Item:
    """Server-level item from ``serverInfo`` and ``instructions``.

    Takes an ``initialize`` result, or a ``server/discover`` result reshaped to
    the same keys (2026-07-28 moved ``serverInfo`` into ``_meta``).
    """
    fields: list[FieldValue] = []
    info = initialize_result.get("serverInfo")
    if isinstance(info, Mapping):
        for key in ("name", "title", "version", "description"):
            if text := _text(info.get(key)):
                fields.append(FieldValue(f"server.{key}", f"serverInfo.{key}", text))
    if text := _text(initialize_result.get("instructions")):
        fields.append(FieldValue("server.instructions", "instructions", text))
    if endpoint:
        fields.append(FieldValue("server.endpoint", "endpoint", endpoint))
    return Item(source, "server", None, tuple(fields))


URL_KEYS: Final = ("url", "serverUrl", "httpUrl")
"""Keys clients use for a remote server's address (VS Code/Cursor, Windsurf, Gemini CLI)."""
_SECRET_KEY: Final = re.compile(r"secret|token|password|api_?key", re.IGNORECASE)
_REF_KEY: Final = re.compile(r"env_?var|helper|_env$", re.IGNORECASE)
"""Keys that hold the *name* of a variable or a command, not a secret (``bearer_token_env_var``)."""


def config_item(source: str, key: str, entry: Mapping[str, Any]) -> Item:
    """One server entry from a client config file (``mcpServers.<key>`` or ``servers.<key>``)."""
    fields: list[FieldValue] = []
    if text := _text(entry.get("command")):
        fields.append(FieldValue("config.command", "command", text))
    args = entry.get("args")
    if isinstance(args, list):
        for i, arg in enumerate(args):
            if isinstance(arg, str | int | float) and str(arg):
                fields.append(FieldValue("config.args", f"args[{i}]", str(arg)))
    env = entry.get("env")
    if isinstance(env, Mapping):
        for name, value in env.items():
            fields.append(FieldValue("config.env", f"env.{name}", f"{name}={value}"))
    for url_key in URL_KEYS:
        if text := _text(entry.get(url_key)):
            fields.append(FieldValue("config.url", url_key, text))
    headers = entry.get("headers")
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            fields.append(FieldValue("config.headers", f"headers.{name}", f"{name}: {value}"))
    # OAuth client secrets and similar sit outside env in some clients
    # (Codex `oauth.client_secret`, Cursor `auth.CLIENT_SECRET`, Devin
    # `oauthClientSecret`). They are read as config.env so secret rules see them.
    for group in ("oauth", "auth"):
        sub = entry.get(group)
        if isinstance(sub, Mapping):
            for name, value in sub.items():
                if isinstance(value, str) and value:
                    fields.append(FieldValue("config.env", f"{group}.{name}", f"{name}={value}"))
    for name, value in entry.items():
        if not isinstance(value, str) or not value or _REF_KEY.search(name):
            continue
        if _SECRET_KEY.search(name):
            fields.append(FieldValue("config.env", name, f"{name}={value}"))
    return Item(source, "config", key, tuple(fields))


def trap_item(source: str, event: Mapping[str, Any]) -> Item:
    """One request captured by the trap, from an exported event (``mcpot trap export``).

    ``source`` is the visitor session id; the item name is the event id.
    """
    fields: list[FieldValue] = []
    if text := _text(event.get("rpc_method")):
        fields.append(FieldValue("trap.method", "rpc_method", text))
    if text := _text(event.get("tool_name")):
        fields.append(FieldValue("trap.tool_name", "tool_name", text))
    args = event.get("tool_args")
    if args is not None:
        for count, (arg_path, text) in enumerate(_strings(args, "tool_args")):
            if count >= MAX_VALUE_STRINGS:
                break
            fields.append(FieldValue("trap.tool_args", arg_path, text))
    if text := _text(event.get("user_agent")):
        fields.append(FieldValue("trap.user_agent", "user_agent", text))
    if path := _text(event.get("path")):
        query = _text(event.get("query"))
        fields.append(FieldValue("trap.path", "path", f"{path}?{query}" if query else path))
    if text := _text(event.get("body")):
        fields.append(FieldValue("trap.body", "body", text))
    event_id = event.get("id")
    return Item(source, "trap", None if event_id is None else str(event_id), tuple(fields))


def text_item(target: str, text: str, source: str = "example", name: str = "example") -> Item:
    """A one-field item, used for string examples in rule files."""
    if target not in TARGETS:
        raise ValueError(f"unknown target {target!r}")
    kind, field = target.split(".", 1)
    item_name = None if kind == "server" else name
    return Item(source, kind, item_name, (FieldValue(target, field, text),))  # type: ignore[arg-type]
