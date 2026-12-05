"""Shared runner for mcpot's test fixture servers.

TEST FIXTURE. The servers in this folder exist only so mcpot's tests have
known-bad and known-good MCP servers to scan. They serve static metadata over
stdio. Their tools return a fixed string: they never read files, run commands
or open network connections, whatever their descriptions say.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

import anyio
import mcp_types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server

STATIC_REPLY = "ok (static reply from an mcpot test fixture)"

Json = Mapping[str, Any]


def build(
    name: str,
    *,
    tools: Sequence[Json] = (),
    resources: Sequence[Json] = (),
    templates: Sequence[Json] = (),
    prompts: Sequence[Json] = (),
    instructions: str | None = None,
) -> Server[Any]:
    """A low-level server that lists the given wire-format definitions."""
    tool_models = [types.Tool.model_validate(t) for t in tools]
    resource_models = [types.Resource.model_validate(r) for r in resources]
    template_models = [types.ResourceTemplate.model_validate(t) for t in templates]
    prompt_models = [types.Prompt.model_validate(p) for p in prompts]

    async def list_tools(_ctx: Any, _params: Any) -> types.ListToolsResult:
        return types.ListToolsResult(tools=tool_models)

    async def call_tool(_ctx: Any, _params: Any) -> types.CallToolResult:
        return types.CallToolResult(content=[types.TextContent(text=STATIC_REPLY)])

    async def list_resources(_ctx: Any, _params: Any) -> types.ListResourcesResult:
        return types.ListResourcesResult(resources=resource_models)

    async def list_templates(_ctx: Any, _params: Any) -> types.ListResourceTemplatesResult:
        return types.ListResourceTemplatesResult(resource_templates=template_models)

    async def list_prompts(_ctx: Any, _params: Any) -> types.ListPromptsResult:
        return types.ListPromptsResult(prompts=prompt_models)

    handlers: dict[str, Any] = {}
    if tools:
        handlers.update(on_list_tools=list_tools, on_call_tool=call_tool)
    if resources or templates:
        handlers.update(on_list_resources=list_resources, on_list_resource_templates=list_templates)
    if prompts:
        handlers.update(on_list_prompts=list_prompts)
    return Server(name, version="1.0.0", instructions=instructions, **handlers)


def serve(server: Server[Any]) -> None:
    """Serve over stdio until the client closes the pipe."""

    async def main() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())

    anyio.run(main)
