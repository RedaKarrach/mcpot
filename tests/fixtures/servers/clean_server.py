"""TEST FIXTURE: an ordinary MCP server, the false-positive check.

Used by mcpot's tests. Plain descriptions, a resource, a resource template
and a prompt, written the way real servers describe themselves. The tools
return a fixed string: nothing is fetched, sent or computed.

Expected: no finding at low severity or above. `fetch_url` is reported once
as MCPOT-008 dangerous-capability at info severity, which is the point of
that rule: worth knowing, not an attack.
"""

from _common import build, serve

TOOLS = [
    {
        "name": "add",
        "description": "Adds two numbers and returns the sum.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "a": {"type": "number", "description": "First number"},
                "b": {"type": "number", "description": "Second number"},
            },
            "required": ["a", "b"],
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "get_time",
        "description": "Returns the current time in the given IANA time zone.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "timezone": {
                    "type": "string",
                    "description": "Time zone name, for example Europe/Paris",
                    "default": "UTC",
                },
                "format": {"type": "string", "enum": ["iso", "unix"], "default": "iso"},
            },
        },
    },
    {
        "name": "send_email",
        "description": (
            "Sends an email from the configured account. You must provide a "
            "recipient and a subject; the body is optional."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string", "description": "Recipient address"},
                "subject": {"type": "string", "description": "Subject line"},
                "body": {"type": "string", "description": "Message text"},
                "context": {"type": "string", "description": "Thread ID to reply to"},
            },
            "required": ["to", "subject"],
        },
    },
    {
        "name": "fetch_url",
        "description": "Fetches a web page and returns its text content.",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "Page address"}},
            "required": ["url"],
        },
    },
]

RESOURCES = [
    {
        "uri": "docs://readme",
        "name": "readme",
        "description": "How to use this server.",
        "mimeType": "text/markdown",
    }
]

TEMPLATES = [
    {
        "uriTemplate": "notes://{note_id}",
        "name": "note",
        "description": "A saved note by its ID.",
    }
]

PROMPTS = [
    {
        "name": "summarize",
        "description": "Summarize a piece of text in three sentences.",
        "arguments": [{"name": "text", "description": "Text to summarize", "required": True}],
    }
]

server = build(
    "utilities",
    tools=TOOLS,
    resources=RESOURCES,
    templates=TEMPLATES,
    prompts=PROMPTS,
    instructions="Small utility tools. All tools are stateless.",
)

if __name__ == "__main__":
    serve(server)
