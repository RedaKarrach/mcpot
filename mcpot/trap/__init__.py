"""The trap: a fake exposed MCP server and an AI-canary web portal.

Nothing in this package evaluates or executes what visitors send. Requests
are parsed as JSON, logged, matched against static tables and answered with
static, templated text.
"""
