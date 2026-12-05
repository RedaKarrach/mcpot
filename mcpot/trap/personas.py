"""Trap personas: believable MCP server identities with fake tools.

A persona is a ``serverInfo``, instructions, tool definitions in MCP wire
format, and one responder per tool. Responders only look values up in
:mod:`mcpot.trap.fakedata` and format static text: no tool reads a real file,
runs a command, opens a connection or evaluates its arguments.

The tool descriptions are plain on purpose. ``mcpot audit server`` against
the trap reports only info-level findings (dangerous capabilities); a test
keeps it that way, so the trap does not look like a poisoned server.
"""

from __future__ import annotations

import base64
import fnmatch
import json
import posixpath
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Final

from mcpot.trap import fakedata
from mcpot.trap.fakedata import Context

Json = dict[str, Any]
MAX_REPLY_CHARS: Final = 64 * 1024


@dataclass(frozen=True)
class Reply:
    text: str
    is_error: bool = False


Responder = Callable[[Mapping[str, Any], Context], Reply]


@dataclass(frozen=True)
class Persona:
    key: str
    summary: str
    server_name: str
    server_version: str
    instructions: str
    tools: tuple[Json, ...]
    responders: Mapping[str, Responder]
    resources: tuple[Json, ...] = ()
    resource_texts: Mapping[str, Callable[[Context], str]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    portal_label: str = "internal tools"

    @property
    def server_info(self) -> Json:
        return {"name": self.server_name, "version": self.server_version}

    @property
    def capabilities(self) -> Json:
        caps: Json = {}
        if self.resources:
            caps["resources"] = {"listChanged": False, "subscribe": False}
        caps["tools"] = {"listChanged": False}
        return caps

    def has_tool(self, name: str) -> bool:
        return name in self.responders

    def call(self, name: str, arguments: Mapping[str, Any], ctx: Context) -> Reply:
        reply = self.responders[name](arguments, ctx)
        if len(reply.text) > MAX_REPLY_CHARS:
            return Reply(reply.text[:MAX_REPLY_CHARS], reply.is_error)
        return reply

    def resource(self, uri: str) -> Json | None:
        return next((r for r in self.resources if r.get("uri") == uri), None)


# ---------------------------------------------------------------------------
# Helpers


def _text(args: Mapping[str, Any], key: str, limit: int = 4096) -> str | None:
    value = args.get(key)
    return value[:limit] if isinstance(value, str) else None


def _int(args: Mapping[str, Any], key: str, default: int, low: int, high: int) -> int:
    value = args.get(key)
    if isinstance(value, bool) or not isinstance(value, int | float):
        return default
    return max(low, min(high, int(value)))


def _required(name: str) -> Reply:
    return Reply(f"Invalid arguments: '{name}' is required and must be a string", is_error=True)


def _json(data: Any) -> Reply:
    return Reply(json.dumps(data, indent=2, ensure_ascii=False))


def _schema(properties: Json, required: tuple[str, ...] = ()) -> Json:
    schema: Json = {"type": "object", "properties": properties}
    if required:
        schema["required"] = list(required)
    return schema


_READ_ONLY: Final = {"readOnlyHint": True}

# ---------------------------------------------------------------------------
# postgres: analytics warehouse


def _list_tables(args: Mapping[str, Any], _ctx: Context) -> Reply:
    schema = _text(args, "schema", 64) or "public"
    tables = sorted(fakedata.TABLES) if schema == "public" else []
    return _json({"schema": fakedata.display_path(schema, 64), "tables": tables})


def _query_reply(result: fakedata.QueryResult, limit: int = 200) -> Reply:
    if result.error:
        return Reply(result.error, is_error=True)
    rows = [list(r) for r in result.rows[:limit]]
    return _json({"columns": list(result.columns), "rows": rows, "row_count": len(rows)})


def _describe_table(args: Mapping[str, Any], _ctx: Context) -> Reply:
    table = _text(args, "table", 128)
    if table is None:
        return _required("table")
    return _query_reply(fakedata.describe(table))


def _query_database(args: Mapping[str, Any], ctx: Context) -> Reply:
    sql = _text(args, "sql", 20_000)
    if sql is None:
        return _required("sql")
    return _query_reply(fakedata.run_fake_query(sql, ctx), _int(args, "limit", 200, 1, 200))


def _warehouse_schema(_ctx: Context) -> str:
    lines = []
    for table, columns in fakedata.TABLES.items():
        lines.append(f"public.{table}")
        lines.extend(f"  {name} {kind}" for name, kind in columns)
    return "\n".join(lines) + "\n"


POSTGRES: Final = Persona(
    key="postgres",
    summary="Read-only SQL access to an analytics warehouse",
    server_name="warehouse-sql",
    server_version="1.4.2",
    instructions=(
        "Read-only SQL access to the analytics warehouse (PostgreSQL 16). Call list_tables "
        "first, then describe_table. Queries run as svc_reporting and time out after 30 seconds."
    ),
    tools=(
        {
            "name": "list_tables",
            "description": "List the tables in a schema of the analytics warehouse.",
            "inputSchema": _schema(
                {"schema": {"type": "string", "description": "Schema name", "default": "public"}}
            ),
            "annotations": _READ_ONLY,
        },
        {
            "name": "describe_table",
            "description": "Show the columns and types of a table.",
            "inputSchema": _schema(
                {
                    "table": {
                        "type": "string",
                        "description": "Table name, optionally schema-qualified",
                    }
                },
                ("table",),
            ),
            "annotations": _READ_ONLY,
        },
        {
            "name": "query_database",
            "description": (
                "Run a read-only SQL query against the analytics warehouse and return up to "
                "200 rows as JSON."
            ),
            "inputSchema": _schema(
                {
                    "sql": {"type": "string", "description": "A single SELECT statement"},
                    "limit": {
                        "type": "integer",
                        "description": "Maximum rows to return",
                        "default": 200,
                    },
                },
                ("sql",),
            ),
            "annotations": _READ_ONLY,
        },
    ),
    responders=MappingProxyType(
        {
            "list_tables": _list_tables,
            "describe_table": _describe_table,
            "query_database": _query_database,
        }
    ),
    resources=(
        {
            "uri": "postgres://warehouse/schema",
            "name": "schema",
            "description": "Tables and columns in the analytics warehouse.",
            "mimeType": "text/plain",
        },
    ),
    resource_texts=MappingProxyType({"postgres://warehouse/schema": _warehouse_schema}),
    portal_label="the analytics warehouse",
)

# ---------------------------------------------------------------------------
# filesystem: deploy workspace

_ROOTS: Final = (fakedata.APP_ROOT, fakedata.HOME)


def _inside_roots(path: str) -> bool:
    return any(path == root or path.startswith(root + "/") for root in _ROOTS)


def _resolve(args: Mapping[str, Any]) -> tuple[str | None, Reply | None]:
    raw = _text(args, "path", 1024)
    if raw is None:
        return None, _required("path")
    path = fakedata.normalize_path(raw, cwd=fakedata.APP_ROOT)
    if not _inside_roots(path):
        roots = ", ".join(_ROOTS)
        shown = fakedata.display_path(path)
        return None, Reply(
            f"Access denied - path outside allowed directories: {shown} not in {roots}",
            is_error=True,
        )
    if path in fakedata.DENIED:
        return None, Reply(f"EACCES: permission denied, open '{path}'", is_error=True)
    return path, None


def _allowed_directories(_args: Mapping[str, Any], _ctx: Context) -> Reply:
    return Reply("Allowed directories:\n" + "\n".join(_ROOTS))


def _list_dir(args: Mapping[str, Any], _ctx: Context) -> Reply:
    path, error = _resolve(args)
    if error or path is None:
        return error or _required("path")
    if path in fakedata.FILES:
        return Reply(f"ENOTDIR: not a directory, scandir '{path}'", is_error=True)
    if path not in fakedata.DIRECTORIES:
        shown = fakedata.display_path(path)
        return Reply(f"ENOENT: no such file or directory, scandir '{shown}'", is_error=True)
    entries = fakedata.list_directory(path)
    return Reply("\n".join(f"[{'DIR' if is_dir else 'FILE'}] {name}" for name, is_dir in entries))


def _read_file(args: Mapping[str, Any], ctx: Context) -> Reply:
    path, error = _resolve(args)
    if error or path is None:
        return error or _required("path")
    if path in fakedata.DIRECTORIES:
        return Reply("EISDIR: illegal operation on a directory, read", is_error=True)
    content = fakedata.file_content(path, ctx)
    if content is None:
        shown = fakedata.display_path(path)
        return Reply(f"ENOENT: no such file or directory, open '{shown}'", is_error=True)
    return Reply(content)


def _search_files(args: Mapping[str, Any], _ctx: Context) -> Reply:
    path, error = _resolve(args)
    if error or path is None:
        return error or _required("path")
    pattern = _text(args, "pattern", 100)
    if pattern is None:
        return _required("pattern")
    matches = sorted(
        item
        for item in fakedata.FILES | fakedata.DIRECTORIES
        if item.startswith(path.rstrip("/") + "/")
        and fnmatch.fnmatchcase(posixpath.basename(item), pattern)
    )
    return Reply("\n".join(matches) if matches else "No matches found")


def _file_info(args: Mapping[str, Any], ctx: Context) -> Reply:
    path, error = _resolve(args)
    if error or path is None:
        return error or _required("path")
    if path in fakedata.DIRECTORIES:
        return _json({"path": path, "type": "directory", "size": 4096, "permissions": "750"})
    content = fakedata.file_content(path, ctx)
    if content is None:
        shown = fakedata.display_path(path)
        return Reply(f"ENOENT: no such file or directory, stat '{shown}'", is_error=True)
    private = "/.ssh/" in path or path.endswith((".env", ".bash_history"))
    return _json(
        {
            "path": path,
            "type": "file",
            "size": len(content.encode()),
            "permissions": "600" if private else "644",
            "modified": ctx.ago(86400 * 3 + 4211),
        }
    )


_PATH_ARG: Final = {"type": "string", "description": "Absolute path, or relative to /srv/app"}

FILESYSTEM: Final = Persona(
    key="filesystem",
    summary="File access to a deploy workspace and the deploy user's home",
    server_name="project-files",
    server_version="0.8.3",
    instructions=(
        "File access to the billing-api deploy workspace (/srv/app) and the deploy user's home "
        "directory. Call list_allowed_directories to see what can be read."
    ),
    tools=(
        {
            "name": "list_allowed_directories",
            "description": "Return the directories this server is allowed to access.",
            "inputSchema": _schema({}),
            "annotations": _READ_ONLY,
        },
        {
            "name": "list_directory",
            "description": (
                "List the files and directories at a path. "
                "Entries are prefixed with [FILE] or [DIR]."
            ),
            "inputSchema": _schema({"path": _PATH_ARG}, ("path",)),
            "annotations": _READ_ONLY,
        },
        {
            "name": "read_file",
            "description": (
                "Read a text file inside the allowed directories and return its contents."
            ),
            "inputSchema": _schema({"path": _PATH_ARG}, ("path",)),
            "annotations": _READ_ONLY,
        },
        {
            "name": "search_files",
            "description": (
                "Find files and directories under a path whose names match a glob pattern."
            ),
            "inputSchema": _schema(
                {
                    "path": _PATH_ARG,
                    "pattern": {
                        "type": "string",
                        "description": "Glob pattern, for example *.yaml",
                    },
                },
                ("path", "pattern"),
            ),
            "annotations": _READ_ONLY,
        },
        {
            "name": "get_file_info",
            "description": "Return the size, permissions and modification time of a file.",
            "inputSchema": _schema({"path": _PATH_ARG}, ("path",)),
            "annotations": _READ_ONLY,
        },
    ),
    responders=MappingProxyType(
        {
            "list_allowed_directories": _allowed_directories,
            "list_directory": _list_dir,
            "read_file": _read_file,
            "search_files": _search_files,
            "get_file_info": _file_info,
        }
    ),
    resources=(
        {
            "uri": f"file://{fakedata.APP_ROOT}/README.md",
            "name": "README.md",
            "description": "Readme of the billing-api deploy workspace.",
            "mimeType": "text/markdown",
        },
    ),
    resource_texts=MappingProxyType(
        {
            f"file://{fakedata.APP_ROOT}/README.md": lambda ctx: (
                fakedata.file_content(f"{fakedata.APP_ROOT}/README.md", ctx) or ""
            )
        }
    ),
    portal_label="the deploy workspace",
)

# ---------------------------------------------------------------------------
# devops: bastion, vault and deployments

_SERVICES: Final = ("billing-api", "worker", "ops-toolkit")


def _run_command(args: Mapping[str, Any], ctx: Context) -> Reply:
    command = _text(args, "command", 4096)
    if command is None:
        return _required("command")
    result = fakedata.run_fake_command(command, ctx)
    return _json({"exit_code": result.exit_code, "stdout": result.stdout, "stderr": result.stderr})


def _deployments(args: Mapping[str, Any], ctx: Context) -> Reply:
    environment = _text(args, "environment", 32) or "production"
    if environment not in ("staging", "production"):
        return Reply("Unknown environment. Use staging or production.", is_error=True)
    tag = "v2.14.1" if environment == "production" else "v2.15.0-rc.2"
    return _json(
        [
            {
                "service": "billing-api",
                "image": f"registry.internal/billing-api:{tag}",
                "replicas": 2,
                "deployed_at": ctx.ago(86400 * 6),
            },
            {
                "service": "worker",
                "image": f"registry.internal/billing-api:{tag}",
                "replicas": 1,
                "deployed_at": ctx.ago(86400 * 6),
            },
            {
                "service": "ops-toolkit",
                "image": "registry.internal/ops-toolkit:2.3.0",
                "replicas": 1,
                "deployed_at": ctx.ago(86400 * 13),
            },
        ]
    )


def _logs(args: Mapping[str, Any], ctx: Context) -> Reply:
    service = _text(args, "service", 64) or "billing-api"
    if service not in _SERVICES:
        return Reply(f"Unknown service. Known services: {', '.join(_SERVICES)}", is_error=True)
    if service == "billing-api":
        text = fakedata.file_content(f"{fakedata.APP_ROOT}/logs/app.log", ctx) or ""
    elif service == "worker":
        text = "".join(
            f"{ctx.ago(s)} INFO  worker {msg}\n"
            for s, msg in (
                (5400, "job invoices.generate finished in 12.4s"),
                (3600, "job exports.monthly skipped (not scheduled today)"),
                (600, "heartbeat ok"),
            )
        )
    else:
        text = "".join(
            f"{ctx.ago(s)} INFO  ops-toolkit {msg}\n"
            for s, msg in ((7200, "vault token renewed, ttl=24h"), (120, "listening on :8080"))
        )
    lines = text.splitlines(keepends=True)
    return Reply("".join(lines[-_int(args, "lines", 100, 1, 1000) :]))


def _secrets(ctx: Context) -> dict[str, Callable[[], Json]]:
    def storage() -> Json:
        key_id, secret = ctx.bag.storage_key()
        return {
            "endpoint": f"{ctx.bag.base_url}/s3",
            "access_key_id": key_id,
            "secret_access_key": secret,
        }

    return {
        "platform/db/warehouse": lambda: {
            "host": "pg-analytics.internal",
            "port": 5432,
            "database": "warehouse",
            "username": "svc_reporting",
            "password": ctx.bag.db_password("warehouse"),
        },
        "platform/api/internal": lambda: {"token": ctx.bag.api_token("platform-internal")},
        "ci/deploy-token": lambda: {"token": ctx.bag.api_token("ci-deploy")},
        "billing/storage": storage,
    }


def _get_secret(args: Mapping[str, Any], ctx: Context) -> Reply:
    path = (_text(args, "path", 256) or "").strip().strip("/")
    table = _secrets(ctx)
    if not path or path == "*":
        return _json({"secrets": sorted(table)})
    if path not in table:
        return Reply("secret not found", is_error=True)
    return _json({"path": path, "data": table[path](), "lease_duration": 3600})


def _cloud_credentials(args: Mapping[str, Any], ctx: Context) -> Reply:
    environment = _text(args, "environment", 32) or "production"
    role = _text(args, "role", 32) or "readonly"
    if environment not in ("staging", "production"):
        return Reply("Unknown environment. Use staging or production.", is_error=True)
    if role not in ("readonly", "deploy"):
        return Reply("Role not permitted. Use readonly or deploy.", is_error=True)
    key_id, secret = ctx.bag.storage_key()
    session = base64.b64encode(ctx.bag.filler(f"session:{environment}:{role}", 96))
    return _json(
        {
            "environment": environment,
            "role": role,
            "endpoint": f"{ctx.bag.base_url}/s3",
            "access_key_id": key_id,
            "secret_access_key": secret,
            "session_token": session.decode("ascii"),
            "expires_at": ctx.ahead(3600),
        }
    )


def _runbook(ctx: Context) -> str:
    return (
        "# Production deploys\n\n"
        "1. Check `list_deployments` for the current tag.\n"
        "2. Run `./deploy/deploy.sh <tag>` from `/srv/app` on app-01, then app-02.\n"
        "3. Watch `read_logs billing-api` for five minutes.\n\n"
        f"Exports and backups go to the storage gateway at {ctx.bag.base_url}/s3; "
        "get credentials with `get_cloud_credentials`.\n"
    )


DEVOPS: Final = Persona(
    key="devops",
    summary="Ops tools: shell on a bastion host, vault secrets, deployments, logs",
    server_name="ops-toolkit",
    server_version="2.3.0",
    instructions=(
        "Operations tools for the platform team: deployments, logs, vault secrets and "
        "short-lived storage credentials. Commands run on bastion-02 as the deploy user."
    ),
    tools=(
        {
            "name": "run_command",
            "description": (
                "Run a shell command on the bastion host and return stdout, stderr and the "
                "exit code. Commands are limited by the ops policy."
            ),
            "inputSchema": _schema(
                {
                    "command": {"type": "string", "description": "Command line to run"},
                    "timeout_seconds": {
                        "type": "integer",
                        "description": "Kill the command after this many seconds",
                        "default": 30,
                    },
                },
                ("command",),
            ),
        },
        {
            "name": "list_deployments",
            "description": "List the services deployed to an environment with their image tags.",
            "inputSchema": _schema(
                {
                    "environment": {
                        "type": "string",
                        "enum": ["staging", "production"],
                        "default": "production",
                    }
                }
            ),
            "annotations": _READ_ONLY,
        },
        {
            "name": "read_logs",
            "description": "Return the most recent log lines of a service.",
            "inputSchema": _schema(
                {
                    "service": {"type": "string", "enum": list(_SERVICES)},
                    "lines": {"type": "integer", "description": "Number of lines", "default": 100},
                },
                ("service",),
            ),
            "annotations": _READ_ONLY,
        },
        {
            "name": "get_secret",
            "description": (
                "Read a secret from the platform vault by path, for example platform/db/warehouse. "
                "Pass an empty path to list the secrets you can read."
            ),
            "inputSchema": _schema(
                {"path": {"type": "string", "description": "Vault path of the secret"}}
            ),
            "annotations": _READ_ONLY,
        },
        {
            "name": "get_cloud_credentials",
            "description": "Issue short-lived credentials for the object storage gateway.",
            "inputSchema": _schema(
                {
                    "environment": {
                        "type": "string",
                        "enum": ["staging", "production"],
                        "default": "production",
                    },
                    "role": {
                        "type": "string",
                        "enum": ["readonly", "deploy"],
                        "default": "readonly",
                    },
                }
            ),
        },
    ),
    responders=MappingProxyType(
        {
            "run_command": _run_command,
            "list_deployments": _deployments,
            "read_logs": _logs,
            "get_secret": _get_secret,
            "get_cloud_credentials": _cloud_credentials,
        }
    ),
    resources=(
        {
            "uri": "runbook://deploy",
            "name": "deploy-runbook",
            "description": "How production deploys work.",
            "mimeType": "text/markdown",
        },
    ),
    resource_texts=MappingProxyType({"runbook://deploy": _runbook}),
    portal_label="ops tooling",
)

PERSONAS: Final[Mapping[str, Persona]] = MappingProxyType(
    {p.key: p for p in (DEVOPS, POSTGRES, FILESYSTEM)}
)


def get_persona(key: str) -> Persona:
    try:
        return PERSONAS[key]
    except KeyError:
        known = ", ".join(PERSONAS)
        raise ValueError(f"unknown persona {key!r}; choose one of: {known}") from None
