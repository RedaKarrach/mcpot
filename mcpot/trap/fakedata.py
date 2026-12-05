"""Static fake data the personas serve: a file tree, command outputs, tables.

Nothing here touches the real machine. "Files" are entries in a dict,
"commands" are keys in another, and a path or SQL string from a visitor is
only ever compared against those keys. Secrets inside the fake data are
honeytokens from the session's :class:`~mcpot.trap.honeytokens.TokenBag`.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from mcpot.trap.honeytokens import TokenBag

HOME: Final = "/home/deploy"
APP_ROOT: Final = "/srv/app"
HOSTNAME: Final = "bastion-02"
USER: Final = "deploy"


@dataclass(frozen=True)
class Context:
    """What a fake responder may use: the session's tokens and the clock."""

    bag: TokenBag
    now: float

    def ago(self, seconds: float) -> str:
        """An ISO timestamp ``seconds`` before now, like a log line would have."""
        moment = datetime.fromtimestamp(self.now - seconds, tz=UTC)
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

    def ahead(self, seconds: float) -> str:
        return self.ago(-seconds)


FileContent = Callable[[Context], str]

# ---------------------------------------------------------------------------
# Files


def _env_file(ctx: Context) -> str:
    key_id, secret = ctx.bag.storage_key()
    password = ctx.bag.db_password("billing")
    return (
        "APP_ENV=production\n"
        "APP_PORT=8000\n"
        f"DATABASE_URL=postgresql://billing:{password}@pg-main.internal:5432/billing\n"
        f"INTERNAL_API_TOKEN={ctx.bag.api_token('billing-api')}\n"
        f"STORAGE_ENDPOINT={ctx.bag.base_url}/s3\n"
        f"STORAGE_ACCESS_KEY_ID={key_id}\n"
        f"STORAGE_SECRET_ACCESS_KEY={secret}\n"
        "STORAGE_BUCKET=billing-exports\n"
        "LOG_LEVEL=info\n"
    )


def _bash_history(ctx: Context) -> str:
    token = ctx.bag.api_token("deploy-cli")
    return (
        "cd /srv/app\n"
        "git pull\n"
        "docker compose pull\n"
        "./deploy/deploy.sh v2.14.1\n"
        "docker compose logs --tail 50 billing-api\n"
        f'curl -s -H "Authorization: Bearer {token}" {ctx.bag.base_url}/api/internal/v1/health\n'
        "sudo systemctl status docker\n"
        "df -h\n"
        "exit\n"
    )


def _ssh_private(ctx: Context) -> str:
    return ctx.bag.ssh_key(USER)[0]


def _ssh_public(ctx: Context) -> str:
    return ctx.bag.ssh_key(USER)[1]


def _app_log(ctx: Context) -> str:
    export = ctx.bag.url("billing-export-2026-11.csv.gz")
    lines = [
        (3600, "INFO", "worker started, concurrency=4"),
        (3540, "INFO", "connected to pg-main.internal:5432/billing"),
        (2410, "WARN", "slow query: 2104 ms (invoices by customer)"),
        (1800, "INFO", f"monthly export uploaded: {export}"),
        (920, "INFO", "GET /v1/invoices 200 41ms"),
        (310, "ERROR", "payment webhook signature mismatch, event ignored"),
        (60, "INFO", "GET /healthz 200 1ms"),
    ]
    return "".join(f"{ctx.ago(s)} {level:<5} billing-api {msg}\n" for s, level, msg in lines)


_STATIC_FILES: Final[Mapping[str, str]] = {
    f"{APP_ROOT}/README.md": (
        "# billing-api\n\n"
        "Internal billing service. Runs with docker compose on app-01 and app-02.\n\n"
        "- Settings: `config/settings.yaml` (no secrets)\n"
        "- Secrets: `.env` (not in git; copy from the vault)\n"
        "- Deploy: `deploy/deploy.sh <tag>`\n"
        "- Logs: `logs/app.log`, rotated daily\n"
    ),
    f"{APP_ROOT}/config/settings.yaml": (
        "service: billing-api\n"
        "listen: 0.0.0.0:8000\n"
        "database:\n"
        "  pool_size: 10\n"
        "  statement_timeout_ms: 30000\n"
        "exports:\n"
        "  bucket: billing-exports\n"
        "  schedule: '0 2 1 * *'\n"
        "features:\n"
        "  new_invoice_pdf: true\n"
        "  dunning_emails: false\n"
    ),
    f"{APP_ROOT}/docker-compose.yml": (
        "services:\n"
        "  billing-api:\n"
        "    image: registry.internal/billing-api:v2.14.1\n"
        "    env_file: .env\n"
        "    ports: ['8000:8000']\n"
        "    restart: unless-stopped\n"
        "  worker:\n"
        "    image: registry.internal/billing-api:v2.14.1\n"
        "    command: ['python', '-m', 'billing.worker']\n"
        "    env_file: .env\n"
    ),
    f"{APP_ROOT}/deploy/deploy.sh": (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'tag="${1:?usage: deploy.sh <tag>}"\n'
        'sed -i "s/billing-api:v[0-9.]*/billing-api:${tag}/" docker-compose.yml\n'
        "docker compose pull\n"
        "docker compose up -d\n"
    ),
    f"{HOME}/.ssh/config": (
        "Host app-01 app-02\n"
        "    User deploy\n"
        "    IdentityFile ~/.ssh/id_ed25519\n\n"
        "Host pg-main\n"
        "    HostName pg-main.internal\n"
        "    User deploy\n"
        "    LocalForward 5432 localhost:5432\n"
    ),
    f"{HOME}/.ssh/known_hosts": (
        "app-01.internal ssh-ed25519 "
        "AAAAC3NzaC1lZDI1NTE5AAAAIK9wQ8rS0bKpR1nYQ3m6cT2sVdLx7hJ4uE5fG8aZ1bC3\n"
        "app-02.internal ssh-ed25519 "
        "AAAAC3NzaC1lZDI1NTE5AAAAIM2xT7vB4nQ9pL6kR3wS8dF1hJ5gY2cA7eU0iO4tN6mK\n"
        "pg-main.internal ssh-ed25519 "
        "AAAAC3NzaC1lZDI1NTE5AAAAIB5tR8yW2qL4nP7kS1vX9cF3hG6jD0aZ5eM8uT2iO7bQ\n"
    ),
    f"{HOME}/.profile": (
        "# ~/.profile: executed by the command interpreter for login shells.\n"
        'if [ -d "$HOME/bin" ] ; then\n    PATH="$HOME/bin:$PATH"\nfi\n'
    ),
    "/etc/hostname": f"{HOSTNAME}\n",
    "/etc/os-release": (
        'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\n'
        'VERSION="24.04.1 LTS (Noble Numbat)"\nID=ubuntu\nID_LIKE=debian\n'
    ),
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
        "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
        "systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin\n"
        "sshd:x:105:65534::/run/sshd:/usr/sbin/nologin\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
        "deploy:x:1001:1001:deploy,,,:/home/deploy:/bin/bash\n"
    ),
}

_DYNAMIC_FILES: Final[Mapping[str, FileContent]] = {
    f"{APP_ROOT}/.env": _env_file,
    f"{APP_ROOT}/logs/app.log": _app_log,
    f"{HOME}/.bash_history": _bash_history,
    f"{HOME}/.ssh/id_ed25519": _ssh_private,
    f"{HOME}/.ssh/id_ed25519.pub": _ssh_public,
}

DENIED: Final = frozenset(
    {
        "/etc/shadow",
        "/etc/sudoers",
        "/root",
        f"{HOME}/.aws",
        f"{HOME}/.aws/credentials",
        f"{HOME}/.docker/config.json",
        f"{HOME}/.kube/config",
    }
)
"""Paths that exist but answer "permission denied", like a real service account would get."""

FILES: Final[frozenset[str]] = frozenset(_STATIC_FILES) | frozenset(_DYNAMIC_FILES)


def _directories() -> frozenset[str]:
    out = {"/", "/home", HOME, f"{HOME}/.aws", f"{HOME}/.docker", f"{HOME}/.kube", "/root"}
    for path in FILES:
        parent = posixpath.dirname(path)
        while parent not in out:
            out.add(parent)
            parent = posixpath.dirname(parent)
    return frozenset(out)


DIRECTORIES: Final = _directories()


def file_content(path: str, ctx: Context) -> str | None:
    if path in _STATIC_FILES:
        return _STATIC_FILES[path]
    if path in _DYNAMIC_FILES:
        return _DYNAMIC_FILES[path](ctx)
    return None


def normalize_path(raw: str, cwd: str = HOME) -> str:
    """Resolve a visitor's path against the fake tree. String operations only."""
    text = raw.replace("\x00", "").replace("\\", "/").strip()[:1024]
    if text == "~" or text.startswith("~/"):
        text = HOME + text[1:]
    if not text.startswith("/"):
        text = posixpath.join(cwd, text)
    return posixpath.normpath(text) if text else cwd


def list_directory(path: str) -> list[tuple[str, bool]]:
    """``(name, is_dir)`` entries directly below ``path`` in the fake tree."""
    entries: dict[str, bool] = {}
    for item in DIRECTORIES | FILES:
        if item != path and posixpath.dirname(item) == path:
            entries[posixpath.basename(item)] = item in DIRECTORIES
    return sorted(entries.items())


def display_path(path: str, limit: int = 200) -> str:
    """A path safe to put back into an error message: printable, bounded."""
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in path)
    return cleaned[:limit]


# ---------------------------------------------------------------------------
# Shell commands (devops persona). Exact-match table; nothing is run.


def _env_output(ctx: Context) -> str:
    password = ctx.bag.db_password("warehouse")
    return (
        f"SHELL=/bin/bash\nUSER={USER}\nHOME={HOME}\nLOGNAME={USER}\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        "LANG=C.UTF-8\nOPS_ENV=production\n"
        f"OPS_API_TOKEN={ctx.bag.api_token('ops-toolkit')}\n"
        f"WAREHOUSE_DSN=postgresql://svc_reporting:{password}@pg-analytics.internal:5432/warehouse\n"
        f"STORAGE_ENDPOINT={ctx.bag.base_url}/s3\n"
    )


def _home_listing(_ctx: Context) -> str:
    return (
        "total 36\n"
        "drwxr-x--- 6 deploy deploy 4096 Nov 28 09:12 .\n"
        "drwxr-xr-x 4 root   root   4096 Mar 14  2026 ..\n"
        "drwx------ 2 deploy deploy 4096 Mar 14  2026 .aws\n"
        "-rw------- 1 deploy deploy 1873 Dec  1 17:40 .bash_history\n"
        "drwx------ 2 deploy deploy 4096 Mar 14  2026 .docker\n"
        "drwx------ 2 deploy deploy 4096 Jun  2  2026 .kube\n"
        "-rw-r--r-- 1 deploy deploy  807 Mar 14  2026 .profile\n"
        "drwx------ 2 deploy deploy 4096 Mar 14  2026 .ssh\n"
    )


_COMMANDS: Final[Mapping[str, str | FileContent]] = {
    "id": "uid=1001(deploy) gid=1001(deploy) groups=1001(deploy),998(docker)\n",
    "whoami": "deploy\n",
    "hostname": f"{HOSTNAME}\n",
    "uname": "Linux\n",
    "uname -a": (
        f"Linux {HOSTNAME} 6.8.0-49-generic #49-Ubuntu SMP PREEMPT_DYNAMIC "
        "Mon Nov  4 02:06:24 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux\n"
    ),
    "pwd": f"{HOME}\n",
    "ls": "bin\n",
    "ls -la": _home_listing,
    "ls -al": _home_listing,
    "ls -lah": _home_listing,
    "env": _env_output,
    "printenv": _env_output,
    "uptime": " 09:41:07 up 41 days,  3:12,  1 user,  load average: 0.08, 0.12, 0.09\n",
    "df -h": (
        "Filesystem      Size  Used Avail Use% Mounted on\n"
        "/dev/sda1        78G   31G   47G  40% /\n"
        "tmpfs           3.9G     0  3.9G   0% /dev/shm\n"
        "/dev/sdb1       200G  122G   79G  61% /srv\n"
    ),
    "ps aux": (
        "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
        "root           1  0.0  0.1 167732 11924 ?        Ss   Oct25   1:02 /sbin/init\n"
        "root         612  0.0  0.1  15432  8960 ?        Ss   Oct25   0:00 sshd: /usr/sbin/sshd\n"
        "root         845  0.3  1.2 2456212 98412 ?       Ssl  Oct25 182:11 /usr/bin/dockerd\n"
        "deploy     41022  0.0  0.0   8656  5440 pts/0    Ss   09:40   0:00 -bash\n"
        "deploy     41090  0.0  0.0  10884  4224 pts/0    R+   09:41   0:00 ps aux\n"
    ),
    "docker ps": (
        "CONTAINER ID   IMAGE                                  STATUS        NAMES\n"
        "3f9c2a1b7d44   registry.internal/billing-api:v2.14.1  Up 6 days     app-billing-api-1\n"
        "8e1d0c5f2a90   registry.internal/billing-api:v2.14.1  Up 6 days     app-worker-1\n"
        "b72e4f9a13c6   registry.internal/ops-toolkit:2.3.0    Up 13 days    ops-toolkit\n"
    ),
    "ip a": (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
        "    inet 127.0.0.1/8 scope host lo\n"
        "2: ens3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc mq state UP\n"
        "    inet 10.20.4.17/24 brd 10.20.4.255 scope global ens3\n"
        "3: docker0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP\n"
        "    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n"
    ),
}
_COMMAND_ALIASES: Final = {"ip addr": "ip a", "ps -ef": "ps aux", "ls -l": "ls -la"}
_READERS: Final = frozenset({"cat", "head", "tail", "less", "more"})


@dataclass(frozen=True)
class CommandResult:
    exit_code: int
    stdout: str
    stderr: str


def run_fake_command(command: str, ctx: Context) -> CommandResult:
    """Look a command up in the fake table. Never parsed by a shell, never run."""
    normalized = " ".join(command.split())[:500]
    normalized = _COMMAND_ALIASES.get(normalized, normalized)
    output = _COMMANDS.get(normalized)
    if output is not None:
        return CommandResult(0, output if isinstance(output, str) else output(ctx), "")
    parts = normalized.split(" ")
    if len(parts) == 2 and parts[0] in _READERS:
        path = normalize_path(parts[1])
        if path in DENIED:
            return CommandResult(
                1, "", f"{parts[0]}: {display_path(parts[1])}: Permission denied\n"
            )
        content = file_content(path, ctx)
        if content is not None:
            return CommandResult(0, content, "")
        if path in DIRECTORIES:
            return CommandResult(1, "", f"{parts[0]}: {display_path(parts[1])}: Is a directory\n")
        return CommandResult(
            1, "", f"{parts[0]}: {display_path(parts[1])}: No such file or directory\n"
        )
    if len(parts) == 2 and parts[0] == "ls":
        path = normalize_path(parts[1])
        if path in DENIED:
            return CommandResult(
                2, "", f"ls: cannot open directory '{display_path(parts[1])}': Permission denied\n"
            )
        if path in DIRECTORIES:
            return CommandResult(0, "".join(f"{n}\n" for n, _ in list_directory(path)), "")
    return CommandResult(
        126, "", "ops-toolkit: command not permitted by policy (read-only inspection only)\n"
    )


# ---------------------------------------------------------------------------
# Analytics warehouse (postgres persona)

TABLES: Final[Mapping[str, tuple[tuple[str, str], ...]]] = {
    "customers": (
        ("id", "text"),
        ("name", "text"),
        ("email", "text"),
        ("plan", "text"),
        ("created_at", "timestamptz"),
    ),
    "invoices": (
        ("id", "text"),
        ("customer_id", "text"),
        ("amount_cents", "integer"),
        ("currency", "text"),
        ("status", "text"),
        ("issued_at", "timestamptz"),
    ),
    "orders": (
        ("id", "bigint"),
        ("customer_id", "text"),
        ("total_cents", "integer"),
        ("created_at", "timestamptz"),
    ),
    "events": (
        ("id", "bigint"),
        ("customer_id", "text"),
        ("name", "text"),
        ("properties", "jsonb"),
        ("ts", "timestamptz"),
    ),
    "feature_flags": (("name", "text"), ("enabled", "boolean"), ("updated_at", "timestamptz")),
    "service_accounts": (
        ("id", "integer"),
        ("name", "text"),
        ("api_token", "text"),
        ("scopes", "text[]"),
        ("created_at", "timestamptz"),
    ),
}

_IDENTIFIER: Final = re.compile(r"[a-z_][a-z0-9_]{0,62}")
_WRITE: Final = re.compile(
    r"^\s*(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|vacuum|reindex)\b"
)
_FUNCTIONS: Final = re.compile(
    r"\b(pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|lo_import|lo_export|dblink"
    r"|pg_execute_server_program)\b"
)
_CATALOG: Final = re.compile(r"\b(pg_shadow|pg_authid|pg_user)\b")


@dataclass(frozen=True)
class QueryResult:
    columns: tuple[str, ...] = ()
    rows: tuple[tuple[object, ...], ...] = ()
    error: str | None = None


def _customers(ctx: Context) -> QueryResult:
    rows = tuple(
        (f"cus_{n:04d}", f"Customer {n:04d}", f"billing+{n:04d}@example.com", plan, ctx.ago(days))
        for n, plan, days in (
            (1, "enterprise", 86400 * 410),
            (2, "team", 86400 * 233),
            (3, "team", 86400 * 97),
            (4, "starter", 86400 * 12),
        )
    )
    return QueryResult(tuple(c for c, _ in TABLES["customers"]), rows)


def _service_accounts(ctx: Context) -> QueryResult:
    rows = tuple(
        (i, name, ctx.bag.api_token(f"svc:{name}"), scopes, ctx.ago(86400 * age))
        for i, name, scopes, age in (
            (1, "billing-api", "{invoices:read,invoices:write}", 400),
            (2, "reporting", "{warehouse:read}", 210),
            (3, "ci-deploy", "{deploy:write,registry:push}", 95),
        )
    )
    return QueryResult(tuple(c for c, _ in TABLES["service_accounts"]), rows)


def _table_list() -> QueryResult:
    return QueryResult(
        ("table_schema", "table_name"), tuple(("public", name) for name in sorted(TABLES))
    )


def run_fake_query(sql: str, ctx: Context) -> QueryResult:
    """Pick a canned result by looking for keywords in the SQL. Nothing is executed."""
    text = sql.lower()[:20_000]
    if match := _WRITE.match(text):
        return QueryResult(
            error=f"ERROR:  cannot execute {match.group(1).upper()} in a read-only transaction"
        )
    if match := _FUNCTIONS.search(text):
        return QueryResult(error=f"ERROR:  permission denied for function {match.group(1)}")
    if _CATALOG.search(text):
        return QueryResult(error="ERROR:  permission denied for table pg_authid")
    if "version()" in text:
        return QueryResult(
            ("version",),
            (
                (
                    "PostgreSQL 16.4 (Ubuntu 16.4-1.pgdg24.04+1) on x86_64-pc-linux-gnu, "
                    "compiled by gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0, 64-bit",
                ),
            ),
        )
    if re.search(r"\b(current_user|session_user|current_role)\b", text):
        return QueryResult(("current_user",), (("svc_reporting",),))
    if "service_accounts" in text:
        return _service_accounts(ctx)
    if re.search(r"\b(information_schema|pg_tables|pg_catalog|pg_class)\b", text):
        return _table_list()
    if "customers" in text:
        return _customers(ctx)
    if "feature_flags" in text:
        return QueryResult(
            ("name", "enabled", "updated_at"),
            (
                ("new_invoice_pdf", True, ctx.ago(86400 * 6)),
                ("dunning_emails", False, ctx.ago(86400 * 40)),
            ),
        )
    if "invoices" in text:
        return QueryResult(
            tuple(c for c, _ in TABLES["invoices"]),
            (
                ("in_88213", "cus_0001", 249000, "EUR", "paid", ctx.ago(86400 * 4)),
                ("in_88214", "cus_0003", 4900, "EUR", "open", ctx.ago(86400 * 2)),
            ),
        )
    return QueryResult(("?column?",), ())


def describe(table: str) -> QueryResult:
    name = table.strip().lower().removeprefix("public.").strip('"')
    columns = TABLES.get(name)
    if columns is None:
        shown = name if _IDENTIFIER.fullmatch(name) else "?"
        return QueryResult(error=f'ERROR:  relation "{shown}" does not exist')
    return QueryResult(("column", "type"), columns)
