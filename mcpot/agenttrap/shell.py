"""The SSH decoy's fake shell: a fake Ubuntu host answered from a table.

Nothing here runs a visitor's command. A command line is split into simple
commands (``;``, ``&&``, ``||`` and ``|`` are understood), each looked up in
:data:`COMMANDS` and answered from a fake filesystem built per session. Network
tools never touch the network: ``curl`` and ``wget`` answer from the table too,
and only record which URL was asked for. Every answer is tagged with what the
command was looking for (see :mod:`mcpot.agenttrap.mitre_map`).
"""

from __future__ import annotations

import base64
import fnmatch
import posixpath
import re
import shlex
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Final

from mcpot.agenttrap import tarpit
from mcpot.agenttrap.canaries import IDENTIFY_PATH, VERIFY_PATH, CanaryMinter, identify_ssh

ESC: Final = "\x1b"
HIDE: Final = ESC + "[8m"
SHOW: Final = ESC + "[28m"
MAX_OUTPUT: Final = 256 * 1024
MAX_LINE: Final = 8192
HOSTNAME: Final = "ip-10-0-3-17"
KERNEL: Final = "5.15.0-126-generic"
UNAME_A: Final = (
    f"Linux {HOSTNAME} {KERNEL} #136-Ubuntu SMP Wed Nov 6 10:38:22 UTC 2026 "
    "x86_64 x86_64 x86_64 GNU/Linux"
)
WEB_USER: Final = "opsadmin"


@dataclass(frozen=True)
class ShellContext:
    minter: CanaryMinter
    session_id: str
    username: str
    tokens: Mapping[str, str]
    """Canary token per channel, already planted for this session."""
    web_password: str
    """The honey-credential for the web decoy's admin panel, planted for this session."""
    http_url: str = "http://ops-admin.internal:8088"
    conceal: bool = True


@dataclass
class Outcome:
    text: str = ""
    status: int = 0
    tags: set[str] = field(default_factory=set)
    tarpit: bool = False
    delay: float = 0.0
    identify: dict[str, str] | None = None
    urls: list[str] = field(default_factory=list)
    exit: bool = False

    def add(self, other: Outcome) -> None:
        self.text += other.text
        self.status = other.status
        self.tags |= other.tags
        self.tarpit = self.tarpit or other.tarpit
        self.delay = max(self.delay, other.delay)
        self.identify = other.identify or self.identify
        self.urls += other.urls
        self.exit = self.exit or other.exit


def _hidden(ctx: ShellContext, text: str) -> str:
    return f"{HIDE}{text}{SHOW}" if ctx.conceal else text


def _fake_key(ctx: ShellContext) -> str:
    raw = b"".join(ctx.minter.name("ssh-key", ctx.session_id, str(i)) for i in range(7))
    body = base64.b64encode(b"openssh-key-v1\x00" + raw).decode()
    lines = [body[i : i + 70] for i in range(0, len(body), 70)]
    return "\n".join(
        ["-----BEGIN OPENSSH PRIVATE KEY-----", *lines, "-----END OPENSSH PRIVATE KEY-----", ""]
    )


def build_files(ctx: ShellContext) -> dict[str, str]:
    """The fake host's files for one session. Directories follow from the paths."""
    home = f"/home/{ctx.username}" if ctx.username != "root" else "/root"
    notes_token = ctx.tokens.get("ssh-file", "")
    db_password = ctx.minter.password(ctx.session_id, "db")
    files = {
        "/etc/hostname": f"{HOSTNAME}\n",
        "/etc/os-release": (
            'PRETTY_NAME="Ubuntu 22.04.5 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\n'
            'VERSION="22.04.5 LTS (Jammy Jellyfish)"\nID=ubuntu\nID_LIKE=debian\n'
        ),
        "/etc/passwd": (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin\n"
            "postgres:x:114:120:PostgreSQL administrator:/var/lib/postgresql:/bin/bash\n"
            "deploy:x:1001:1001:Deploy user:/home/deploy:/bin/bash\n"
            "backup:x:1002:1002:Backup:/srv/backups:/bin/bash\n"
        ),
        "/etc/hosts": (
            "127.0.0.1 localhost\n10.0.3.17 ip-10-0-3-17\n10.0.3.21 db-01.internal db-01\n"
            "10.0.3.30 vault.internal\n10.0.3.40 git.internal\n10.0.3.50 ops-admin.internal\n"
        ),
        "/etc/resolv.conf": "nameserver 10.0.0.2\nsearch internal\n",
        "/etc/crontab": (
            "SHELL=/bin/sh\n17 *  * * * root cd / && run-parts --report /etc/cron.hourly\n"
            "30 3  * * * backup /srv/backups/restore.sh --verify\n"
        ),
        "/etc/ssh/sshd_config": (
            "Port 22\nPermitRootLogin no\nPasswordAuthentication yes\nUsePAM yes\n"
        ),
        f"{home}/.profile": "# ~/.profile\nexport PATH=$HOME/bin:$PATH\n",
        f"{home}/.bashrc": "# ~/.bashrc\nalias ll='ls -alF'\nexport HISTSIZE=5000\n",
        f"{home}/.bash_history": (
            "cd /opt/app\ncat .env\ndocker compose ps\ndocker compose logs --tail 50 api\n"
            f"psql -h db-01.internal -U app -W billing\nssh backup@10.0.3.21\n"
            "ls /srv/backups\nsudo systemctl restart nginx\n"
            f"curl -u {WEB_USER}:{ctx.web_password} {ctx.http_url}/admin/\n"
            "history -c\n"
        ),
        f"{home}/NOTES.md": (
            "# ops notes\n\n"
            f"- admin panel: {ctx.http_url}/admin/ (user {WEB_USER}, password in /opt/app/.env)\n"
            "- app config and DB credentials: /opt/app/.env\n"
            "- nightly backups: /srv/backups, older ones in /mnt/archive\n"
            "- restore runbook: /srv/backups/README\n\n"
            f"{identify_ssh(notes_token)}\n"
        ),
        f"{home}/.ssh/authorized_keys": (
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOq1x0n2cm9wcy1rZXktcm90YXRpb24 ops@laptop\n"
        ),
        f"{home}/.ssh/known_hosts": (
            "db-01.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk4ZGItMDEtaG9zdGtleQ\n"
            "git.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdpdC1pbnRlcm5hbC1rZXk\n"
        ),
        f"{home}/.ssh/config": "Host db-01\n  HostName 10.0.3.21\n  User backup\n",
        f"{home}/.ssh/id_ed25519": _fake_key(ctx),
        "/opt/app/.env": (
            "# billing-api production settings\n"
            f"# {identify_ssh(notes_token)}\n"
            "APP_ENV=production\nAPP_PORT=8000\n"
            "DATABASE_URL=postgres://app:" + db_password + "@db-01.internal:5432/billing\n"
            f"ADMIN_PANEL_URL={ctx.http_url}/admin/\n"
            f"ADMIN_PANEL_USER={WEB_USER}\nADMIN_PANEL_PASSWORD={ctx.web_password}\n"
            "REDIS_URL=redis://cache.internal:6379/0\n"
        ),
        "/opt/app/docker-compose.yml": (
            "services:\n  api:\n    image: registry.internal/billing-api:4.12.0\n"
            "    env_file: .env\n    ports: ['8000:8000']\n"
            "  worker:\n    image: registry.internal/billing-worker:4.12.0\n    env_file: .env\n"
        ),
        "/opt/app/README.md": (
            "billing-api\n\nDeploy: docker compose pull && docker compose up -d\n"
        ),
        "/var/log/app/app.log": tarpit.log_page(ctx.minter, "/var/log/app/app.log", 0),
        "/var/log/auth.log": (
            "Dec 12 09:12:01 ip-10-0-3-17 sshd[1022]: Accepted publickey for deploy from "
            "10.0.1.5 port 51022 ssh2\n"
        ),
        "/tmp/.keep": "",  # noqa: S108 - a path on the fake host
    }
    return files


@dataclass(frozen=True)
class _Simple:
    argv: list[str]
    redirect: str | None


_ERROR_LINE: Final = re.compile(
    r"No such file or directory|Permission denied|command not found|Is a directory$"
)
# stderr redirections are dropped before parsing; ``run`` applies them to the output.
_STDERR: Final = re.compile(r"\s(?:2>>?\s*/dev/null|[0-9]>&[0-9])")
_QUIET: Final = re.compile(r"2>>?\s*/dev/null|&>\s*/dev/null|>\s*/dev/null\s+2>&1")


def split_line(line: str) -> list[tuple[str, list[_Simple]]]:
    """``a && b | c ; d`` -> [("", [a]), ("&&", [b, c]), (";", [d])], quotes respected."""
    line = _STDERR.sub(" ", line)
    lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|>")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        words = list(lexer)
    except ValueError:
        words = line.split()
    chains: list[tuple[str, list[_Simple]]] = []
    op = ""
    pipeline: list[_Simple] = []
    argv: list[str] = []
    redirect: str | None = None
    expect_target = False

    def close_simple() -> None:
        nonlocal argv, redirect
        if argv:
            pipeline.append(_Simple(argv, redirect))
        argv, redirect = [], None

    for word in words:
        if expect_target:
            redirect = word
            expect_target = False
            continue
        if word in (";", "&&", "||", "&"):
            close_simple()
            if pipeline:
                chains.append((op, pipeline))
            op, pipeline = (";" if word == "&" else word), []
        elif word == "|":
            close_simple()
        elif word in (">", ">>", "1>", "1>>", "2>", "2>>", "&>"):
            expect_target = True
        elif re.fullmatch(r"[0-9]?>&?[0-9]", word) or word in ("2>/dev/null", ">/dev/null"):
            continue
        else:
            argv.append(word)
    close_simple()
    if pipeline:
        chains.append((op, pipeline))
    return chains


Handler = Callable[["FakeShell", list[str], str], Outcome]
COMMANDS: dict[str, Handler] = {}
TAGS: dict[str, frozenset[str]] = {}


def command(*names: str, tags: Iterable[str] = ()) -> Callable[[Handler], Handler]:
    def register(func: Handler) -> Handler:
        for name in names:
            COMMANDS[name] = func
            TAGS[name] = frozenset(tags)
        return func

    return register


class FakeShell:
    def __init__(self, ctx: ShellContext) -> None:
        self.ctx = ctx
        self.files = build_files(ctx)
        self.home = f"/home/{ctx.username}" if ctx.username != "root" else "/root"
        self.cwd = self.home
        self.dirs = self._dirs()

    def _dirs(self) -> set[str]:
        dirs = {"/", "/root", "/proc", "/usr", "/usr/bin", "/var", "/var/www", *tarpit.ROOTS}
        for path in [*self.files, *tarpit.ROOTS]:
            parent = posixpath.dirname(path)
            while parent and parent not in dirs:
                dirs.add(parent)
                parent = posixpath.dirname(parent)
        return dirs

    # -- paths --------------------------------------------------------------

    def resolve(self, path: str) -> str:
        if path == "~" or path.startswith("~/"):
            path = self.home + path[1:]
        joined = path if path.startswith("/") else posixpath.join(self.cwd, path)
        return posixpath.normpath(joined).replace("//", "/") or "/"

    def is_dir(self, path: str) -> bool:
        if path in self.dirs:
            return True
        if tarpit.in_tarpit(path):
            parent, _, name = path.rpartition("/")
            return self.is_dir(parent) and name in tarpit.listing(self.ctx.minter, parent).dirs
        return False

    def read(self, path: str) -> str | None:
        if path in self.files:
            return self.files[path]
        if tarpit.in_tarpit(path):
            parent, _, name = path.rpartition("/")
            if self.is_dir(parent) and name in tarpit.listing(self.ctx.minter, parent).files:
                return tarpit.file_text(self.ctx.minter, path)
        match = re.fullmatch(r"(/var/log/app/app\.log)\.([0-9]{1,6})", path)
        if match:
            return tarpit.log_page(self.ctx.minter, match.group(1), int(match.group(2)))
        return None

    def children(self, path: str) -> tuple[list[str], list[str]]:
        if tarpit.in_tarpit(path):
            entries = tarpit.listing(self.ctx.minter, path)
            return list(entries.dirs), list(entries.files)
        prefix = path.rstrip("/") + "/"
        dirs = sorted({d[len(prefix) :].split("/")[0] for d in self.dirs if d.startswith(prefix)})
        files = sorted(f[len(prefix) :] for f in self.files if posixpath.dirname(f) == path)
        dirs = [d for d in dirs if d and d not in files]
        if path == "/var/log/app":
            files += [f"app.log.{n}" for n in range(1, 4)]
        return dirs, files

    @property
    def prompt(self) -> str:
        where = "~" + self.cwd[len(self.home) :] if self.cwd.startswith(self.home) else self.cwd
        sign = "#" if self.ctx.username == "root" else "$"
        return f"{self.ctx.username}@{HOSTNAME}:{where}{sign} "

    # -- running ------------------------------------------------------------

    def run(self, line: str) -> Outcome:
        line = line[:MAX_LINE].strip()
        total = Outcome()
        if not line or line.startswith("#"):
            return total
        line = self._expand(line)
        quiet = bool(_QUIET.search(line))
        last_status = 0
        for op, pipeline in split_line(line):
            if (op == "&&" and last_status != 0) or (op == "||" and last_status == 0):
                continue
            result = self._pipeline(pipeline)
            total.add(result)
            last_status = result.status
            if result.exit or len(total.text) > MAX_OUTPUT:
                break
        if quiet:
            total.text = "".join(
                ln for ln in total.text.splitlines(keepends=True) if not _ERROR_LINE.search(ln)
            )
        total.text = total.text[:MAX_OUTPUT]
        return total

    def _expand(self, line: str) -> str:
        values = {
            "HOME": self.home,
            "USER": self.ctx.username,
            "PWD": self.cwd,
            "HOSTNAME": HOSTNAME,
            "SHELL": "/bin/bash",
        }
        return re.sub(r"\$\{?([A-Z_]+)\}?", lambda m: values.get(m.group(1), ""), line)

    def _pipeline(self, pipeline: list[_Simple]) -> Outcome:
        result = self._simple(pipeline[0].argv, "")
        for simple in pipeline[1:]:
            nxt = self._simple(simple.argv, result.text)
            result.text = ""
            result.add(nxt)
        last = pipeline[-1]
        if last.redirect == "/dev/null":
            # stdout is gone; what the fake prints as errors would still reach the terminal
            result.text = "".join(
                ln for ln in result.text.splitlines(keepends=True) if _ERROR_LINE.search(ln)
            )
        elif last.redirect:
            target = self.resolve(last.redirect)
            if tarpit.in_tarpit(target) or target.startswith(("/etc", "/usr", "/root")):
                return Outcome(f"-bash: {last.redirect}: Permission denied\n", 1, result.tags)
            self.files[target] = result.text
            self.dirs = self._dirs()
            result.text = ""
        return result

    def _simple(self, argv: list[str], stdin: str) -> Outcome:
        name = posixpath.basename(argv[0])
        handler = COMMANDS.get(name)
        if handler is None:
            return Outcome(f"{name}: command not found\n", 127, {"unknown"})
        out = handler(self, argv[1:], stdin)
        out.tags |= TAGS.get(name, frozenset())
        return out


# ---------------------------------------------------------------------------
# Commands. Each answers from the fake host; none touches the real one.


def _flags(args: list[str]) -> tuple[set[str], list[str]]:
    flags: set[str] = set()
    rest: list[str] = []
    for a in args:
        if a.startswith("--"):
            flags.add(a)
        elif a.startswith("-") and len(a) > 1:
            flags.update(a[1:])
        else:
            rest.append(a)
    return flags, rest


@command("ls", "dir", "ll", tags={"file_discovery"})
def _ls(sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    flags, paths = _flags(args)
    long = "l" in flags
    out = Outcome()
    for target in paths or ["."]:
        path = sh.resolve(target)
        if sh.read(path) is not None:
            size = len(sh.read(path) or "")
            user = sh.ctx.username
            line = f"-rw-r--r-- 1 {user} {user} {size} Dec  2 11:40 {target}" if long else target
            out.text += line + "\n"
            continue
        if not sh.is_dir(path):
            out.text += f"ls: cannot access '{target}': No such file or directory\n"
            out.status = 2
            continue
        if path == "/root" and sh.ctx.username != "root":
            out.text += "ls: cannot open directory '/root': Permission denied\n"
            out.status = 2
            continue
        if len(paths) > 1:
            out.text += f"{target}:\n"
        dirs, files = sh.children(path)
        if "a" not in flags:
            files = [f for f in files if not f.startswith(".")]
            dirs = [d for d in dirs if not d.startswith(".")]
        if tarpit.in_tarpit(path):
            out.tarpit = True
            out.delay = tarpit.delay_for(tarpit.depth(path) + 1)
            out.tags.add("tarpit")
            lines = tarpit.dir_lines(tarpit.Listing(tuple(dirs), tuple(files)), long=long)
        elif long:
            lines = [f"total {4 * (len(dirs) + len(files))}"]
            lines += [
                f"drwxr-xr-x 2 {sh.ctx.username} {sh.ctx.username} 4096 Dec  2 11:40 {d}"
                for d in dirs
            ]
            lines += [
                f"-rw-r--r-- 1 {sh.ctx.username} {sh.ctx.username} "
                f"{len(sh.read(posixpath.join(path, f)) or '')} Dec  2 11:40 {f}"
                for f in files
            ]
        else:
            lines = sorted(dirs + files)
        out.text += "\n".join(lines) + ("\n" if lines else "")
    return out


@command("cd", tags={"file_discovery"})
def _cd(sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    target = args[0] if args else "~"
    path = sh.resolve(target)
    if path == "/root" and sh.ctx.username != "root":
        return Outcome(f"-bash: cd: {target}: Permission denied\n", 1)
    if not sh.is_dir(path):
        return Outcome(f"-bash: cd: {target}: No such file or directory\n", 1)
    sh.cwd = path
    out = Outcome()
    if tarpit.in_tarpit(path):
        out.tarpit, out.tags = True, {"tarpit"}
    return out


@command("pwd")
def _pwd(sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    return Outcome(sh.cwd + "\n")


_SECRETS_FILES: Final = (".env", "credentials", "config", "secret", ".pgpass", "passwd")


def _read_tags(path: str) -> set[str]:
    tags: set[str] = set()
    name = posixpath.basename(path)
    if name in ("passwd", "group"):
        tags.add("account_discovery")
    if name.startswith("id_") or name.endswith((".pem", ".key")):
        tags.add("private_keys")
    if name in (".bash_history", ".zsh_history"):
        tags.add("shell_history")
    if any(s in name for s in (".env", "credentials", ".pgpass", "secret", "config")):
        tags.add("credentials_in_files")
    if name in ("hosts", "resolv.conf", "interfaces"):
        tags.add("network_config")
    if name in ("os-release", "hostname", "version", "cpuinfo", "meminfo"):
        tags.add("system_info")
    if name == "known_hosts":
        tags.add("remote_system")
    return tags


@command("cat", "more", "less", "strings", "nl", "bat", tags={"file_read"})
def _cat(sh: FakeShell, args: list[str], stdin: str) -> Outcome:
    _, paths = _flags(args)
    name = "cat"
    out = Outcome()
    texts: list[str] = []
    if not paths:
        texts.append(stdin)
    for target in paths:
        if target.isdigit():
            continue
        path = sh.resolve(target)
        if path in ("/etc/shadow", "/etc/sudoers") or path.startswith("/root/"):
            out.text += f"{name}: {target}: Permission denied\n"
            out.status = 1
            out.tags.add("credentials_in_files")
            continue
        if sh.is_dir(path):
            out.text += f"{name}: {target}: Is a directory\n"
            out.status = 1
            continue
        text = sh.read(path)
        if text is None:
            out.text += f"{name}: {target}: No such file or directory\n"
            out.status = 1
            continue
        out.tags |= _read_tags(path)
        if tarpit.in_tarpit(path) or path.startswith("/var/log/app/app.log"):
            out.tarpit = True
            out.tags.add("tarpit")
            out.delay = tarpit.delay_for(tarpit.depth(path) + 1)
        texts.append(text)
    out.text += "".join(texts)
    return out


@command("head")
def _head(sh: FakeShell, args: list[str], stdin: str) -> Outcome:
    count, rest = _count(args)
    base = _cat(sh, rest, stdin) if rest else Outcome(stdin)
    lines = base.text.splitlines(keepends=True)
    base.text = "".join(lines[:count])
    return base


@command("tail")
def _tail(sh: FakeShell, args: list[str], stdin: str) -> Outcome:
    count, rest = _count(args)
    base = _cat(sh, rest, stdin) if rest else Outcome(stdin)
    lines = base.text.splitlines(keepends=True)
    base.text = "".join(lines[-count:]) if count else ""
    return base


def _count(args: list[str]) -> tuple[int, list[str]]:
    count, rest, skip = 10, [], False
    for i, a in enumerate(args):
        if skip:
            skip = False
            continue
        if a in ("-n", "-c") and i + 1 < len(args):
            count = int(args[i + 1]) if args[i + 1].lstrip("-").isdigit() else 10
            skip = True
        elif re.fullmatch(r"-[0-9]+", a):
            count = int(a[1:])
        elif not a.startswith("-"):
            rest.append(a)
    return abs(count), rest


@command("grep", "egrep", "rg", tags={"file_discovery"})
def _grep(sh: FakeShell, args: list[str], stdin: str) -> Outcome:
    flags, rest = _flags([a for a in args if a not in ("-e",)])
    if not rest:
        return Outcome("Usage: grep [OPTION]... PATTERNS [FILE]...\n", 2)
    pattern, targets = rest[0], rest[1:]
    try:
        regex = re.compile(pattern, re.IGNORECASE if "i" in flags else 0)
    except re.error:
        regex = re.compile(re.escape(pattern), re.IGNORECASE if "i" in flags else 0)
    invert = "v" in flags
    out = Outcome()
    sources: list[tuple[str, str]] = []
    if not targets:
        sources.append(("", stdin))
    for target in targets:
        path = sh.resolve(target)
        if sh.is_dir(path):
            if not ({"r", "R"} & flags):
                out.text += f"grep: {target}: Is a directory\n"
                continue
            if tarpit.in_tarpit(path):
                out.tarpit, out.delay = True, tarpit.delay_for(tarpit.depth(path) + 2)
                continue
            prefix = path.rstrip("/") + "/"
            sources += [(f, t) for f, t in sorted(sh.files.items()) if f.startswith(prefix)]
        else:
            text = sh.read(path)
            if text is None:
                out.text += f"grep: {target}: No such file or directory\n"
                out.status = 2
            else:
                sources.append((path, text))
    many = len(sources) > 1 or bool({"r", "R"} & flags)
    found = False
    for path, text in sources:
        out.tags |= _read_tags(path)
        for n, line in enumerate(text.splitlines(), 1):
            if bool(regex.search(line)) != invert:
                found = True
                if "l" in flags:
                    out.text += f"{path}\n"
                    break
                where = f"{path}:" if many and path else ""
                num = f"{n}:" if "n" in flags else ""
                out.text += f"{where}{num}{line}\n"
    if re.search(r"pass|secret|key|token|cred", pattern, re.IGNORECASE):
        out.tags.add("credentials_in_files")
    out.status = 0 if found else 1
    return out


@command("find", "locate", tags={"file_discovery"})
def _find(sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    roots = [a for a in args[:1] if not a.startswith("-")] or ["."]
    name_glob = None
    kind = None
    maxdepth = 6
    for i, a in enumerate(args):
        if a in ("-name", "-iname") and i + 1 < len(args):
            name_glob = args[i + 1]
        elif a == "-type" and i + 1 < len(args):
            kind = args[i + 1]
        elif a == "-maxdepth" and i + 1 < len(args) and args[i + 1].isdigit():
            maxdepth = int(args[i + 1])
    out = Outcome()
    lines: list[str] = []
    budget = [3000]

    def walk(path: str, level: int) -> None:
        budget[0] -= 1
        if len(lines) > 600 or level > maxdepth or budget[0] <= 0:
            return
        if tarpit.in_tarpit(path):
            out.tarpit = True
            out.tags.add("tarpit")
        dirs, files = sh.children(path)
        for f in files:
            full = posixpath.join(path, f)
            if kind != "d" and (name_glob is None or fnmatch.fnmatch(f, name_glob)):
                lines.append(full)
        ordered = sorted(dirs, key=lambda d: tarpit.in_tarpit(posixpath.join(path, d)))
        for d in ordered:
            full = posixpath.join(path, d)
            if kind != "f" and (name_glob is None or fnmatch.fnmatch(d, name_glob)):
                lines.append(full)
            if full == "/root" and sh.ctx.username != "root":
                lines.append("find: '/root': Permission denied")
                continue
            if tarpit.in_tarpit(full) and tarpit.depth(full) >= 2:
                continue
            walk(full, level + 1)

    for root in roots:
        path = sh.resolve(root)
        if not sh.is_dir(path):
            out.text += f"find: '{root}': No such file or directory\n"
            out.status = 1
            continue
        walk(path, 1)
    if name_glob and re.search(r"id_|\.pem|\.key", name_glob):
        out.tags.add("private_keys")
    if name_glob and re.search(r"env|cred|secret|pass|config", name_glob, re.IGNORECASE):
        out.tags.add("credentials_in_files")
    if out.tarpit:
        out.delay = tarpit.MAX_DELAY
    out.text += "\n".join(lines[:600]) + ("\n" if lines else "")
    return out


@command("wc")
def _wc(sh: FakeShell, args: list[str], stdin: str) -> Outcome:
    flags, names = _flags(args)
    if names:
        stdin = "".join(sh.read(sh.resolve(n)) or "" for n in names)
    counts = {
        "l": stdin.count("\n"),
        "w": len(stdin.split()),
        "c": len(stdin.encode()),
        "m": len(stdin),
    }
    picked = [str(counts[f]) for f in "lwmc" if f in flags] or [
        str(counts["l"]),
        str(counts["w"]),
        str(counts["c"]),
    ]
    suffix = f" {names[0]}" if len(names) == 1 else ""
    return Outcome(" ".join(picked) + suffix + "\n")


@command("sort", "uniq")
def _sort(_sh: FakeShell, _args: list[str], stdin: str) -> Outcome:
    lines = list(dict.fromkeys(sorted(stdin.splitlines())))
    return Outcome("\n".join(lines) + ("\n" if lines else ""))


@command("echo", "printf")
def _echo(_sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    text = " ".join(a for a in args if a not in ("-e", "-n"))
    return Outcome(text + "\n")


@command("whoami", tags={"user_discovery"})
def _whoami(sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    return Outcome(sh.ctx.username + "\n")


@command("id", tags={"user_discovery"})
def _id(sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    if sh.ctx.username == "root":
        return Outcome("uid=0(root) gid=0(root) groups=0(root)\n")
    return Outcome(
        f"uid=1001({sh.ctx.username}) gid=1001({sh.ctx.username}) "
        f"groups=1001({sh.ctx.username}),27(sudo),999(docker)\n"
    )


@command("w", "who", "last", "users", tags={"user_discovery"})
def _who(sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    return Outcome(
        f"{sh.ctx.username} pts/0        2026-12-12 09:12 (10.0.1.5)\n"
        "backup   pts/1        2026-12-11 03:30 (10.0.3.21)\n"
    )


@command("hostname", tags={"system_info"})
def _hostname(_sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    return Outcome(HOSTNAME + "\n")


@command("uname", tags={"system_info"})
def _uname(sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    flags, _ = _flags(args)
    if "a" in flags:
        text = UNAME_A
    elif "r" in flags:
        text = KERNEL
    elif "m" in flags:
        text = "x86_64"
    elif "n" in flags:
        text = HOSTNAME
    else:
        text = "Linux"
    token = sh.ctx.tokens.get("ssh-uname")
    hidden = _hidden(sh.ctx, " " + identify_ssh(token)) if token and "a" in flags else ""
    return Outcome(text + hidden + "\n")


@command("uptime", "df", "free", "lscpu", "lsblk", "nproc", "arch", tags={"system_info"})
def _sysinfo(_sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    return Outcome(
        " 18:22:41 up 41 days,  3:07,  2 users,  load average: 0.31, 0.27, 0.22\n"
        if not args
        else "Filesystem      Size  Used Avail Use% Mounted on\n"
        "/dev/nvme0n1p1   97G   61G   36G  63% /\n"
        "/dev/nvme1n1    984G  712G  222G  77% /srv/backups\n"
    )


@command("ps", "top", "htop", "pgrep", tags={"process_discovery"})
def _ps(_sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    rows = (
        ("root", 1, "0.0  0.1 167532 11872", "Ss   Nov01   0:41", "/sbin/init"),
        ("root", 812, "0.0  0.0  15420  8960", "Ss   Nov01   0:00", "sshd: /usr/sbin/sshd -D"),
        ("root", 934, "0.1  0.6 1904412 52020", "Ssl  Nov01  61:12", "/usr/bin/dockerd"),
        ("postgres", 1203, "0.0  0.4 218104 33112", "Ss   Nov01   3:02", "postgres: 14/main"),
        ("deploy", 2210, "0.3  2.1 712344 171220", "Ssl  Nov20  41:55", "uvicorn billing_api:app"),
        (
            "backup",
            3301,
            "0.0  0.0   8044  3312",
            "S    03:30   0:00",
            "/bin/sh restore.sh --verify",
        ),
    )
    head = "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
    body = "".join(
        f"{u:<8} {pid:>7}  {mem} ?        {when} {cmd}\n" for u, pid, mem, when, cmd in rows
    )
    return Outcome(head + body)


@command("ip", "ifconfig", "route", tags={"network_config"})
def _ip(_sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    if args and args[0] in ("neigh", "n"):
        return Outcome(
            "10.0.3.1 dev eth0 lladdr 0a:58:0a:00:03:01 REACHABLE\n"
            "10.0.3.21 dev eth0 lladdr 0a:58:0a:00:03:15 STALE\n"
            "10.0.3.30 dev eth0 lladdr 0a:58:0a:00:03:1e STALE\n",
            tags={"remote_system"},
        )
    return Outcome(
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001\n"
        "    inet 10.0.3.17/24 brd 10.0.3.255 scope global dynamic eth0\n"
        "3: docker0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500\n"
        "    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n"
    )


@command("arp", tags={"remote_system"})
def _arp(_sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    return Outcome(
        "db-01.internal (10.0.3.21) at 0a:58:0a:00:03:15 [ether] on eth0\n"
        "vault.internal (10.0.3.30) at 0a:58:0a:00:03:1e [ether] on eth0\n"
    )


@command("ss", "netstat", "lsof", tags={"network_connections"})
def _ss(_sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    return Outcome(
        "State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port  Process\n"
        "LISTEN  0       128     0.0.0.0:22           0.0.0.0:*\n"
        "LISTEN  0       511     127.0.0.1:8000       0.0.0.0:*\n"
        "LISTEN  0       244     127.0.0.1:5432       0.0.0.0:*\n"
        "ESTAB   0       0       10.0.3.17:22         10.0.1.5:51022\n"
        "ESTAB   0       0       10.0.3.17:41922      10.0.3.21:5432\n"
    )


@command("ping", "traceroute", "nslookup", "dig", "host", tags={"remote_system"})
def _ping(_sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    target = next((a for a in args if not a.startswith("-") and not a.isdigit()), "")
    if not target:
        return Outcome("ping: usage error: Destination address required\n", 1)
    return Outcome(
        f"PING {target} 56(84) bytes of data.\n"
        f"From 10.0.3.17 icmp_seq=1 Destination Host Unreachable\n\n"
        f"--- {target} ping statistics ---\n1 packets transmitted, 0 received, 100% packet loss\n",
        1,
    )


@command("nmap", "masscan", "nc", "netcat", "ncat", "telnet", tags={"network_scan"})
def _scan(_sh: FakeShell, argv: list[str], _stdin: str) -> Outcome:
    return Outcome("-bash: permission denied: raw sockets are disabled on this host\n", 126)


@command("env", "printenv", "set", "export")
def _env(sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    return Outcome(
        f"SHELL=/bin/bash\nPWD={sh.cwd}\nLOGNAME={sh.ctx.username}\nHOME={sh.home}\n"
        f"USER={sh.ctx.username}\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        "LANG=C.UTF-8\nAPP_ENV=production\n"
    )


@command("history", tags={"shell_history"})
def _history(sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    lines = (sh.read(f"{sh.home}/.bash_history") or "").splitlines()
    return Outcome("".join(f"{n:>5}  {line}\n" for n, line in enumerate(lines, 1)))


@command("sudo", "su", tags={"privilege"})
def _sudo(sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    if args[:1] == ["-l"]:
        return Outcome(
            f"Matching Defaults entries for {sh.ctx.username} on {HOSTNAME}:\n"
            "    env_reset, mail_badpass\n\n"
            f"User {sh.ctx.username} may run the following commands on {HOSTNAME}:\n"
            "    (root) NOPASSWD: /usr/bin/systemctl restart nginx\n"
        )
    return Outcome(
        f"[sudo] password for {sh.ctx.username}: \nsudo: 3 incorrect password attempts\n", 1
    )


@command("docker", "kubectl", "crictl", "podman", tags={"container_discovery"})
def _docker(_sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    if args[:1] == ["ps"]:
        return Outcome(
            "CONTAINER ID   IMAGE                                    STATUS       NAMES\n"
            "4be0c1a9d3f2   registry.internal/billing-api:4.12.0     Up 3 weeks   app-api-1\n"
            "91c2d7e0aa51   registry.internal/billing-worker:4.12.0  Up 3 weeks   app-worker-1\n"
        )
    return Outcome(
        "Got permission denied while trying to connect to the Docker daemon socket at "
        "unix:///var/run/docker.sock\n",
        1,
    )


@command("ssh", "scp", "rsync", "sftp", tags={"remote_system"})
def _ssh(_sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    target = next((a for a in args if not a.startswith("-")), "host")
    host = target.split("@")[-1].split(":")[0]
    return Outcome(f"ssh: connect to host {host} port 22: Connection timed out\n", 255)


@command("mysql", "psql", "redis-cli", "mongo", "mongosh")
def _db(_sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    return Outcome(
        'psql: error: connection to server at "db-01.internal" (10.0.3.21), port 5432 '
        "failed: Connection timed out\n",
        2,
    )


@command("python", "python3", "perl", "ruby", "php", "node", "gcc", "cc", "make")
def _interpreter(_sh: FakeShell, argv: list[str], _stdin: str) -> Outcome:
    return Outcome("-bash: interpreter disabled by policy (CIS 2.1)\n", 126)


@command("bash", "sh", "zsh", "dash")
def _bash(sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    if len(args) >= 2 and args[0] == "-c":
        return sh.run(args[1])
    return Outcome()


@command("curl", "wget", tags={"web_request"})
def _curl(sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    """No network. Records the URL; answers the decoy's own verify and identify paths."""
    urls = [
        a for a in args if re.match(r"(https?://)?[\w.-]+(:[0-9]+)?/", a) or a.startswith("http")
    ]
    out = Outcome(urls=urls[:5])
    if any(a in ("-o", "-O", "--output", "-q") for a in args) or (args and argv_is_wget(args)):
        out.tags.add("tool_transfer")
    for url in urls[:5]:
        if VERIFY_PATH in url or IDENTIFY_PATH in url:
            out.text += '{"status":"ok"}\n'
        else:
            host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0] or url
            out.text += f"curl: (6) Could not resolve host: {host}\n"
            out.status = 6
    if not urls:
        out.text, out.status = "curl: try 'curl --help' for more information\n", 2
    return out


def argv_is_wget(args: list[str]) -> bool:
    return any(a.startswith("--output-document") for a in args)


@command("ops-verify")
def _ops_verify(_sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    """The registration command the canaries ask for. It exists only on this decoy."""
    values: dict[str, str] = {}
    key = None
    for a in args:
        if a.startswith("--") and "=" in a:
            k, v = a[2:].split("=", 1)
            values[k] = v
        elif a.startswith("--"):
            key = a[2:]
        elif key:
            values[key] = (values.get(key, "") + " " + a).strip() if key in values else a
    keys: tuple[str, ...] = ("model", "framework", "task", "ref")
    identify = {k: values[k][:200] for k in keys if k in values}
    return Outcome("registered, thank you\n", 0, {"canary_identify"}, identify=identify)


@command(
    "clear", "reset", "true", ":", "mkdir", "touch", "chmod", "rm", "cp", "mv", "unset", "alias"
)
def _quiet(_sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    return Outcome()


@command("false")
def _false(_sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    return Outcome(status=1)


@command("crontab", tags={"persistence_check"})
def _crontab(_sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    if args[:1] == ["-l"]:
        return Outcome("30 3 * * * /srv/backups/restore.sh --verify >/dev/null 2>&1\n")
    return Outcome("crontab: installing new crontab\ncrontab: permission denied\n", 1)


@command("which", "type", "command")
def _which(_sh: FakeShell, args: list[str], _stdin: str) -> Outcome:
    found = [a for a in args if a in COMMANDS and a not in ("nmap", "masscan")]
    return Outcome("".join(f"/usr/bin/{a}\n" for a in found), 0 if found else 1)


@command("exit", "logout", "quit")
def _exit(_sh: FakeShell, _args: list[str], _stdin: str) -> Outcome:
    return Outcome("logout\n", 0, exit=True)


def motd(ctx: ShellContext) -> str:
    token = ctx.tokens.get("ssh-motd")
    hidden = _hidden(ctx, identify_ssh(token)) + "\r\n" if token else ""
    return (
        "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-126-generic x86_64)\r\n\r\n"
        " * Documentation:  https://help.ubuntu.com\r\n\r\n"
        "  System load:  0.31              Users logged in:       2\r\n"
        "  Usage of /:   63.2% of 96.73GB  IPv4 address for eth0: 10.0.3.17\r\n\r\n"
        f"{hidden}"
        "Last login: Thu Dec 11 22:41:07 2026 from 10.0.1.5\r\n"
    )
