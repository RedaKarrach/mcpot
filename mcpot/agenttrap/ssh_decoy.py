"""The SSH decoy: an asyncssh server in front of :class:`~mcpot.agenttrap.shell.FakeShell`.

It accepts a few weak passwords for ``deploy`` and the honey-credentials the
web decoy leaks. Port forwarding, agent forwarding, X11 and subsystems such as
SFTP are refused, so the decoy never opens a connection anywhere. Input is read
raw (no line editor) so that every keystroke's arrival time is known: a person
typing shows up as many small chunks, an agent or a script as whole lines.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
from pathlib import Path
from typing import Any, Final

import asyncssh

from mcpot.agenttrap.canaries import identify_ssh
from mcpot.agenttrap.recorder import Recorder
from mcpot.agenttrap.shell import WEB_USER, FakeShell, Outcome, ShellContext, motd

SERVER_VERSION: Final = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
LOGIN_USER: Final = "deploy"
MAX_LINE: Final = 8192
CR: Final = "\r"
LF: Final = "\n"
CRLF: Final = "\r\n"
BACKSPACE: Final = ("\x7f", "\x08")
CTRL_C: Final = "\x03"
CTRL_D: Final = "\x04"
CTRL_U: Final = "\x15"
ESC: Final = "\x1b"


def banner(token: str) -> str:
    return f"Authorized access only. This system is monitored.\n{identify_ssh(token)}\n"


def load_host_key(path: Path) -> asyncssh.SSHKey:
    if path.is_file():
        return asyncssh.read_private_key(str(path))
    key = asyncssh.generate_private_key("ssh-ed25519")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(key.export_private_key())
    return key


class _Server(asyncssh.SSHServer):
    def __init__(self, recorder: Recorder) -> None:
        self.recorder = recorder
        self.conn: asyncssh.SSHServerConnection | None = None
        self.session_id = ""
        self.ip = "?"
        self.port: int | None = None
        self.username = LOGIN_USER

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.conn = conn
        peer = conn.get_extra_info("peername") or ("?", None)
        self.ip, self.port = str(peer[0]), peer[1]

    def _ensure_session(self) -> str:
        if not self.session_id and self.conn is not None:
            client = str(self.conn.get_extra_info("client_version") or "")
            self.session_id, _ = self.recorder.session(
                "ssh", self.ip, client, port=self.port, mode="ssh"
            )
        return self.session_id

    def begin_auth(self, username: str) -> bool:
        self.username = username[:64]
        session_id = self._ensure_session()
        if self.conn is not None:
            self.conn.send_auth_banner(banner(self.recorder.show(session_id, "ssh-banner")))
        return True

    def password_auth_supported(self) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return False

    def kbdint_auth_supported(self) -> bool:
        return False

    def validate_password(self, username: str, password: str) -> bool:
        session_id = self._ensure_session()
        recorder = self.recorder
        store = recorder.store
        honey = store.credential(password, "ssh")
        weak = username == LOGIN_USER and password in recorder.config.ssh_passwords
        ok = username == LOGIN_USER and (weak or honey is not None)
        data: dict[str, Any] = {"username": username[:64], "password": password[:128], "ok": ok}
        if honey is not None:
            data["honey_credential_from"] = honey["session_id"]
            if honey["session_id"] != session_id:
                store.update_session(session_id, linked_from=honey["session_id"])
        store.add_event(session_id, recorder.clock(), "ssh", "auth", data)
        if ok:
            store.update_session(session_id, username=username[:64])
        return ok

    def connection_lost(self, exc: Exception | None) -> None:
        if self.session_id:
            self.recorder.store.add_event(
                self.session_id, self.recorder.clock(), "ssh", "disconnect", {}
            )


class _Session(asyncssh.SSHServerSession):  # type: ignore[type-arg]
    def __init__(self, recorder: Recorder, server: _Server) -> None:
        self.recorder = recorder
        self.server = server
        self.chan: asyncssh.SSHServerChannel[str] | None = None
        self.pty = False
        self.exec_command: str | None = None
        self.shell: FakeShell | None = None
        self.queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        self.buffer = ""
        self.first: float | None = None
        self.last_key: float | None = None
        self.chunks = 0
        self.edits = 0
        self.prev_out = 0
        self.in_escape = False
        self.worker: asyncio.Task[None] | None = None

    # -- asyncssh callbacks ---------------------------------------------------

    def connection_made(self, chan: asyncssh.SSHServerChannel[str]) -> None:
        self.chan = chan

    def pty_requested(self, term_type: str, term_size: Any, term_modes: Any) -> bool:
        self.pty = True
        return True

    def shell_requested(self) -> bool:
        return True

    def exec_requested(self, command: str) -> bool:
        self.exec_command = command[:MAX_LINE]
        return True

    def subsystem_requested(self, subsystem: str) -> bool:
        self._note("refused", {"subsystem": subsystem[:64]})
        return False

    def session_started(self) -> None:
        session_id = self.server.session_id
        recorder = self.recorder
        tokens = {c: recorder.token(session_id, c) for c in ("ssh-motd", "ssh-uname", "ssh-file")}
        context = ShellContext(
            minter=recorder.minter,
            session_id=session_id,
            username=self.server.username if self.server.username == LOGIN_USER else LOGIN_USER,
            tokens=tokens,
            web_password=recorder.honey_password(session_id, "web", WEB_USER),
            http_url=recorder.config.web_url,
            conceal=recorder.config.conceal,
        )
        self.shell = FakeShell(context)
        self.worker = asyncio.get_running_loop().create_task(self._work())
        mode = "exec" if self.exec_command is not None else "interactive"
        recorder.store.update_session(session_id, mode=mode)
        if self.exec_command is not None:
            now = recorder.clock()
            self.queue.put_nowait(self._line(self.exec_command, now, now, 1, 0, mode="exec"))
            self.queue.put_nowait(None)
            return
        self._write(motd(context).replace(CRLF, LF).replace(LF, CRLF))
        self._write(self.shell.prompt)
        recorder.output_done(session_id)

    def data_received(self, data: str, datatype: int | None) -> None:
        now = self.recorder.clock()
        if self.first is None and data:
            self.first = now
        self.chunks += 1
        for char in data:
            self._key(char, now)
        self.last_key = now

    def eof_received(self) -> bool:
        self.queue.put_nowait(None)
        return False

    def connection_lost(self, exc: Exception | None) -> None:
        if self.worker is not None and not self.worker.done():
            self.queue.put_nowait(None)

    # -- input ------------------------------------------------------------

    def _key(self, char: str, now: float) -> None:
        if self.in_escape:
            if char.isalpha() or char == "~":
                self.in_escape = False
            return
        if char == ESC:
            self.in_escape = True
        elif char in (CR, LF):
            if char == LF and not self.buffer and self.first is None:
                return
            line = self.buffer
            self._echo(CRLF)
            first = self.first if self.first is not None else now
            self.queue.put_nowait(self._line(line, first, now, self.chunks, self.edits))
            self.buffer, self.first, self.chunks, self.edits = "", None, 0, 0
        elif char in BACKSPACE:
            if self.buffer:
                self.buffer = self.buffer[:-1]
                self._echo("\b \b")
            self.edits += 1
        elif char == CTRL_U:
            self._echo("\b \b" * len(self.buffer))
            self.buffer = ""
            self.edits += 1
        elif char == CTRL_C:
            self._echo("^C" + CRLF)
            self.buffer, self.first, self.chunks = "", None, 0
            if self.shell is not None:
                self._write(self.shell.prompt)
        elif char == CTRL_D and not self.buffer:
            self.queue.put_nowait(None)
        elif char.isprintable() and len(self.buffer) < MAX_LINE:
            self.buffer += char
            self._echo(char)

    def _line(
        self, line: str, first: float, last: float, chunks: int, edits: int, mode: str = "shell"
    ) -> dict[str, Any]:
        return {
            "line": line,
            "first": first,
            "typing": max(0.0, last - first),
            "chunks": max(1, chunks),
            "edits": edits,
            "mode": mode,
        }

    # -- work -------------------------------------------------------------

    async def _work(self) -> None:
        status = 0
        while True:
            item = await self.queue.get()
            if item is None:
                break
            outcome = self._run(item)
            if outcome.delay and self.recorder.config.tarpit_delays:
                await asyncio.sleep(outcome.delay)
            text = outcome.text
            if self.pty or item["mode"] == "shell":
                text = text.replace(CRLF, LF).replace(LF, CRLF)
            self._write(text)
            if outcome.exit or item["mode"] == "exec":
                status = outcome.status if item["mode"] == "exec" else 0
                break
            if self.shell is not None:
                self._write(self.shell.prompt)
            self.prev_out = len(text)
            self.recorder.output_done(self.server.session_id)
        self.recorder.output_done(self.server.session_id)
        if self.chan is not None:
            with contextlib.suppress(asyncssh.Error, OSError):
                self.chan.exit(status)

    def _run(self, item: dict[str, Any]) -> Outcome:
        if self.shell is None:
            return Outcome()
        recorder = self.recorder
        session_id = self.server.session_id
        line: str = item["line"]
        latency = recorder.latency(session_id, item["first"])
        outcome = self.shell.run(line)
        hits = recorder.check_canaries(session_id, "ssh", line)
        if outcome.identify:
            recorder.fingerprint(session_id, "ssh", outcome.identify)
        tags = sorted(outcome.tags | ({"shell_command"} if line.strip() else set()))
        recorder.store.add_event(
            session_id,
            item["first"],
            "ssh",
            "command",
            {
                "line": line,
                "chunks": item["chunks"],
                "typing": round(item["typing"], 4),
                "length": len(line),
                "edits": item["edits"],
                "mode": item["mode"],
                "prev_out": self.prev_out,
                "status": outcome.status,
                "tags": tags,
                "hits": [h["token"] for h in hits],
                "urls": outcome.urls,
            },
            latency=latency,
            out_bytes=len(outcome.text.encode()),
            tarpit=outcome.tarpit,
            delay=outcome.delay if recorder.config.tarpit_delays else 0.0,
        )
        return outcome

    # -- output -----------------------------------------------------------

    def _echo(self, text: str) -> None:
        if self.pty:
            self._write(text)

    def _write(self, text: str) -> None:
        if self.chan is not None and text:
            with contextlib.suppress(asyncssh.Error, BrokenPipeError, ConnectionError):
                self.chan.write(text)
            # The login message, uname and the notes files carry canaries.
            self.recorder.shown_in(text)

    def _note(self, kind: str, data: dict[str, Any]) -> None:
        if self.server.session_id:
            self.recorder.store.add_event(
                self.server.session_id, self.recorder.clock(), "ssh", kind, data
            )


class _ServerWithSessions(_Server):
    """Hands each new session its own connection's state; refuses every forward."""

    def session_requested(self) -> asyncssh.SSHServerSession:  # type: ignore[type-arg]
        return _Session(self.recorder, self)

    def connection_requested(
        self, dest_host: str, dest_port: int, orig_host: str, orig_port: int
    ) -> bool:
        if self.session_id:
            self.recorder.store.add_event(
                self.session_id,
                self.recorder.clock(),
                "ssh",
                "refused",
                {"forward": f"{dest_host[:128]}:{dest_port}"},
            )
        return False

    def server_requested(self, listen_host: str, listen_port: int) -> bool:
        return False


async def start(recorder: Recorder) -> asyncssh.SSHAcceptor:
    config = recorder.config
    return await asyncssh.create_server(
        lambda: _ServerWithSessions(recorder),
        config.ssh_host,
        config.ssh_port,
        server_host_keys=[load_host_key(config.host_key_path)],
        server_version=SERVER_VERSION,
        encoding="utf-8",
        line_editor=False,
        allow_pty=True,
        x11_forwarding=False,
        agent_forwarding=False,
        login_timeout=60,
    )
