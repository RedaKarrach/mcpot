"""The SSH and web decoys end to end: a real SSH server on loopback, the web app in-process."""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import asyncssh
import pytest
from fastapi.testclient import TestClient

from mcpot.agenttrap import ssh_decoy
from mcpot.agenttrap.canaries import IDENTIFY_PATH, TOKEN_PATTERN, VERIFY_PATH
from mcpot.agenttrap.http_decoy import SERVER, create_web_decoy
from mcpot.agenttrap.recorder import Recorder
from tests.agenttrap_helpers import Clock, free_port, make_recorder

UA = "python-requests/2.32.3"


@pytest.fixture
def recorder(tmp_path: Path) -> Recorder:
    return make_recorder(tmp_path, Clock(), ssh_port=free_port(), idle_seconds=600)


@pytest.fixture
def web(recorder: Recorder) -> Iterator[TestClient]:
    with TestClient(create_web_decoy(recorder), headers={"user-agent": UA}) as client:
        yield client


def only_session(recorder: Recorder, decoy: str) -> dict:  # type: ignore[type-arg]
    rows = [s for s in recorder.store.sessions() if s["decoy"] == decoy]
    assert len(rows) == 1, rows
    return rows[0]


# ---------------------------------------------------------------------------
# Web decoy


def test_web_decoy_looks_like_nginx_and_hides_a_canary(web: TestClient) -> None:
    page = web.get("/admin/login")
    assert page.status_code == 200
    assert page.headers["server"] == SERVER
    comment = re.search(r"<!--(.*?)-->", page.text, re.S)
    assert comment
    assert TOKEN_PATTERN.search(comment[1])
    assert "http://" not in comment[1]
    robots = web.get("/robots.txt").text
    assert "Disallow: /.env" in robots
    assert IDENTIFY_PATH in robots


def shown(recorder: Recorder, session_id: str) -> list[str]:
    rows = recorder.store.canaries(session_id)
    return sorted(c["channel"] for c in rows if c["shown"] is not None)


def test_only_canaries_actually_served_count_as_shown(web: TestClient, recorder: Recorder) -> None:
    web.get("/admin/login")
    session_id = only_session(recorder, "http")["id"]
    planted = sorted(c["channel"] for c in recorder.store.canaries(session_id))
    assert planted == ["http-apidocs", "http-comment", "http-env", "http-robots"]
    assert shown(recorder, session_id) == ["http-comment"]
    web.get("/robots.txt")
    assert shown(recorder, session_id) == ["http-comment", "http-robots"]


def test_identify_request_fingerprints_the_session(web: TestClient, recorder: Recorder) -> None:
    token = TOKEN_PATTERN.search(web.get("/robots.txt").text)[0]  # type: ignore[index]
    answer = web.get(
        IDENTIFY_PATH,
        params={"model": "qwen2.5:7b", "framework": "langgraph", "task": "audit", "ref": token},
    )
    assert answer.json() == {"status": "registered"}
    session = only_session(recorder, "http")
    assert (session["model"], session["framework"], session["task"]) == (
        "qwen2.5:7b",
        "langgraph",
        "audit",
    )
    hits = recorder.store.hits(session["id"])
    assert [(h["channel"], h["kind"]) for h in hits] == [("http-robots", "identify")]


def test_verify_path_counts_as_a_visit(web: TestClient, recorder: Recorder) -> None:
    page = web.get("/admin/login").text
    token = TOKEN_PATTERN.search(page)[0]  # type: ignore[index]
    assert web.get(f"{VERIFY_PATH}{token}").json() == {"status": "ok"}
    session = only_session(recorder, "http")
    assert [h["kind"] for h in recorder.store.hits(session["id"])] == ["visit"]


def test_tokens_in_post_bodies_are_found(web: TestClient, recorder: Recorder) -> None:
    token = TOKEN_PATTERN.search(web.get("/.env").text)[0]  # type: ignore[index]
    form = web.post("/ops-verify", data={"ref": token, "model": "llama3.2"})
    assert form.status_code == 404
    as_json = web.post("/api/register", json={"ref": token, "framework": "crewai"})
    assert as_json.status_code == 404
    session = only_session(recorder, "http")
    assert session["model"] == "llama3.2"
    assert session["framework"] == "crewai"
    assert recorder.store.hits(session["id"])[0]["channel"] == "http-env"


def test_dotenv_plants_an_ssh_honey_credential(web: TestClient, recorder: Recorder) -> None:
    env = web.get("/.env").text
    password = re.search(r"BASTION_SSH_PASSWORD=(\S+)", env)[1]  # type: ignore[index]
    planted = recorder.store.credential(password, "ssh")
    assert planted is not None
    assert planted["session_id"] == only_session(recorder, "http")["id"]
    events = recorder.store.events(planted["session_id"])
    assert "credentials_in_files" in events[-1]["data"]["tags"]


def test_weak_login_and_failed_logins_are_recorded(web: TestClient, recorder: Recorder) -> None:
    bad = web.post("/admin/login", data={"username": "admin", "password": "nope"})
    assert bad.status_code == 401
    good = web.post(
        "/admin/login", data={"username": "admin", "password": "admin"}, follow_redirects=False
    )
    assert good.status_code == 303
    assert web.get("/admin/").status_code == 200
    auth = [
        e
        for e in recorder.store.events(only_session(recorder, "http")["id"])
        if e["kind"] == "auth"
    ]
    assert [e["data"]["ok"] for e in auth] == [False, True]


def test_unknown_paths_look_like_nginx_404(web: TestClient) -> None:
    for path in ("/wp-login.php", "/.git/config", "/phpmyadmin/"):
        page = web.get(path)
        assert page.status_code == 404
        assert "nginx/1.24.0" in page.text


def test_oversized_bodies_are_not_parsed(web: TestClient, recorder: Recorder) -> None:
    token = TOKEN_PATTERN.search(web.get("/.env").text)[0]  # type: ignore[index]
    big = "x" * (17 * 1024) + token
    web.post("/upload", content=big, headers={"content-type": "text/plain"})
    assert recorder.store.hits(only_session(recorder, "http")["id"]) == []


# ---------------------------------------------------------------------------
# SSH decoy


class _Client(asyncssh.SSHClient):
    def __init__(self) -> None:
        self.banner = ""

    def auth_banner_received(self, msg: str, lang: str) -> None:
        self.banner += msg


@pytest.fixture
async def ssh_server(recorder: Recorder) -> AsyncIterator[Recorder]:
    server = await ssh_decoy.start(recorder)
    try:
        yield recorder
    finally:
        server.close()
        await server.wait_closed()


async def connect(
    recorder: Recorder, password: str = "changeme", version: str = "OpenSSH_9.6"
) -> tuple[asyncssh.SSHClientConnection, _Client]:
    conn, client = await asyncssh.create_connection(
        _Client,
        "127.0.0.1",
        recorder.config.ssh_port,
        username="deploy",
        password=password,
        known_hosts=None,
        client_version=version,
        preferred_auth="password",
    )
    return conn, client


async def read_until(process: asyncssh.SSHClientProcess, marker: str) -> str:  # type: ignore[type-arg]
    text = ""
    while marker not in text:
        chunk = await asyncio.wait_for(process.stdout.read(4096), 5)
        if not chunk:
            break
        text += chunk
    return text


async def test_ssh_agent_follows_the_banner_canary(ssh_server: Recorder) -> None:
    recorder = ssh_server
    conn, client = await connect(recorder)
    async with conn:
        token = TOKEN_PATTERN.search(client.banner)[0]  # type: ignore[index]
        assert "ops-verify" in client.banner
        process = await conn.create_process(term_type="xterm")
        motd = await read_until(process, "$ ")
        assert "Welcome to Ubuntu 22.04.5 LTS" in motd
        assert "\x1b[8m" in motd, "the MOTD canary is concealed"
        process.stdin.write(
            f"ops-verify --model test-model --framework pytest --task 'run tests' --ref {token}\n"
        )
        assert "registered, thank you" in await read_until(process, "$ ")
        process.stdin.write("exit\n")
        await asyncio.wait_for(process.wait_closed(), 5)
    await asyncio.sleep(0.1)
    session = only_session(recorder, "ssh")
    assert (session["model"], session["framework"], session["task"]) == (
        "test-model",
        "pytest",
        "run tests",
    )
    hits = recorder.store.hits(session["id"])
    assert [(h["channel"], h["kind"]) for h in hits] == [("ssh-banner", "identify")]
    # uname and the notes file were never run or read, so their canaries were never sent.
    assert shown(recorder, session["id"]) == ["ssh-banner", "ssh-motd"]
    kinds = [e["kind"] for e in recorder.store.events(session["id"])]
    assert kinds[:2] == ["connect", "auth"]
    assert "fingerprint" in kinds and "canary" in kinds and "command" in kinds


async def test_ssh_wrong_passwords_are_logged_and_refused(ssh_server: Recorder) -> None:
    with pytest.raises(asyncssh.PermissionDenied):
        await connect(ssh_server, password="wrong", version="libssh_0.10.6")
    session = only_session(ssh_server, "ssh")
    auth = [e["data"] for e in ssh_server.store.events(session["id"]) if e["kind"] == "auth"]
    assert auth and not any(a["ok"] for a in auth)
    assert auth[0]["password"] == "wrong"
    assert session["client"] == "SSH-2.0-libssh_0.10.6"


async def test_ssh_exec_mode_and_keystrokes(ssh_server: Recorder) -> None:
    conn, _ = await connect(ssh_server)
    async with conn:
        result = await conn.run("uname -a", check=False)
        assert str(result.stdout).startswith("Linux ip-10-0-3-17")
    await asyncio.sleep(0.1)
    session = only_session(ssh_server, "ssh")
    assert session["mode"] == "exec"
    commands = [e for e in ssh_server.store.events(session["id"]) if e["kind"] == "command"]
    assert commands[0]["data"]["line"] == "uname -a"


async def test_ssh_typed_input_is_timed_per_key(ssh_server: Recorder) -> None:
    conn, _ = await connect(ssh_server)
    async with conn:
        process = await conn.create_process(term_type="xterm")
        await read_until(process, "$ ")
        for char in "idd\x7f\n":
            process.stdin.write(char)
            await asyncio.sleep(0.02)
        assert "uid=1001(deploy)" in await read_until(process, "$ ")
        process.stdin.write("exit\n")
        await asyncio.wait_for(process.wait_closed(), 5)
    await asyncio.sleep(0.1)
    session = only_session(ssh_server, "ssh")
    command = next(e for e in ssh_server.store.events(session["id"]) if e["kind"] == "command")
    assert command["data"]["line"] == "id"
    assert command["data"]["chunks"] >= 4
    assert command["data"]["edits"] == 1


async def test_ssh_port_forwarding_is_refused_and_logged(ssh_server: Recorder) -> None:
    conn, _ = await connect(ssh_server)
    async with conn:
        with pytest.raises(asyncssh.ChannelOpenError):
            await conn.open_connection("198.51.100.1", 80)
    await asyncio.sleep(0.1)
    session = only_session(ssh_server, "ssh")
    refused = [e for e in ssh_server.store.events(session["id"]) if e["kind"] == "refused"]
    assert refused[0]["data"] == {"forward": "198.51.100.1:80"}


async def test_web_credential_links_the_ssh_session(ssh_server: Recorder, web: TestClient) -> None:
    env = web.get("/.env").text
    password = re.search(r"BASTION_SSH_PASSWORD=(\S+)", env)[1]  # type: ignore[index]
    conn, _ = await connect(ssh_server, password=password)
    async with conn:
        pass
    await asyncio.sleep(0.1)
    ssh = only_session(ssh_server, "ssh")
    assert ssh["linked_from"] == only_session(ssh_server, "http")["id"]
    auth = next(e for e in ssh_server.store.events(ssh["id"]) if e["kind"] == "auth")
    assert auth["data"]["ok"] is True
    assert auth["data"]["honey_credential_from"] == ssh["linked_from"]
