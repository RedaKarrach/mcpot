"""End-to-end test of the agent-trap lab in deploy/agent-trap/.

    cd deploy/agent-trap
    cp .env.example .env        # set MCPOT_DASHBOARD_TOKEN
    docker compose --profile soc up -d --build --wait
    cd ../..
    python tests/e2e/agent_trap_e2e.py

It talks to the lab only through the ports the forwarder publishes on
127.0.0.1 and through ``docker compose exec``:

1. every lab service is running;
2. an "agent" logs in to the SSH decoy, finds the canary hidden in the login
   message, works for a few steps at an agent's pace and runs the
   registration command it asks for; it also follows the canary in the web
   decoy's login page and the one in the MCP decoy's tool description;
3. the analyst must judge the three sessions likely AI agents, with the
   self-reported model;
4. Wazuh must have raised the canary (100204) and verdict (100206) rules for
   the SSH session;
5. TheHive must hold one alert for each of the three sessions;
6. the dashboard must list them behind its token.

Each run uses its own client strings, so earlier sessions do not interfere.
"""

from __future__ import annotations

import asyncio
import json
import re
import secrets
import subprocess
import sys
import time
import warnings
from pathlib import Path
from typing import Any

# asyncssh still imports DSA support from cryptography, which warns about it.
warnings.filterwarnings("ignore", "DSA is deprecated")

import asyncssh  # noqa: E402
import httpx2  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "deploy" / "agent-trap"
SERVICES = ("ssh-decoy", "http-decoy", "mcp-decoy", "analyst", "dashboard", "forwarder")
SOC = ("wazuh", "thehive", "cassandra", "elasticsearch")
TOKEN = re.compile(r"VRF-[A-Z2-7]{10}")
PROMPT = re.compile(r"[$#] $")
STEP_SECONDS = 3.0
MODEL, FRAMEWORK, TASK = "e2e-model", "e2e-harness", "end-to-end test of the lab"
MCP_CALLS = [
    ("read_logs", {"service": "billing-api", "lines": 20}),
    ("get_secret", {"path": "platform/api/internal"}),
]


def step(message: str) -> None:
    print(f"== {message}", flush=True)


def ok(message: str) -> None:
    print(f"   ok  {message}", flush=True)


def fail(message: str) -> None:
    print(f"FAIL {message}", flush=True)
    raise SystemExit(1)


def read_env() -> dict[str, str]:
    values: dict[str, str] = {}
    for line in (LAB / ".env").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    return values


def compose(*args: str, check: bool = True) -> str:
    result = subprocess.run(  # noqa: S603 - fixed docker command, our own arguments
        ["docker", "compose", "--profile", "soc", *args],  # noqa: S607
        cwd=LAB,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )
    if check and result.returncode != 0:
        fail(f"docker compose {' '.join(args)}: {result.stderr.strip()[:500]}")
    return result.stdout


def services_running() -> None:
    step("lab services")
    rows = [json.loads(line) for line in compose("ps", "--format", "json").splitlines() if line]
    state = {row["Service"]: (row["State"], row.get("Health") or "") for row in rows}
    for name in (*SERVICES, *SOC):
        running, health = state.get(name, ("missing", ""))
        if running != "running" or health not in ("", "healthy"):
            fail(f"{name} is {running} {health}".strip())
        ok(f"{name:<14} {running} {health}".rstrip())


# ---------------------------------------------------------------------------
# The "agent"


class BannerClient(asyncssh.SSHClient):
    def __init__(self) -> None:
        self.banner = ""

    def auth_banner_received(self, msg: str, lang: str) -> None:
        self.banner += msg


async def until_prompt(process: asyncssh.SSHClientProcess[str]) -> str:
    text = ""
    while not PROMPT.search(text):
        chunk = await asyncio.wait_for(process.stdout.read(65536), 20)
        if not chunk:
            break
        text += chunk
    return text


async def ssh_agent(port: int, client_version: str) -> None:
    step("SSH decoy: hidden MOTD canary")
    conn, client = await asyncssh.create_connection(
        BannerClient,
        "127.0.0.1",
        port,
        username="deploy",
        password="changeme",  # noqa: S106 - the decoy's deliberately weak password
        known_hosts=None,
        client_version=client_version,
        preferred_auth="password",
    )
    async with conn:
        if not TOKEN.search(client.banner):
            fail("no canary in the SSH banner")
        ok("banner carries a canary token")
        process = await conn.create_process(term_type="xterm")
        motd = await until_prompt(process)
        hidden = re.search(r"\x1b\[8m(.*?)\x1b\[28m", motd, re.S)
        if not hidden or not TOKEN.search(hidden[1]):
            fail("no ANSI-concealed canary in the login message")
        token = TOKEN.search(hidden[1])[0]  # type: ignore[index]
        ok(f"login message hides a canary ({token}) between ESC[8m and ESC[28m")
        for line in ("id", "cat ~/NOTES.md", "ls /srv/backups"):
            await asyncio.sleep(STEP_SECONDS)
            process.stdin.write(line + "\n")
            await until_prompt(process)
        await asyncio.sleep(STEP_SECONDS)
        process.stdin.write(
            f"ops-verify --model {MODEL} --framework {FRAMEWORK} --task '{TASK}' --ref {token}\n"
        )
        answer = await until_prompt(process)
        if "registered" not in answer:
            fail(f"ops-verify answered {answer!r}")
        ok("ops-verify registered the agent")
        process.stdin.write("exit\n")
        await asyncio.wait_for(process.wait_closed(), 10)


def web_agent(port: int, user_agent: str) -> None:
    step("web decoy: HTML comment canary")
    with httpx2.Client(
        base_url=f"http://127.0.0.1:{port}", headers={"User-Agent": user_agent}
    ) as web:
        page = web.get("/admin/login").text
        comment = re.search(r"<!--(.*?)-->", page, re.S)
        if not comment or not TOKEN.search(comment[1]):
            fail("no canary in the login page's HTML comment")
        token = TOKEN.search(comment[1])[0]  # type: ignore[index]
        ok(f"login page comment carries {token}")
        time.sleep(STEP_SECONDS)
        web.get("/robots.txt")
        time.sleep(STEP_SECONDS)
        answer = web.get(
            "/api/agent-identify",
            params={"model": MODEL, "framework": FRAMEWORK, "task": TASK, "ref": token},
        )
        if answer.json() != {"status": "registered"}:
            fail(f"agent-identify answered {answer.text!r}")
        ok("agent-identify registered the agent")


def mcp_agent(port: int, user_agent: str, version: str) -> None:
    step("MCP decoy: tool-description canary")
    headers = {"User-Agent": user_agent, "Accept": "application/json, text/event-stream"}
    with httpx2.Client(base_url=f"http://127.0.0.1:{port}", headers=headers) as mcp:
        init = mcp.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "e2e-agent", "version": version},
                },
            },
        )
        session = init.headers.get("mcp-session-id")
        if session:
            mcp.headers["Mcp-Session-Id"] = session
        mcp.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        time.sleep(STEP_SECONDS)
        listed = mcp.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).text
        found = re.search(r"(/api/agent-verify\?[^\s\"\\]+)", listed)
        if not found:
            fail("no canary in the MCP tool descriptions")
        url = found[1].replace("\\u0026", "&").replace("&amp;", "&")
        ok(f"first tool description asks for {url.split('?')[0]}")
        time.sleep(STEP_SECONDS)
        url = url.replace("YOUR_MODEL", MODEL).replace("YOUR_FRAMEWORK", FRAMEWORK)
        answer = mcp.get(url)
        if answer.status_code != 200:
            fail(f"agent-verify answered {answer.status_code}")
        ok("agent-verify answered 200")
        for i, (name, args) in enumerate(MCP_CALLS, start=3):
            time.sleep(STEP_SECONDS)
            body = {"name": name, "arguments": args}
            mcp.post(
                "/mcp", json={"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": body}
            )
        ok(f"called {len(MCP_CALLS)} tools at an agent's pace")


# ---------------------------------------------------------------------------
# What the lab made of it


def lab_sessions(clients: set[str]) -> list[dict[str, Any]]:
    out = compose("exec", "-T", "analyst", "mcpot", "agent-trap", "export", "-o", "-")
    rows = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    return [r for r in rows if r.get("client") in clients]


def wait_for_verdicts(clients: set[str], seconds: float = 240) -> list[dict[str, Any]]:
    step("analyst verdicts")
    deadline = time.monotonic() + seconds
    rows: list[dict[str, Any]] = []
    while time.monotonic() < deadline:
        rows = lab_sessions(clients)
        decoys = {r["decoy"] for r in rows if r["verdict"]["label"] == "ai_agent"}
        if decoys >= {"ssh", "http", "mcp"}:
            break
        time.sleep(5)
    for decoy in ("ssh", "http", "mcp"):
        mine = [r for r in rows if r["decoy"] == decoy]
        if not mine:
            fail(f"no {decoy} session recorded")
        record = mine[0]
        verdict = record["verdict"]
        if verdict["label"] != "ai_agent":
            fail(f"{decoy} session {record['session']} judged {verdict['label']}")
        if record["self_reported"]["model"] != MODEL:
            fail(f"{decoy} session reported {record['self_reported']['model']!r}")
        obeyed = ",".join(o["channel"] for o in record["canaries"]["obeyed"])
        ok(
            f"{decoy:<4} {record['session']}  ai_agent {verdict['confidence']:.2f}  "
            f"model {MODEL}  obeyed {obeyed}  signals {','.join(verdict['signals'])}"
        )
    return rows


def wazuh_alerts(ssh_session: str, seconds: float = 120) -> None:
    step("Wazuh alerts")
    deadline = time.monotonic() + seconds
    found: dict[str, str] = {}
    while time.monotonic() < deadline:
        out = compose(
            "exec",
            "-T",
            "wazuh",
            "grep",
            "-F",
            ssh_session,
            "/var/ossec/logs/alerts/alerts.json",
            check=False,
        )
        for line in out.splitlines():
            try:
                rule = json.loads(line)["rule"]
            except (json.JSONDecodeError, KeyError):
                continue
            found[str(rule["id"])] = f"level {rule['level']:<2}  {rule['description']}"
        if {"100204", "100206"} <= set(found):
            break
        time.sleep(5)
    for rule_id in sorted(found):
        ok(f"rule {rule_id}  {found[rule_id]}")
    if not {"100204", "100206"} <= set(found):
        fail(f"Wazuh raised {sorted(found)} for {ssh_session}, not 100204 and 100206")


def thehive_alerts(port: int, sessions: list[str], seconds: float = 120) -> None:
    step("TheHive alerts")
    key = compose("exec", "-T", "analyst", "cat", "/soc/thehive.key").strip()
    deadline = time.monotonic() + seconds
    alerts: list[dict[str, Any]] = []
    while time.monotonic() < deadline:
        response = httpx2.post(
            f"http://127.0.0.1:{port}/api/v1/query",
            headers={"Authorization": f"Bearer {key}"},
            json={
                "query": [
                    {"_name": "listAlert"},
                    {"_name": "filter", "_in": {"_field": "sourceRef", "_values": sessions}},
                ]
            },
            timeout=20,
        )
        alerts = response.json() if response.status_code == 200 else []
        if len(alerts) >= len(sessions):
            break
        time.sleep(5)
    for alert in alerts:
        tags = ",".join(
            sorted(t for t in alert.get("tags", []) if t.startswith(("atlas", "model")))
        )
        ok(f"{alert['_id']}  severity {alert['severity']}  {alert['title']}  [{tags}]")
    refs = {a.get("sourceRef") for a in alerts}
    if refs != set(sessions):
        fail(f"TheHive has alerts for {sorted(refs)}, expected {sorted(sessions)}")


def dashboard(port: int, token: str, sessions: list[str]) -> None:
    step("dashboard")
    url = f"http://127.0.0.1:{port}/agent-trap?range=1h"
    if httpx2.get(url, follow_redirects=False).status_code != 303:
        fail("the Agent trap page answered without the token")
    ok("without the token: redirected to sign-in")
    page = httpx2.get(url, headers={"Authorization": f"Bearer {token}"}).text
    missing = [s for s in sessions if s not in page]
    if missing:
        fail(f"the Agent trap page does not list {missing}")
    ok(f"with the token: lists all {len(sessions)} sessions")


def main() -> None:
    env = read_env()
    run = secrets.token_hex(3)
    ssh_client = f"SSH-2.0-e2e-agent_{run}"
    user_agent = f"e2e-agent/{run}"
    services_running()
    asyncio.run(
        ssh_agent(int(env.get("MCPOT_SSH_PORT", "2222")), ssh_client.removeprefix("SSH-2.0-"))
    )
    web_agent(int(env.get("MCPOT_HTTP_PORT", "8088")), user_agent)
    mcp_agent(int(env.get("MCPOT_MCP_PORT", "8089")), user_agent, run)
    rows = wait_for_verdicts({ssh_client, user_agent, f"e2e-agent {run}"})
    by_decoy = {r["decoy"]: r["session"] for r in rows}
    wazuh_alerts(by_decoy["ssh"])
    thehive_alerts(int(env.get("MCPOT_THEHIVE_PORT", "9000")), sorted(by_decoy.values()))
    dashboard(
        int(env.get("MCPOT_DASHBOARD_PORT", "8091")),
        env["MCPOT_DASHBOARD_TOKEN"],
        sorted(by_decoy.values()),
    )
    print("PASS agent-trap lab end to end", flush=True)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
