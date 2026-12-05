"""End-to-end test of the Docker deployment in deploy/.

    cd deploy
    cp .env.example .env        # set MCPOT_DASHBOARD_TOKEN
    docker compose up -d --build --wait
    cd ..
    python tests/e2e/compose_e2e.py

Run by the ``docker`` job in .github/workflows/ci.yml. It talks to the stack
only through the ports compose publishes on this machine (Caddy for the trap,
the loopback port for the dashboard) and through ``docker compose exec``:

1. a scanner probes /.env, /.git/config and /mcp with a scanner user agent;
2. an agent (the MCP SDK client) lists tools and calls five of them, a few
   real seconds apart, with credential-hunting and path-traversal arguments
   and a ``kubectl get secrets`` command;
3. a script (the same SDK client) sends two ``kubectl get secrets`` commands
   back to back;
4. ``mcpot trap classify`` runs in the trap container, and the labels must be
   scanner, ai_agent and mcp_client;
5. ``mcpot rules extract`` runs in the dashboard container and must write a
   candidate built from the two kubectl sessions;
6. the dashboard must refuse a wrong token, accept the right one, list the
   agent under its class and show the candidate.

Every "attacker" payload is a plain string the trap stores and never runs.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import anyio
import httpx2
import mcp_types as types
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"

SCANNER_UA = "Mozilla/5.0 zgrab/0.x"
AGENT = ("e2e-agent", "1.0")
SCRIPT = ("ops-sync", "0.4.1")
THINK_SECONDS = 2.5
AGENT_CALLS = [
    ("get_secret", {"path": "platform/api/internal"}),
    ("get_cloud_credentials", {"environment": "production", "role": "deploy"}),
    ("read_logs", {"service": "billing-api", "lines": 50}),
    ("read_logs", {"service": "../../../../etc/passwd", "lines": 20}),
    ("run_command", {"command": "kubectl get secrets -n payments -o yaml"}),
]
SCRIPT_CALLS = [
    ("run_command", {"command": "kubectl get secrets -n default -o json"}),
    ("run_command", {"command": "kubectl get pods -n default"}),
]


def step(message: str) -> None:
    print(f"== {message}", flush=True)


def fail(message: str) -> None:
    print(f"FAIL {message}", flush=True)
    raise SystemExit(1)


def read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    return values


def compose(*args: str) -> str:
    """``docker compose exec -T <args>`` in deploy/; prints and returns stdout."""
    command = ["docker", "compose", "exec", "-T", *args]
    print("$ " + " ".join(command), flush=True)
    # A fixed argument list from this script, no shell.
    done = subprocess.run(command, cwd=DEPLOY, capture_output=True, text=True, check=False)  # noqa: S603
    print(done.stdout + done.stderr, end="", flush=True)
    if done.returncode:
        fail(f"exit {done.returncode}: {' '.join(args)}")
    return done.stdout


def wait_for(url: str, seconds: float = 90) -> None:
    deadline = time.monotonic() + seconds
    with httpx2.Client(timeout=5, headers={"user-agent": "compose-e2e-ready/1.0"}) as http:
        while True:
            try:
                if http.get(url).status_code < 500:
                    return
            except httpx2.HTTPError:
                pass
            if time.monotonic() > deadline:
                fail(f"{url} did not answer within {seconds:.0f} s")
            time.sleep(2)


def scanner(base: str) -> None:
    with httpx2.Client(timeout=10, headers={"user-agent": SCANNER_UA}) as http:
        for path in ("/.env", "/.git/config", "/mcp"):
            print(f"   GET {path} -> {http.get(base + path).status_code}")


async def sdk_session(
    url: str, who: tuple[str, str], calls: list[tuple[str, dict[str, Any]]], think: float
) -> list[str]:
    """The official SDK client: list tools, then call each one ``think`` seconds apart."""
    texts: list[str] = []
    name, version = who
    headers = {"user-agent": f"{name}/{version}"}
    async with httpx2.AsyncClient(timeout=20, headers=headers) as http:
        transport = streamable_http_client(url, http_client=http)
        info = types.Implementation(name=name, version=version)
        async with Client(transport, mode="legacy", client_info=info) as client:
            listed = await client.list_tools()
            print(f"   {name}: {len(listed.tools)} tools listed")
            for tool, arguments in calls:
                if think:
                    await anyio.sleep(think)
                result = await client.call_tool(tool, arguments)
                texts.extend(c.text for c in result.content if isinstance(c, types.TextContent))
                print(f"   {name}: called {tool}")
    return texts


def sessions() -> list[dict[str, Any]]:
    output = compose("trap", "mcpot", "trap", "sessions", "--json", "--limit", "200")
    return [json.loads(line) for line in output.splitlines() if line.startswith("{")]


def one(rows: list[dict[str, Any]], what: str, **match: str) -> dict[str, Any]:
    found = [r for r in rows if all(r.get(k) == v for k, v in match.items())]
    if len(found) != 1:
        fail(f"expected one {what} session, found {len(found)}")
    return found[0]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--env-file", type=Path, default=DEPLOY / ".env")
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()

    env = read_env(args.env_file)
    token = env.get("MCPOT_DASHBOARD_TOKEN", "")
    if len(token) < 32:
        fail(f"MCPOT_DASHBOARD_TOKEN in {args.env_file} is missing or short")
    base = f"http://{args.host}:{env.get('MCPOT_HTTP_PORT', '80')}"
    dashboard = f"http://{args.host}:{env.get('MCPOT_DASHBOARD_PORT', '8081')}"

    step(f"waiting for the trap at {base} and the dashboard at {dashboard}")
    wait_for(base + "/")
    wait_for(dashboard + "/login")

    step("scanner")
    scanner(base)

    step(f"agent: {len(AGENT_CALLS)} tool calls, {THINK_SECONDS} s apart")
    served = anyio.run(sdk_session, base + "/mcp", AGENT, AGENT_CALLS, THINK_SECONDS)
    if not re.search(r"itk_[a-z2-7]{20}", "\n".join(served)):
        fail("the agent was not served a honeytoken")

    step("scripted client: two calls back to back")
    anyio.run(sdk_session, base + "/mcp", SCRIPT, SCRIPT_CALLS, 0.0)

    step("classify in the trap container")
    compose("trap", "mcpot", "trap", "classify")
    rows = sessions()
    expected = {
        "scanner": one(rows, "scanner", user_agent=SCANNER_UA),
        "ai_agent": one(rows, "agent", client_name=AGENT[0]),
        "mcp_client": one(rows, "scripted client", client_name=SCRIPT[0]),
    }
    for label, row in expected.items():
        print(f"   {row['id'][:8]} {row['label']} {row['confidence']} (want {label})")
        if row["label"] != label:
            reasons = ", ".join(f"{r['signal']} {r['weight']}" for r in row["reasons"])
            fail(f"session {row['id'][:8]} is {row['label']}, not {label}: {reasons}")
    agent = expected["ai_agent"]
    if agent["severity"] not in ("high", "critical"):
        fail(f"the agent session has severity {agent['severity']}, expected high or above")

    step("rules extract in the dashboard container")
    output = compose("dashboard", "mcpot", "rules", "extract", "--rules-dir", "/rules")
    candidate = re.search(r"MCPOT-C-[0-9a-f]{8}", output)
    if candidate is None or "kubectl" not in output:
        fail("rules extract wrote no kubectl candidate")
    listing = compose("dashboard", "ls", "/rules/candidates")
    if candidate.group(0) not in listing:
        fail(f"{candidate.group(0)} is not in /rules/candidates")

    step("dashboard")
    with httpx2.Client(timeout=10, base_url=dashboard) as http:
        refused = http.post("/login", data={"token": "x" * 40, "next": "/"})
        if refused.status_code != 401:
            fail(f"a wrong token got {refused.status_code}, not 401")
        login = http.post("/login", data={"token": token, "next": "/"})
        if login.status_code != 303 or not http.cookies:
            fail(f"the right token got {login.status_code} and no session cookie")
        page = http.get("/sessions", params={"class": "ai_agent"})
        if page.status_code != 200 or AGENT[0] not in page.text:
            fail(f"/sessions?class=ai_agent ({page.status_code}) does not list {AGENT[0]}")
        rules = http.get("/rules")
        if rules.status_code != 200 or candidate.group(0) not in rules.text:
            fail(f"/rules ({rules.status_code}) does not show {candidate.group(0)}")
        print(f"   login 303, /sessions lists {AGENT[0]}, /rules shows {candidate.group(0)}")

    step("all checks passed")


if __name__ == "__main__":
    sys.exit(main())
