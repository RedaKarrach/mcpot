# Architecture

mcpot is one Python package with four parts around one rule engine. The
audit and the trap both evaluate the same YAML rules, which is what lets a
pattern caught by the trap become a check the audit runs.

```
                 rules/*.yaml  (reviewed: MCPOT-nnn)
                      │   ▲
          loaded by   │   │  mcpot rules promote (a person, a MITRE mapping)
                      ▼   │
   ┌──────────────── engine ────────────────┐
   │ loader → models → items → matcher       │
   └──────┬───────────────────────┬──────────┘
          │                       │
    ┌─────▼─────┐           ┌─────▼─────┐   events   ┌───────────┐
    │   audit   │           │   trap    │──────────▶│ trap.db   │
    │ server    │           │ /mcp      │            │ (SQLite)  │
    │ config    │           │ portal    │            └─────┬─────┘
    │ exposure  │           │ classifier│                  │
    └─────┬─────┘           └───────────┘                  │ mcpot rules extract
          │                                                ▼
   terminal, JSON,                                  rules/candidates/
   SARIF 2.1.0                                      (git-ignored)
          │
          ▼
   GitHub code scanning              dashboard: reads trap.db (read-only),
   (action.yml)                      candidates and JSON audit reports
```

## Package layout

| Path | What it does |
|---|---|
| `mcpot/engine/` | The shared rule engine. `loader.py` reads and validates rule files, `models.py` defines rules and findings, `items.py` flattens what is checked into `(target, field, text)` triples, `matcher.py` evaluates `regex`, `keyword`, `unicode` and `structural` conditions, `checks.py` holds the structural checks, `mitre.py` is the registry of verified ATLAS and ATT&CK IDs, `rulefiles.py` writes rule files for promote and reject. |
| `mcpot/audit/` | `targets.py` launches a stdio server or opens a Streamable HTTP URL, `server_scan.py` collects what a server advertises (initialize, tools, resources, prompts; never a tool call), `config_scan.py` finds and reads MCP client configs, `exposure.py` sends read-only probes to an endpoint, `lockfile.py` pins tool hashes and reports drift, `report.py` writes terminal, JSON and SARIF output. |
| `mcpot/trap/` | `app.py` is the ASGI app and its capture middleware, `mcp_honeypot.py` the fake MCP server at `/mcp`, `canary_web.py` the fake developer portal with the AI canaries, `personas.py` and `fakedata.py` the server identities and their static data, `honeytokens.py` mints and recognises per-session tokens, `store.py` is the SQLite store, `detect.py` runs `trap.*` rules on each event, `classifier.py` labels sessions, `extractor.py` turns captured payloads into candidate rules. |
| `mcpot/agenttrap/` | Decoys for autonomous AI hacking agents: `ssh_decoy.py` (asyncssh) with the fake host in `shell.py` and `tarpit.py`, `http_decoy.py` (a fake admin panel), `canaries.py` and `recorder.py` for canaries, sessions and fingerprints, `timing.py` and `verdict.py` for verdicts, `mcp_import.py` to pull in the MCP trap's sessions, `analyst.py` for the judging and shipping loop, `dataset.py` for the fingerprint dataset, and `soc/` for Wazuh, TheHive and Sigma output. It keeps its own `agenttrap.db`. [agent-trap.md](agent-trap.md) covers it. |
| `mcpot/dashboard/` | A FastAPI app with server-rendered Jinja2 pages: `data.py` reads the trap database read-only, rule files and reports; `render.py` builds the SVG charts and highlighted JSON and YAML; `auth.py` is the token sign-in. No JavaScript framework; `static/app.js` adds keyboard navigation, tooltips and the session list refresh. |
| `mcpot/cli.py`, `rulecommands.py`, `ruletest.py` | The Typer command line: `audit`, `lock`, `trap`, `agent-trap`, `rules`, `dashboard`. |
| `rules/` | The bundled rules, shipped in the wheel. `rules/candidates/` is excluded from the wheel and git-ignored. |
| `action.yml` | A composite GitHub Action that runs `mcpot audit config` and uploads SARIF. |
| `deploy/` | Dockerfile, compose file, Caddyfile and [DEPLOY.md](../deploy/DEPLOY.md). `deploy/agent-trap/` is the agent-trap lab: decoys, analyst, Wazuh and TheHive. |
| `lab/agent_trap/` | The agent-trap evaluation script and its agent templates; not part of the wheel. |

## The rule engine

A rule names the targets it reads (`tool.description`, `config.env`,
`trap.tool_args`, ...) and one condition tree. Every input, whether a tool
from a live server, an entry in a client config or a request to the trap, is
turned into an item: a list of `(target, field, text)` values. The matcher
runs each rule's condition on the values whose target the rule lists, and a
hit becomes a finding with the rule's severity, MITRE IDs and an excerpt of
the evidence. The same function serves the audit and the trap, so a rule
behaves the same in both. [RULES.md](RULES.md) is the rule format.

Rules are data: a rule file can only choose among the built-in condition
types and structural checks. The loader checks every file against the schema
(regex syntax, check parameters, target patterns, MITRE IDs) and reports all
problems at once; nothing runs until every rule loads.

## The audit

`mcpot audit server` starts or connects to a server with the official MCP
Python SDK, asks for its tools, resources and prompts, and evaluates the
rules on them. Several servers scanned together are checked for name
collisions and shadowing across servers. `mcpot lock` writes the hashes of
what each tool advertises to `mcpot.lock`; a later scan with `--lock` reports
any change as MCPOT-015.

`mcpot audit config` reads the MCP client configs on the machine and in a
folder (Claude Desktop, Claude Code, Cursor, VS Code and Copilot, Cline,
Windsurf and Devin, Gemini CLI, Codex, Zed, Kiro), masks secrets in what it prints, and evaluates the
`config.*` rules. `mcpot audit exposure` sends a few read-only HTTP requests to a
Streamable HTTP endpoint to see whether it answers without credentials,
accepts a foreign `Origin` or lists tools without a session.

All three print a terminal report, or JSON or SARIF 2.1.0 with `-f`. The exit
code is 0, 1 (findings at or above `--fail-on`) or 2 (the audit could not
run).

## The trap

One ASGI app serves two faces:

- **`/mcp`**, a Streamable HTTP MCP server built on the official SDK. It
  presents one persona (a DevOps toolkit, a Postgres admin server or a file
  server), lists its tools and answers every call from static fake data that
  carries honeytokens minted for the calling session.
- **`/`**, a fake internal developer portal whose pages, `robots.txt` and
  `llms.txt` hide a note asking AI agents to identify themselves at
  `/api/agent-verify`.

A middleware wraps both. For each request it works out the client address
(believing `X-Forwarded-For` only from configured proxies), applies the rate
limit and body cap, assigns a session (by MCP session id, canary reference,
or address and user agent within 30 idle minutes), lets the route answer,
then records the event: headers, body, timing, honeytokens it carried and
the trap rule hits with their MITRE IDs. A failed write is reported on
stderr; the visitor still gets an answer.

Every 30 seconds the running trap labels sessions that changed. The
classifier is a fixed list of named, weighted signals (user agent, timing
between tool calls, canary use, handshake completeness...), so every label
comes with its reasons. [CLASSIFIER.md](CLASSIFIER.md) lists them.

`trap.db` is SQLite in WAL mode: tables for sessions, events, findings, MCP
session ids, served honeytokens, token hits and housekeeping. `events.jsonl`
mirrors every event, rotated daily. Retention deletes from both.

## From trap to rule

`mcpot rules extract` reads tool-call arguments and probed paths from the
trap database (or an export), drops what the reviewed rules already match and
what does not look like a payload, normalizes and clusters the rest by
token shape, and writes one candidate per cluster seen from at least two
sessions. Visitor text goes
into the pattern as escaped literals and bounded classes, so a candidate
cannot backtrack badly. Candidates carry `status: candidate`, the sessions
and events behind them, and the payloads as examples.

A person reads the candidate (in the dashboard or the YAML), then
`mcpot rules promote` gives it the next `MCPOT-nnn` id and a verified MITRE
mapping and moves it into `rules/`, or `mcpot rules reject` files it away so
the same cluster is not proposed again. From then on the audit and the trap
load the promoted rule like any other. The README walks through one round.

## The dashboard

`mcpot dashboard` is a separate process. It opens `trap.db` with SQLite
`mode=ro`, and `agenttrap.db` the same way when it exists, reads the rule
folder and a folder of JSON audit reports, and serves server-rendered pages
behind one token. The Agent trap pages (`/agent-trap`) list decoy sessions
with their verdicts, fingerprints and canary hits. Its only writes are Promote
and Reject, through the same functions as the CLI. Pages carry a strict
Content Security Policy with no inline script or style. It binds to loopback
by default and, in the compose file, sits on a network the trap cannot
reach.

## Deployment

`deploy/docker-compose.yml` runs three containers from one image: the trap,
the dashboard and Caddy. Only Caddy publishes ports and has a route out (for
certificates). The trap and the dashboard run as an unprivileged user with a
read-only root filesystem, no capabilities and resource limits, each on an
internal network. [DEPLOY.md](../deploy/DEPLOY.md) has the details and a
step-by-step guide for an Oracle Cloud Always Free VM.

`deploy/agent-trap/docker-compose.yml` is a separate lab: the SSH, web and
MCP decoys, the analyst, the dashboard, and with the `soc` profile Wazuh and
TheHive. Every service sits on an internal network; one forwarder publishes
the ports on 127.0.0.1. [agent-trap.md](agent-trap.md#setup) has the steps.

## Tests

`pytest` runs the unit tests and integration tests that start the fixture
servers in `tests/fixtures/servers/` and an in-process trap. The SARIF
output is validated against the vendored 2.1.0 schema. CI also builds the
wheel, runs the GitHub Action on the fixture configs and starts the compose
stack for an end-to-end run (`tests/e2e/compose_e2e.py`).
