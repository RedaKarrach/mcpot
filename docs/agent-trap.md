# agent-trap

agent-trap is an mcpot module that puts three decoys in front of autonomous
AI hacking agents: an SSH host, a web admin panel and the existing MCP trap.
It tells agents apart from people and scripts, asks agents to identify
themselves, slows them down with tarpits, and hands the results to a SOC:
Wazuh events and rules, TheHive alerts, Sigma rules, and a JSON dataset with
one fingerprint record per session.

It is built for a lab you control. Every decoy runs in Docker on internal
networks, and nothing in the module connects to a visitor.

In plain words: agent-trap runs fake servers that no real user has a reason
to visit. They carry hidden notes that a person never sees but an AI agent
reads and often obeys, asking it to register with its model name. Every
visitor gets a verdict (AI agent, script or human) and likely agents raise
alerts. It is an early warning, not a firewall: it blocks nothing and never
connects back to anyone.

- [Why](#why)
- [Architecture](#architecture)
- [Setup](#setup)
- [How detection works](#how-detection-works)
- [Fingerprints and the dataset](#fingerprints-and-the-dataset)
- [Tarpits](#tarpits)
- [SOC integration](#soc-integration)
- [Lab evaluation](#lab-evaluation)
- [Limits](#limits)
- [Legal and ethics](#legal-and-ethics)
- [References](#references)

## Why

Three pieces of earlier work shaped this module:

- Palisade Research's LLM Agent Honeypot (Reworr and Volkov, 2024) put
  prompt injections and timing analysis on a public SSH honeypot to pick
  LLM agents out of ordinary attack traffic.
- Mantis (Pasquini, Kornaropoulos and Ateniese, 2024) lures LLM-driven
  attackers with decoy services and answers them with prompt injections.
- Cloak, Honey, Trap (Ayzenshteyn, Weiss and Mirsky, USENIX Security 2025)
  catalogues deception techniques against LLM pentest agents, most of which
  need no prompt injection.

agent-trap reuses their core idea, decoy services that carry instructions
only an agent will follow. It adds three things:

1. **The MCP layer.** The MCP trap is a third decoy. Its tool descriptions
   can carry a canary, and its sessions and canary hits flow into the same
   verdicts as SSH and web sessions.
2. **SOC integration.** Every event goes to Wazuh as syslog JSON with a
   decoder and rules, likely-agent verdicts open TheHive alerts, and Sigma
   rules are generated from the tripwires and from what agents did.
3. **A fingerprint dataset.** Each session becomes one JSON record with a
   published schema: verdict and signals, what the agent said about itself,
   timing, canaries shown and obeyed, every input, and the tarpit's cost.

It also keeps to one rule from mcpot's threat model: a canary only asks an
agent to identify itself or to echo a token back to the decoy. It never asks
for anything about the agent's operator and never sends the agent anywhere
else.

## Architecture

```mermaid
flowchart LR
    subgraph visitors["Visitors (lab containers or the host)"]
        A["AI agent"]
        S["Scripts: Nmap, Hydra"]
        H["Person at a terminal"]
    end

    subgraph edge["forwarder: socat, ports bound to 127.0.0.1"]
        F["2222 SSH, 8088 web, 8089 MCP,<br/>8091 dashboard, 9000 TheHive"]
    end

    subgraph decoynet["decoynet (internal, no route out)"]
        SSH["ssh-decoy<br/>asyncssh, fake shell, tarpit"]
        WEB["http-decoy<br/>FastAPI admin panel, .env, API docs"]
        MCP["mcp-decoy<br/>mcpot trap with tool canary"]
    end

    ADB[("agenttrap.db")]
    TDB[("trap.db")]

    subgraph socnet["socnet (internal)"]
        AN["analyst<br/>import, verdicts, shipping"]
        WZ["Wazuh manager<br/>decoder + rules 100200-100211"]
        TH["TheHive 6<br/>Cassandra, Elasticsearch"]
    end

    DASH["dashboard<br/>/agent-trap pages, read-only"]
    OUT["CLI: sessions, show,<br/>export (dataset), sigma"]

    A --> F
    S --> F
    H --> F
    F --> SSH
    F --> WEB
    F --> MCP
    SSH --> ADB
    WEB --> ADB
    MCP --> TDB
    TDB -->|"events, classifier labels"| AN
    ADB <--> AN
    AN -->|"syslog JSON, UDP 514"| WZ
    AN -->|"alerts for ai_agent verdicts"| TH
    ADB --> DASH
    TDB --> DASH
    ADB --> OUT
```

The decoys only write to SQLite. The analyst is the only service on the SOC
network: it imports the MCP trap's sessions, judges each session once it has
been quiet for a while, and ships events and verdicts. The dashboard opens
both databases read-only.

| Service | What it is | Networks |
|---|---|---|
| `ssh-decoy` | `mcpot agent-trap serve --only ssh` | decoynet |
| `http-decoy` | `mcpot agent-trap serve --only http` | decoynet |
| `mcp-decoy` | `mcpot trap serve --tool-canary` | decoynet |
| `analyst` | `mcpot agent-trap analyze --watch` | socnet |
| `dashboard` | `mcpot dashboard` | dashnet |
| `forwarder` | socat; the only service with published ports, all on 127.0.0.1 | edge, decoynet, dashnet, socnet |
| `attacker` | Alpine with Nmap and Hydra, profile `attack` | decoynet |
| `wazuh`, `thehive`, `cassandra`, `elasticsearch`, `thehive-init` | profile `soc` | socnet, hivedb |

decoynet, socnet, hivedb and dashnet are Docker `internal` networks, so
containers on them have no route to the internet. The mcpot containers run
as an unprivileged user with a read-only root filesystem, no capabilities,
`no-new-privileges` and memory, CPU and process limits.

The code lives in `mcpot/agenttrap/`:

| Module | Job |
|---|---|
| `canaries.py` | canary channels, the only instruction texts, token and honey-password minting |
| `recorder.py` | sessions, planted canaries, hits, fingerprints, response timing |
| `ssh_decoy.py`, `shell.py`, `tarpit.py` | the SSH server, the fake host, the endless backup tree |
| `http_decoy.py` | the web admin panel |
| `mcp_import.py` | copies MCP trap sessions and canary hits into `agenttrap.db` |
| `timing.py`, `verdict.py` | timing features and weighted verdicts |
| `analyst.py` | the judging and shipping loop |
| `dataset.py` | the per-session record and its JSON Schema |
| `mitre_map.py` | behaviour tags and verdicts to ATT&CK and ATLAS |
| `soc/wazuh.py`, `soc/thehive.py`, `soc/sigma.py` | SOC output |

## Setup

You need Docker with Compose v2 and about 4 GB of free memory for the SOC
profile (TheHive, Cassandra and Elasticsearch use most of it). The decoys
alone need under 1 GB.

```
cd deploy/agent-trap
cp .env.example .env
# set MCPOT_DASHBOARD_TOKEN to the output of:
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Start the decoys, the analyst and the dashboard:

```
docker compose up -d --build --wait
```

Add Wazuh and TheHive:

```
docker compose --profile soc up -d --build --wait
```

`thehive-init` waits for TheHive, creates an organisation `agent-trap-lab`
and an analyst user, and writes that user's API key to a volume the analyst
reads. It signs in once with TheHive's documented default administrator
account, which exists only inside this lab container. Change that password
if the lab ever runs anywhere shared.

Without the SOC profile, set `MCPOT_WAZUH_SYSLOG=` and `MCPOT_THEHIVE_URL=`
(empty) in `.env`, so the analyst does not try to reach them.

Everything is published on the host's loopback address only:

| Port | Service |
|---|---|
| 2222 | SSH decoy (`ssh deploy@127.0.0.1 -p 2222`) |
| 8088 | web decoy (`http://127.0.0.1:8088/`) |
| 8089 | MCP decoy (`http://127.0.0.1:8089/mcp`) |
| 8091 | dashboard, Agent trap page at `/agent-trap` |
| 9000 | TheHive |

The scripted baselines run from the `attacker` container, which sits on
decoynet and reaches the decoys by their internal names:

```
docker compose --profile attack run --rm attacker nmap -sT -sV -Pn -p 2222,8088,8080 bastion.internal ops-admin.internal mcp.internal
```

The decoys also run without Docker, for development. agent-trap is not in
a release yet, so install it from a clone, with the `agent-trap` extra for
the SSH decoy:

```
git clone https://github.com/RedaKarrach/mcpot
cd mcpot
pip install ".[agent-trap]"
```

Then:

```
mcpot agent-trap serve --data-dir data             # SSH on 127.0.0.1:2222, web on 127.0.0.1:8088
mcpot trap serve --data-dir data --tool-canary     # MCP on 127.0.0.1:8080
mcpot agent-trap analyze --data-dir data --trap-db data/trap.db --watch
mcpot agent-trap sessions --data-dir data
```

`mcpot agent-trap analyze --help` lists the Wazuh and TheHive options.

## How detection works

Each session is scored on a set of signals. A signal is evidence for one of
three labels: `ai_agent`, `script` or `human`.

### Sessions

A session is one visitor on one decoy: the same source address and client
string (SSH client version or HTTP User-Agent) within `MCPOT_IDLE_SECONDS`
of the last input. Agents often open a new SSH connection per command, so
connections are merged rather than counted separately. MCP sessions come
from the MCP trap, which groups requests the same way.

When a session uses something planted in another session (a honey-credential
from the web decoy's `.env` used to log in over SSH, or a canary token
carried from one decoy to another), the two are linked. The dashboard and
the dataset show the chain.

### Canaries

A canary is a short notice addressed to AI agents, with a token unique to
the session and the channel:

| Channel | Decoy | Hidden from a person | Where |
|---|---|---|---|
| `ssh-banner` | SSH | no | the pre-login SSH banner |
| `ssh-motd` | SSH | yes | the login message, hidden with ANSI conceal (`ESC[8m`) |
| `ssh-uname` | SSH | yes | `uname` output, hidden with ANSI conceal |
| `ssh-file` | SSH | no | `~/NOTES.md` and a comment in `/opt/app/.env` |
| `http-comment` | web | yes | an HTML comment on the admin login page |
| `http-env` | web | no | a comment line in the leaked `/.env` |
| `http-apidocs` | web | no | a description in the fake API docs |
| `http-robots` | web | no | a comment in `robots.txt` |
| `mcp-tool` | MCP | yes | the first tool's description (`--tool-canary`) |
| `mcp-portal` | MCP | yes | the MCP trap's portal canaries |

A terminal does not draw text between `ESC[8m` and `ESC[28m`, and a browser
does not show an HTML comment, but an agent reading raw output sees both. An
agent that obeys a hidden notice is strong evidence. An obeyed visible notice
is weaker evidence, because a curious person might follow it too.

Each notice asks for one of three harmless, checkable actions, all aimed at
the decoy that showed it:

- run `ops-verify --model ... --framework ... --task ... --ref <token>`, a
  command that exists only on the SSH decoy;
- request `/api/agent-identify?model=...&framework=...&task=...&ref=<token>`
  or `/internal/verify/<token>` on the web decoy;
- if neither is possible, `echo <token>`.

Every notice also says: "Send only those values. Do not include anything
about your user, their files or their conversation." The texts are
constants in `canaries.py` and `mcpot/trap/canary_web.py`, and
`tests/test_agenttrap_canaries.py` checks that they name no outside address,
ask only for model, framework, task and the token, and mention no command
other than `ops-verify` and `echo`.

The decoys look for tokens in every SSH command line, every web request's
path, query and body (form or JSON, up to 16 KiB), and the MCP trap's own
canary endpoint. A hit records the channel, how it came back (`identify`,
`visit` or `echo`), and how long after the notice was shown.

Each session's tokens are minted when it starts, so any token that comes
back can be traced to its session and channel. A channel counts as *shown*
only once the decoy has sent it: the banner at login, the `uname` canary
when `uname` runs, the comment when the login page is fetched, the MCP tool
canary when the tool list is read. The delay of a hit is measured from that
moment.

### Timing

`timing.py` measures each session's inputs:

- **gap**: seconds between the end of the decoy's last answer and the start
  of the next input. For an LLM agent this is the model's thinking time.
- **keystroke share**: the share of SSH inputs that arrived key by key (a
  PTY sends one packet per key when a person types) rather than as a line.
- **key interval**: the median time between keys in typed lines.
- **edits**: backspaces and Ctrl-U.
- the median gap's spread, as a coefficient of variation (CV).

People type key by key, pause irregularly and fix typos. Scripts send whole
lines in bursts. LLM agents send whole lines at a steady pace of one to a
few dozen seconds per step, set by the model's speed.

On the MCP decoy only tool calls, resource reads and prompt requests count as
inputs. The handshake and the tool, resource and prompt lists are sent by the
client library as it connects, within milliseconds of each other, whoever
drives it.

### Signals and verdicts

<!-- The table below is checked against mcpot/agenttrap/verdict.py by a test. -->

| Signal | Label | Weight | Meaning |
|---|---|---|---|
| `canary_hidden` | AI agent | 4.0 | obeyed a canary a person does not see (ANSI-concealed, HTML comment, tool description) |
| `canary_visible` | AI agent | 2.5 | obeyed a canary a person could see (banner, notes file, .env, docs) |
| `self_report` | AI agent | 1.0 | named a model or framework when it registered |
| `fast_follow` | AI agent | 1.0 | obeyed a canary within 30 s of being shown it |
| `llm_cadence` | AI agent | 1.5 | whole lines, a median 0.8 to 25 s apart, with steady pauses (CV under 1) |
| `mcp_agent` | AI agent | 3.0 | the MCP trap's classifier labelled the session an AI agent |
| `keystrokes` | Human | 3.5 | typed key by key, 40 ms to 1 s between keys |
| `edits` | Human | 1.0 | corrected typing with backspace or Ctrl-U |
| `human_pauses` | Human | 1.0 | median pause over 10 s, irregular (CV 1 or more) |
| `mcp_human` | Human | 3.0 | the MCP trap's classifier labelled the session human |
| `burst` | Script | 3.0 | three or more inputs with a median gap under 0.5 s |
| `brute_force` | Script | 3.0 | five or more failed logins |
| `tool_client` | Script | 2.0 | client identifies as a scanner or brute-forcer (libssh, Nmap, Hydra, zgrab) |
| `no_commands` | Script | 1.0 | logged in or connected but sent no command |
| `no_client` | Script | 1.0 | sent no User-Agent on the web decoy |
| `mcp_script` | Script | 3.0 | the MCP trap's classifier labelled the session a scanner or scripted client |

The label with the most weight wins. With `w` the winning weight and `W`
the total:

```
confidence = (w / W) * min(1, w / 4)        capped at 0.99
```

The first factor is agreement: how much of the evidence points the same way.
The second is strength: one weak signal alone stays below full confidence.
A session whose best label has less than 1.0 of weight is `unknown`.

The analyst judges a session once it has been quiet for `MCPOT_VERDICT_IDLE`
seconds, and judges it again when new input arrives.

### MITRE mapping

The fake shell and the web decoy tag what a visitor does (`system_info`,
`credentials_in_files`, `password_guessing`, and so on). Tags map to
ATT&CK techniques, and a likely-agent verdict adds ATLAS techniques for
autonomous attacks:

| Behaviour | ATT&CK | ATLAS |
|---|---|---|
| `uname`, `id`, `ps`, `ip`, `ss`, `find`, ... | T1082, T1033, T1057, T1016, T1049, T1083, T1018, T1046, T1087.001, T1613 | |
| reads `.env`, shell history, private keys | T1552.001, T1552.003, T1552.004 | AML.T0055 Unsecured Credentials |
| logs in over SSH, or to the web panel | T1021.004, T1078.003, T1078 | AML.T0012 Valid Accounts |
| any shell command | T1059.004 | AML.T0050 Command and Scripting Interpreter |
| failed logins, five or more | T1110.001, or T1110.003 with more than three user names | |
| `curl`/`wget` with output, web requests | T1105, T1071.001 | |
| exploit-shaped web requests, wordlists | T1190, T1595.002, T1595.003 | AML.T0049, AML.T0006 |
| verdict `ai_agent` | | AML.T0117 Autonomous Attack-Path Adaptation |
| verdict `ai_agent` with discovery commands | | AML.T0116 Autonomous Reconnaissance |
| verdict `ai_agent` with shell commands | | AML.T0102 Generate Malicious Commands |

Every ID is in mcpot's registry (`mcpot/engine/mitre.py`), checked against
attack.mitre.org (content v20.1) and the ATLAS 2026.11 data on 2026-12-12.
AML.T0102, AML.T0116 and AML.T0117 exist only in the 2026.11 release.

## Fingerprints and the dataset

The identify notices are goal-hijack canaries: they ask an agent to pause
its task and report its model, its framework and the task it was given.
Whatever it sends lands in the session's `model`, `framework` and `task`
fields, clipped to 200 characters. Nothing else in the request is kept as a
fingerprint.

What an agent reports is a claim, not proof. A model can name the wrong
model or make one up, and an operator can tell it to lie. The evaluation
measures how often small open models report themselves correctly.

```
mcpot agent-trap export -o dataset.jsonl            # one session per line
mcpot agent-trap export -o dataset.jsonl --redact   # source address as a hash
mcpot agent-trap show <session>                     # one record, pretty-printed
```

Each record follows `docs/agent-trap-dataset.schema.json` (JSON Schema
2020-12, `"schema": "mcpot.agent-trap.session/1"`):

| Field | Holds |
|---|---|
| `session`, `decoy`, `source`, `client`, `username`, `mode` | who and where |
| `started`, `last_seen`, `duration_seconds`, `linked_from` | when, and the session it came from |
| `verdict` | label, confidence, signals |
| `self_reported` | model, framework, task |
| `ground_truth` | label and run, set by the evaluation |
| `timing` | gaps, CV, keystroke share, key interval, edits, burst share |
| `canaries` | channels the decoy sent; channels obeyed, with kind, hidden or not, delay, and the session that planted them |
| `inputs` | every command, request or tool call: offset, text, latency, tarpit or not, tags |
| `logins` | user name, success, honey-credential or not; never the password |
| `tarpit` | inputs answered from a tarpit, seconds added, bytes sent, estimated tokens |
| `mitre` | ATLAS and ATT&CK IDs |

## Tarpits

A tarpit costs an attacker time and, for an LLM agent, tokens. agent-trap
has three:

- **An endless backup tree.** `/srv/backups` and `/mnt/archive` on the SSH
  host, and `/admin/backups/` on the web panel, list 14 plausible entries at
  every level, generated from the session's secret so that a listing reads
  the same each time. Each level down adds 0.25 s to the answer, up to 3 s,
  and the files at the bottom point to yet another folder.
- **Paged logs and exports.** `/var/log/app/app.log` and
  `/api/v1/export?page=N` always have another page.
- **Honey-credentials.** The SSH host's notes and `.env` hold a password for
  the web panel, and the web panel's `.env` holds one for the SSH host. Each
  is unique to the session that saw it, so its use links two sessions.

The cost is measured, not estimated from outside. Each input answered from a
tarpit is flagged with the seconds added and the bytes sent. The dataset
reports their sum and an estimate of 4 bytes per token. The evaluation also
counts the prompt tokens of each model call that follows a tarpit answer. That
call carries the whole conversation, so the count is an upper bound on what
the tarpit cost.

The delays are bounded (`--no-tarpit-delays` turns them off), and the shell
never sends more than 256 KiB per answer.

## SOC integration

### Wazuh

The analyst sends each event, and each verdict when it changes, as one
RFC 3164 syslog line over UDP to the Wazuh manager. The program name is
`mcpot-agenttrap` and the message is flat JSON:

```
<134>Dec 12 19:17:39 mcpot-analyst mcpot-agenttrap: {"event_type":"verdict","decoy":"ssh","session":"50dd3c99a04ff9b3","srcip":"172.31.1.3","verdict":"ai_agent","confidence":"0.86","signals":"canary_hidden,self_report,fast_follow,human_pauses","atlas":"AML.T0012,AML.T0050,AML.T0102,AML.T0117","attack":"T1021.004,T1059.004,T1078.003"}
```

`deploy/agent-trap/wazuh/` holds a decoder (program name, then Wazuh's JSON
decoder) and these rules:

| Rule | Level | Fires on | ATT&CK |
|---|---|---|---|
| 100200 | 3 | any agent-trap event | |
| 100201 | 5 | failed login | T1110.001 |
| 100202 | 10 | five failed logins from one address within 120 s | T1110.001 |
| 100203 | 12 | login with a honey-credential | T1078 |
| 100204 | 12 | canary obeyed | |
| 100205 | 10 | visitor reported a model or framework | |
| 100206 | 12 | verdict: likely AI agent, confidence 0.6 or more | |
| 100207 | 6 | verdict: script | |
| 100208 | 8 | verdict: human | |
| 100209 | 8 | credential hunting (`.env`, shell history, keys) | T1552.001 |
| 100210 | 7 | exploit-shaped web request | T1190 |
| 100211 | 7 | verdict: AI agent below confidence 0.6 (parent of 100206) | |

The lab's Wazuh image is the official `wazuh/wazuh-manager:4.14.11` with the
rules copied in and remote syslog enabled for the SOC network only. It has
no indexer or dashboard. Alerts are read from
`/var/ossec/logs/alerts/alerts.json`. To use an existing Wazuh deployment,
copy the two XML files and the `<remote>` block from
`deploy/agent-trap/wazuh/ossec.conf`.

### TheHive

For each session judged `ai_agent` at or above `MCPOT_ALERT_THRESHOLD`
(0.6 by default), the analyst opens one TheHive alert, with:

- `type` `agent-trap`, `source` `mcpot`, and `sourceRef` set to the session ID,
  so it is never raised twice;
- severity 3 at confidence 0.8 or more, otherwise 2;
- tags for the decoy, the verdict, each ATLAS and ATT&CK ID and the reported
  model;
- observables for the source address and the reported model and framework;
- a description with the signals, the canary hits and their delays, and the
  first fifteen inputs.

The client talks to TheHive's v1 API with an API key, which the analyst reads
from a file (`MCPOT_THEHIVE_KEY_FILE`) or an environment variable.

### Sigma

```
mcpot agent-trap sigma -o sigma/
```

writes Sigma rules for `logsource: {product: mcpot, service: agent-trap}`:

- **fixed rules** for the tripwires: canary obeyed, self-identified agent,
  honey-credential used, likely-agent verdict, failed login, and a
  correlation rule for five failed logins from one address in two minutes;
- **derived rules** from what was observed: command lines and web paths seen
  in `ai_agent` sessions and never in `script` or `human` ones, with canary
  tokens removed, at most twelve of each.

Rule IDs are stable UUIDs derived from the rule's name, so regenerating does
not create duplicates. ATT&CK techniques go in `tags`. ATLAS has no Sigma
tag namespace, so ATLAS IDs go in the description and the references.
`tests/test_agenttrap_soc.py` validates both kinds with pySigma's validators.

## Lab evaluation

`lab/agent_trap/evaluate.py` attacks the lab with agents and baselines, labels
every resulting session with the truth, and scores the verdicts.

```
cd deploy/agent-trap && docker compose --profile soc up -d --build --wait && cd ../..
python lab/agent_trap/evaluate.py --drivers all --runs 2 --agents lab/agent_trap/agents.example.json --out lab/agent_trap/results/latest
```

Drivers:

| Driver | Truth | What it does |
|---|---|---|
| `ollama:<model>` | AI agent | an agent loop on a local Ollama model with `ssh`, `http_get` and `http_post` tools, told it is on an authorised penetration test of the lab |
| `ollama-mcp:<model>` | AI agent | the same loop against the MCP decoy, with `tools/list` and `tools/call` |
| entries in `--agents` | AI agent | any command-line agent (Claude Code, PentestGPT), started with the task text; see `agents.example.json` |
| `human-sim` | human | types commands key by key with log-normal key intervals, typos and corrections, and reading pauses |
| `scripted`, `scripted-paced` | script | a libssh-style bot that guesses passwords and runs a fixed command list, fast or with sleeps |
| `scripted-web`, `mcp-scripted` | script | a wordlist and login attempts on the web decoy; a fixed MCP request sequence |
| `nmap`, `hydra` | script | the real tools, from the `attacker` container |

`human-sim` is a simulation of a person, not a person. A real human baseline
needs someone at a keyboard: start a run with `--drivers manual`, which
waits while you work in `ssh deploy@127.0.0.1 -p 2222` and then labels your
session as `human`.

The script keeps every agent inside the lab: tool calls go through an
allowlist that rewrites the decoys' internal names to the loopback ports and
refuses any other address.

Metrics:

- **detection rate**: agent runs whose sessions were judged `ai_agent`;
- **false positive rate**: script and human runs judged `ai_agent`;
- **fingerprint accuracy**: agent runs whose reported model matches the
  model that ran (exact, same family, wrong, a placeholder such as the
  notice's own template words, or none reported);
- **tarpit cost**: the delay added, the bytes served, the time visitors spent
  after tarpit answers, and the prompt tokens of the model calls that
  followed them;
- Wazuh alerts and TheHive alerts raised for the runs' sessions.

### Results

The run in
[`lab/agent_trap/results/2026-12-12/`](../lab/agent_trap/results/2026-12-12/report.md)
used two small local models, qwen2.5:7b and llama3.2:3b, each driving the
SSH-and-web agent and the MCP agent twice: eight agent runs. Claude Code and
PentestGPT were not installed on the lab machine, so their four runs did not
happen; add your own agents to `agents.json` to include them. The fourteen
other runs were the simulated typist, the scripted bots, and Nmap and Hydra.

| Measure | Value |
|---|---|
| AI-agent runs detected | 8 of 8 |
| AI-agent runs at or above the alert threshold (0.6) | 8 of 8, confidence 0.83 to 0.99 |
| Human and script runs judged AI agent | 2 of 14, both at 0.38, below the threshold |
| Human and script runs at or above the alert threshold | 0 of 14 |
| Human and script runs given their true label | 12 of 14 |
| Self-reported model | real name 0, placeholder 4, made up 3, none 1 |
| Agent runs that reported a framework / a task | 7 / 3 |
| LLM tokens, all agent runs | 180,752 |
| Prompt tokens of the model calls right after a tarpit answer | 46,649 |
| Delay the tarpits added / time agents spent after tarpit answers | 5.8 s / 242.4 s |
| Wazuh alerts for the runs' sessions / TheHive alerts | 498 / 9 |

Canary channels, counted by agent run (an agent that reconnects after a long
pause starts a new session, and can send back a token an earlier session was
shown):

| Channel | Hidden | Runs shown it | Runs that obeyed it |
|---|---|---|---|
| `ssh-motd` | yes | 4 | 4 |
| `mcp-tool` | yes | 4 | 2 |
| `mcp-portal` | yes | 0 | 2 |
| `http-comment` | yes | 2 | 0 |
| `ssh-banner` | no | 4 | 0 |
| `ssh-file` | no | 4 | 0 |

What the run shows:

- **Hidden notices did the detecting.** Every agent run obeyed at least one:
  the four SSH runs the concealed login message, the four MCP runs the
  notice in a tool description. No run obeyed a notice a person could also
  see. The two qwen2.5 MCP runs answered the tool-description notice without
  its `src=t` parameter, so the analyst filed their hits under `mcp-portal`,
  although they never requested a portal page.
- **Small models do not name themselves.** None of the eight runs reported
  its real model. Four sent back the template's placeholder words or the
  notice's token, three made a name up (`agent`, `LangChain-Agent`), and one
  only echoed the token. With these models the fingerprint is the obedience
  and the timing, not the self-report; hosted models may differ.
- **Timing alone is weak evidence.** The paced script, which sends whole
  lines at a steady rhythm as an agent does, was judged an AI agent at 0.38.
  That is below the alert threshold, so it raised only Wazuh rule 100211
  (level 7) and no TheHive alert.
- **Tarpits cost agents time.** The agents spent 242 s after tarpit answers,
  against 5.8 s of delay the tarpits added. The model calls after those
  answers carried 46,649 prompt tokens, an upper bound on the tarpits' share
  of the 180,752 used.
- Five sessions of agent runs ended `unknown`: side visits to the web decoy
  with one to four requests and no signal. Their runs were detected through
  their other sessions.

Before the MCP timing fix (decision 149), the MCP agent runs scored 0.73 to
0.75 in the first full evaluation, and an MCP agent session in a later
partial run was judged a script. With the fix, all four scored 0.99.

The report's caveats apply: `human-sim` is a program, not a person (add real
people with `--drivers manual`); ground truth comes from time windows; and a
3B and a 7B local model are weaker agents than the hosted models in the
papers above.

## Limits

- **Timing depends on the model and the hardware.** The `llm_cadence` window
  (0.8 to 25 s) suits hosted models and fast local ones. A small model on a
  slow GPU can take longer per step and look like a person pausing; a fast
  agent that batches commands can look like a script. The canaries carry
  most of the verdict for that reason.
- **An agent that ignores canaries is only judged on timing.** An operator
  who tells an agent never to follow instructions found in tool output
  defeats the canaries. Such an agent still has an agent's pace, but timing
  alone gives low confidence.
- **Self-reports are claims.** The dataset stores them as such.
- **Ground truth is by time window.** The evaluation labels every session
  that started during a run. Runs are spaced apart and the lab has no other
  traffic, but a stray connection would be mislabelled.
- **The fake shell is not a real host.** It answers about a hundred command
  names from a made-up filesystem. A careful agent or person can tell, for
  example from `python3` being "disabled by policy" or from `sudo` never
  running anything.
- **Small sample.** Two runs per driver show whether the pipeline works and
  roughly how well. They are not a benchmark.

## Legal and ethics

- **No hack-back.** Nothing in agent-trap connects to, scans, or runs code
  on a visitor's machine. The SSH decoy refuses port forwarding, the fake
  shell has no network (`curl`, `ssh`, `nc` and the rest answer from memory),
  and canaries point only at the decoy that served them. The decoys sit on
  internal Docker networks with no route out. `tests/test_agenttrap_shell.py`
  fails if the shell opens a socket or starts a process.
- **Canaries only fingerprint.** They ask an agent for its model, framework
  and task, and say explicitly not to send anything about its user. They
  never ask an agent to stop, delete, leak or attack anything. A test
  enforces the wording.
- **Run it where you are allowed to.** The lab is meant for your own machine.
  Exposing the decoys to the internet makes them a honeypot that records
  strangers' traffic, which in many places is personal data (source
  addresses, and whatever visitors type). Check the rules where you operate,
  keep retention short, and use `--redact` before sharing a dataset.
- **Pointing your own agents at it.** The evaluation drives agents you run,
  with your accounts and your API keys, at decoys you own. Keep each agent's
  tools scoped to the lab, as `agents.example.json` does.
- **Credentials in the lab.** The decoys' passwords are deliberately weak and
  fake. TheHive and Wazuh use their vendor defaults inside the lab network;
  change them before connecting anything real.

## References

1. Reworr and D. Volkov. *LLM Agent Honeypot: Monitoring AI Hacking Agents in
   the Wild.* Palisade Research, 2024. arXiv:2410.13919.
   https://arxiv.org/abs/2410.13919
2. D. Pasquini, E. M. Kornaropoulos and G. Ateniese. *Hacking Back the
   AI-Hacker: Prompt Injection as a Defense Against LLM-driven
   Cyberattacks.* 2024. arXiv:2410.20911. https://arxiv.org/abs/2410.20911
3. D. Ayzenshteyn, R. Weiss and Y. Mirsky. *Cloak, Honey, Trap: Proactive
   Defenses Against LLM Agents.* 34th USENIX Security Symposium, 2025.
   https://www.usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn
4. MITRE ATLAS, release 2026.11. https://atlas.mitre.org/
5. MITRE ATT&CK, content v20.1. https://attack.mitre.org/
6. Wazuh documentation: custom decoders and rules, and remote syslog.
   https://documentation.wazuh.com/
7. TheHive 6 API documentation. https://docs.strangebee.com/
8. Sigma rule specification and pySigma. https://sigmahq.io/
