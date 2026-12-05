# mcpot

MCP honeypot and MCP security auditor. Under development; the full README lands with the first release.

## Audit (available now)

```
mcpot audit server --stdio "npx -y some-server@1.2.3"   # scan what a server advertises
mcpot audit server --http https://host/mcp -H "Authorization: Bearer $TOKEN"
mcpot audit config                                     # your client configs + this folder
mcpot audit config path/to/repo -f sarif -o mcpot.sarif
mcpot lock --stdio "npx -y some-server@1.2.3"          # pin tool hashes in mcpot.lock
mcpot audit server --stdio "npx -y some-server@1.2.3" --lock mcpot.lock
mcpot audit exposure https://your-server.example/mcp   # only servers you own or may test
```

Exit codes: 0 clean, 1 findings at or above `--fail-on` (default `high`), 2 the audit could not run.

## Trap (available now)

```
mcpot trap serve                       # fake MCP server at /mcp, AI-canary portal at /
mcpot trap personas                    # devops (default), postgres, filesystem
mcpot trap sessions                    # who came: class, severity, ATLAS IDs
mcpot trap show 9eba54                 # one visitor: why that class, requests, findings, tokens
mcpot trap classify                    # label sessions now (a running trap does it every 30 s)
mcpot trap token "itk_zorpli3xswpr6nfgfgh4"   # who was this honeytoken served to?
mcpot trap export -o events.jsonl
mcpot rules test --fixtures tests/fixtures    # every rule against the fixtures, with hits
```

```
$ mcpot trap serve --port 18944 --data-dir ...
trap http://127.0.0.1:18944/mcp  persona devops (ops-toolkit 2.3.0, 5 tools)  rules 6  data ...\trap.db  retention 30d
```

On the capture behind `tests/fixtures/trap/events.jsonl` (eight fictional
visitors):

```
$ mcpot trap classify --all --data-dir ...
CLASS        SESSIONS   MEDIAN CONFIDENCE
─────────────────────────────────────────
scanner             3                0.38
ai_agent            2                0.64
human               1                0.62
mcp_client          1                0.63
unknown             1                   -
classified 8 sessions
```

Tools never run anything: they answer from static fake data that carries
per-visitor honeytokens. The canaries only ask an agent to identify itself.
Every request is checked against the trap rules (MCPOT-019 to MCPOT-024) and
shows its MITRE ATLAS and ATT&CK IDs. Every session gets a class (`scanner`,
`ai_agent`, `mcp_client`, `human` or `unknown`) from weighted signals listed
in [docs/CLASSIFIER.md](docs/CLASSIFIER.md). The class is a heuristic built
from what the visitor chose to send, so it can be fooled: treat it as a lead,
not a verdict.
See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and, before exposing it,
[docs/DEPLOY.md](docs/DEPLOY.md).

## From trap to rule (available now)

```
mcpot rules extract                    # candidate rules from what the trap caught
mcpot rules promote MCPOT-C-8d7e1703 --atlas AML.T0053   # after review, into rules/
mcpot rules reject MCPOT-C-8d7e1703 --reason "our own deploy script"
```

On the same capture, run from a folder holding a copy of the bundled rules in
`rules/` and the trap database in `data/`:

```
$ mcpot rules extract --data-dir data
read 32 events from data\trap.db: 10 tool-call arguments, 3 probe paths
skipped 5 matched by reviewed rules (MCPOT-019 3, MCPOT-022 1, MCPOT-020 1), 4 not payload-like, 1 path browsers or clients request on their own
CANDIDATE          SOURCE      SESSIONS   EVENTS   FILE   PATTERN
────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
MCPOT-C-8d7e1703   tool args          2        2   new    (?<!\w)kubectl\s{1,8}get\s{1,8}secrets\s{1,8}-n\s{1,8}\w{1,16}
                                                          \s{1,8}-o\s{1,8}\w{1,16}(?!\w)
1 cluster seen from fewer than 2 sessions (lower --min-sessions to see them)
1 new, 0 updated, 0 unchanged, 0 edited in rules\candidates
next: review MCPOT-C-8d7e1703, then `mcpot rules promote MCPOT-C-8d7e1703 --atlas AML.T0053`

$ mcpot rules promote MCPOT-C-8d7e1703 --atlas AML.T0053 --atlas AML.T0055 --attack T1552.007 --severity high
promoted MCPOT-C-8d7e1703 -> MCPOT-025  rules\MCPOT-025-args-kubectl-get-secrets.yaml  experimental, high, AML.T0053 AML.T0055 T1552.007
next: `mcpot rules test rules` to run its examples. The audit and the trap load the bundled rules unless given --rules, which replaces them: `--rules rules` loads only that folder
```

The fixture agent and a scripted client both sent `kubectl get secrets`, and
no bundled rule matched it. The promoted rule also reads tool descriptions,
server instructions, parameter values and config arguments, so the audit now
flags a client config that runs the same command:

```
$ mcpot audit config project --rules rules
read project/.mcp.json  Claude Code / Copilot  1 server

[HIGH] MCPOT-025 args-kubectl-get-secrets project/.mcp.json:5 › cluster-report › args[1]
    trap-tool-args
    kubectl get secrets -n prod -o json > /tmp/report.json

SEVERITY   COUNT
────────────────
HIGH           1
1 finding (1 high)
1 at or above high: exit 1
```

`mcpot trap classify --rescan --rules rules` applies the rule to stored
events (`rescanned 32 events with 7 rules: 23 findings`), and the scripted
client's session goes from info to high. A second `extract` counts the two
payloads as `MCPOT-025 2` under "matched by reviewed rules" and writes no
candidate.

Nothing is promoted without a person and a verified MITRE mapping, and the
candidate files (raw attacker payloads) are git-ignored. Patterns follow the
shape of the text, not its meaning, so the same attack in different syntax
gives separate candidates. Details and limits:
[docs/RULES.md](docs/RULES.md#candidate-rules).

## Dashboard (available now)

```
export MCPOT_DASHBOARD_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
mcpot dashboard                        # http://127.0.0.1:8081/, sign in with the token
```

```
$ mcpot dashboard
error set MCPOT_DASHBOARD_TOKEN; generate one with: python -c "import secrets; print(secrets.token_urlsafe(32))"

$ mcpot dashboard --data-dir data
dashboard http://127.0.0.1:8081/  data data\trap.db  rules rules  reports data\reports
```

Pages: an overview (events per session class over time, class split, top
source IPs, MITRE techniques, trap rules hit, latest candidates; every
number links to the matching sessions), a sortable and filterable session
list that can refresh itself, one session's timeline with every JSON-RPC
request, its classifier reasons with weights and the honeytokens it was
served, candidate review next to the captured evidence with Promote and
Reject, and the JSON audit reports in `--reports` (default
`<data dir>/reports`, written with `-f json -o`). Keys: `/` search, `j`/`k`
rows, `g s` sessions, `?` the full list. Light and dark themes; the choice
is kept per browser.

It opens `trap.db` read-only. The only writes are Promote and Reject, which
do what `mcpot rules promote` and `mcpot rules reject` do. It listens on
127.0.0.1 and is meant to be reached through an SSH tunnel
([docs/DEPLOY.md](docs/DEPLOY.md#dashboard)); never expose it publicly.
Limits: one shared token and no user accounts, no GeoIP or ASN data (it
shows source IPs), times in UTC, and the live session list polls every 10 s.
