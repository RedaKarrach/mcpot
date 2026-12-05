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

On the capture behind `tests/fixtures/trap/events.jsonl` (seven fictional
visitors):

```
$ mcpot trap classify --all --data-dir ...
CLASS      SESSIONS   MEDIAN CONFIDENCE
───────────────────────────────────────
scanner           3                0.38
ai_agent          2                0.64
human             1                0.62
unknown           1                   -
classified 7 sessions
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
