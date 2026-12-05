# Deploying the trap

## Before you start

- **The trap only collects what visitors send to it.** It does not scan,
  track or contact anyone. It records each request it receives: source
  address, headers, body, timing.
- **IP addresses can be personal data.** Logging them may be regulated where
  you, your host or your visitors are (in the EU, the GDPR). Check your local
  legal requirements before running the trap on the internet, and set the
  retention to what you can justify (`MCPOT_RETENTION_DAYS`, default 30).
- Run it on a host that holds nothing else of value.

## Docker Compose (recommended)

`deploy/docker-compose.yml` runs two containers:

- `trap`: mcpot as user 10001, read-only root filesystem, all capabilities
  dropped, `no-new-privileges`, 256 MB memory, half a CPU, 128 processes. It
  is attached only to an internal network, so it cannot open outbound
  connections. Its data lives in the `trap-data` volume.
- `caddy`: the only container with published ports and outbound access. It
  terminates TLS (automatic certificates) and forwards to the trap, replacing
  any `X-Forwarded-For` the visitor sent with the real address. The trap
  trusts that header from Caddy's fixed address only.

```
cd deploy
cp .env.example .env      # set MCPOT_SITE to your domain for TLS
docker compose up -d --build
docker compose exec trap mcpot trap sessions
```

| Variable | Default | Meaning |
|---|---|---|
| `MCPOT_SITE` | `:80` | Caddy site address. A domain name turns on automatic TLS; ports 80 and 443 must be reachable. |
| `MCPOT_PUBLIC_URL` | request host | Base URL that honeytoken URLs point to. |
| `MCPOT_PERSONA` | `devops` | `devops`, `postgres` or `filesystem` (`mcpot trap personas`). |
| `MCPOT_ORG_NAME` | `Platform Engineering` | Team name on the fake portal. |
| `MCPOT_RETENTION_DAYS` | `30` | Events older than this are deleted, from the database and the JSONL files. |
| `MCPOT_HTTP_PORT`, `MCPOT_HTTPS_PORT` | `80`, `443` | Host ports Caddy publishes. |

Container logs use the `json-file` driver capped at three files of 10 MB.

## Without Docker

```
pip install .            # from a checkout; `pip install mcpot` once 0.1.0 is on PyPI
mcpot trap serve --host 0.0.0.0 --port 8080 --data-dir /var/lib/mcpot
```

Run it as an unprivileged user, behind a reverse proxy that sets
`X-Forwarded-For`, and tell the trap which address the proxy has:
`--trusted-proxies 127.0.0.1/32`. Block outbound traffic for that user at
the firewall. Every option also reads an `MCPOT_*` environment variable; see
`mcpot trap serve --help`.

## Data and housekeeping

- `trap.db` (SQLite) holds sessions, events, served honeytokens and token
  hits. `events.jsonl` mirrors every event, one file per UTC day.
- `secret.key` is created on first start. It keys the honeytokens: keep it,
  or tokens served before a restart can no longer be traced. Back it up with
  the database, never commit it.
- Retention runs at start and every hour. `mcpot trap purge --older-than N`
  deletes older events now; `mcpot trap purge --all --yes` deletes everything
  the trap recorded, including the JSONL files.
- `mcpot trap export -o events.jsonl` writes the events for analysis or as a
  rule fixture.
