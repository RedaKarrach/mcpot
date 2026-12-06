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
- Read [docs/THREAT-MODEL.md](../docs/THREAT-MODEL.md) for what the trap
  does and does not protect against.

## What runs

`deploy/docker-compose.yml` runs three containers:

- `trap`: mcpot as user 10001, read-only root filesystem, all capabilities
  dropped, `no-new-privileges`, 256 MB memory, half a CPU, 128 processes. It
  is attached only to an internal network, so it cannot open outbound
  connections. Its data lives in the `trap-data` volume.
- `caddy`: the only container with published ports and outbound access. It
  terminates TLS (automatic certificates) and forwards to the trap, replacing
  any `X-Forwarded-For` the visitor sent with the real address. The trap
  trusts that header from Caddy's fixed address only.
- `dashboard`: the same image running `mcpot dashboard`, hardened like the
  trap, on a second internal network the trap cannot reach. Caddy forwards
  port 8081 to it, and compose publishes that port on the host's
  `127.0.0.1` only. See [Dashboard](#dashboard).

On any host with Docker:

```
cd deploy
cp .env.example .env      # set MCPOT_DASHBOARD_TOKEN; MCPOT_SITE to your domain for TLS
docker compose up -d --build
docker compose exec trap mcpot trap sessions
```

## Oracle Cloud Always Free, step by step

Written from Oracle's, Docker's and Caddy's documentation as it read on
2026-12-05. Console labels move around; if one differs, look for the
nearest match.

### 1. Create the VM

In the OCI Console, create a compute instance:

- **Image:** Canonical Ubuntu 24.04.
- **Shape:** either Always Free shape works. `VM.Standard.A1.Flex` (Arm)
  gives up to 2 OCPUs and 12 GB of memory in total across your Always Free
  A1 instances. `VM.Standard.E2.1.Micro` (AMD) has 1/8 of an OCPU and 1 GB,
  which runs the three containers but builds the image slowly. The base
  images (`python:3.13-slim`, `caddy:2`) exist for arm64 and amd64.
- **Networking:** a public subnet, with a public IPv4 address.
- **SSH keys:** add your public key. The user on Oracle's Ubuntu images is
  `ubuntu`.

Oracle may reclaim an Always Free instance it considers idle: over 7 days,
95th-percentile CPU and network use under 20%, and memory too on A1. A quiet
trap can look idle by that measure. Back up its data (step 8) and be ready to
recreate the VM.

### 2. Allow ports 80 and 443 in the security list

The security list of the instance's subnet decides what reaches the VM. In
the Console: Networking, Virtual cloud networks, your VCN, Security, the
subnet's security list, Security rules, **Add Ingress Rules**. Add two
stateful rules:

| Source CIDR | IP Protocol | Destination Port Range |
|---|---|---|
| `0.0.0.0/0` | TCP | `80` |
| `0.0.0.0/0` | TCP | `443` |

Keep SSH (22) as the only other ingress rule, limited to your own address
range if you can. Add nothing for 8081: the dashboard is reached through SSH.

### 3. Open the same ports in the instance firewall

Oracle's Ubuntu images also filter traffic on the instance, with iptables
rules kept in `/etc/iptables/rules.v4`. Oracle says not to use `ufw` on these
images: it can remove the rules that let the instance reach its boot volume.
Edit the file instead:

```
ssh ubuntu@<public-ip>
sudo cp /etc/iptables/rules.v4 /etc/iptables/rules.v4.orig
sudo grep -n -e "--dport 22" -e "REJECT" /etc/iptables/rules.v4
sudo nano /etc/iptables/rules.v4
```

Below the line that accepts port 22 and above the first `REJECT` line, add:

```
-A INPUT -p tcp -m state --state NEW -m tcp --dport 80 -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 443 -j ACCEPT
```

Then load the file:

```
sudo sh -c 'iptables-restore < /etc/iptables/rules.v4'
```

Do this before installing Docker. Docker adds its own iptables rules, and
`iptables-restore` replaces them; if you reload the file later, run
`sudo systemctl restart docker` afterwards.

### 4. Install Docker Engine

From Docker's apt repository, as Docker documents it for Ubuntu:

```
sudo apt update
sudo apt install ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc

sudo tee /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF

sudo apt update
sudo apt install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo docker run hello-world
```

To run `docker` without `sudo`, add yourself to the `docker` group, then log
out and back in. Membership of that group is equivalent to root on the VM.

```
sudo usermod -aG docker $USER
```

Ports that Docker publishes bypass host firewalls such as `ufw`. The compose
file publishes 80 and 443 to everyone and the dashboard on `127.0.0.1` only;
that binding, not the firewall, is what keeps the dashboard private.

### 5. Start mcpot

```
git clone --branch v0.1.2 --depth 1 https://github.com/RedaKarrach/mcpot.git
cd mcpot/deploy
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
nano .env                 # paste that value after MCPOT_DASHBOARD_TOKEN=
docker compose up -d --build
docker compose ps
```

From your own machine, `curl -i http://<public-ip>/` should return the fake
portal. That request is recorded like any visitor's:
`docker compose exec trap mcpot trap sessions` lists it.

### 6. Give it a domain with TLS

Create a DNS `A` record (and `AAAA` if you use IPv6) for the trap's name,
pointing at the VM's public address, and wait until it resolves. Then set in
`.env`:

```
MCPOT_SITE=trap.example.org
MCPOT_PUBLIC_URL=https://trap.example.org
```

and run `docker compose up -d` again. Caddy obtains a certificate from
Let's Encrypt and renews it; ports 80 and 443 must stay reachable for that.
`docker compose logs caddy` shows the result, and the certificate is kept in
the `caddy-data` volume. Certificates are published in Certificate
Transparency logs, which scanners watch, so expect visitors soon after.

### 7. Read the dashboard through an SSH tunnel

From your own machine:

```
ssh -N -L 8081:127.0.0.1:8081 ubuntu@<public-ip>
```

Open `http://127.0.0.1:8081/` and sign in with the token from `.env`. More
in [Dashboard](#dashboard).

### 8. Back up, update and wipe

Back up the trap's data (the database, the JSONL files and `secret.key`):

```
docker compose stop trap
docker compose cp trap:/data ./trap-backup
docker compose start trap
```

The backup holds visitor addresses and the honeytoken secret. Keep it
private and delete it when you no longer need it.

Update to a later release:

```
git fetch --tags && git checkout v0.1.1     # the release you want
docker compose up -d --build
```

Wipe:

- **The captured data, keeping the trap running:**
  `docker compose exec trap mcpot trap purge --all --yes` deletes every
  session, event, served token and JSONL file.
- **Everything mcpot stored on the VM:** `docker compose down -v` removes the
  containers with their logs and the `trap-data`, `rules`, `caddy-data` and
  `caddy-config` volumes. Then delete `deploy/.env`, `deploy/reports/*.json`
  and any backups or exports you made.
- **The VM itself:** terminate the instance in the Console and delete its
  boot volume with it.

## Configuration

Set in `deploy/.env`:

| Variable | Default | Meaning |
|---|---|---|
| `MCPOT_SITE` | `:80` | Caddy site address. A domain name turns on automatic TLS; ports 80 and 443 must be reachable. |
| `MCPOT_PUBLIC_URL` | request host | Base URL that honeytoken URLs point to. |
| `MCPOT_PERSONA` | `devops` | `devops`, `postgres` or `filesystem` (`mcpot trap personas`). |
| `MCPOT_ORG_NAME` | `Platform Engineering` | Team name on the fake portal. |
| `MCPOT_RETENTION_DAYS` | `30` | Events older than this are deleted, from the database and the JSONL files. |
| `MCPOT_HTTP_PORT`, `MCPOT_HTTPS_PORT` | `80`, `443` | Host ports Caddy publishes. |
| `MCPOT_DASHBOARD_TOKEN` | none, required | Dashboard sign-in token, at least 32 characters. Compose refuses to start without it. |
| `MCPOT_DASHBOARD_NAME` | `mcpot` | Instance name in the dashboard's sidebar and breadcrumbs. |
| `MCPOT_DASHBOARD_PORT` | `8081` | Host port for the dashboard, bound to `127.0.0.1`. |

Container logs use the `json-file` driver capped at three files of 10 MB.

## Without Docker

```
pip install "git+https://github.com/RedaKarrach/mcpot@v0.1.2"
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

## Dashboard

The dashboard shows what the trap recorded and lets you review candidate
rules. It has no user accounts: anyone with the token can read every
session, including visitor addresses, and promote or reject candidates.
Keep it off the internet.

Generate a token and put it in `.env` (Docker) or the environment:

```
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

**Reach it through an SSH tunnel.** With Docker Compose the dashboard
listens on the trap host's `127.0.0.1:8081`. From your machine:

```
ssh -N -L 8081:127.0.0.1:8081 you@trap-host
```

then open `http://127.0.0.1:8081/` and paste the token. The tunnel is the
transport encryption; the port speaks plain HTTP. Do not change the port
mapping to `0.0.0.0` or put the dashboard behind a public site in Caddy. If
SSH is not an option, use a VPN, not a public address.

Without Docker, `mcpot dashboard` binds `127.0.0.1:8081` by default:

```
export MCPOT_DASHBOARD_TOKEN=...
mcpot dashboard --data-dir /var/lib/mcpot --rules-dir ./rules
```

It warns if you pass a `--host` that is not a loopback address. In the
compose file it binds `0.0.0.0` inside its container, on an internal
network only Caddy can reach, so it prints that warning at every start.

**Candidates and reports in the Docker setup.** Rules live in the `rules`
volume, mounted at `/rules` in the dashboard container:

```
docker compose exec dashboard mcpot rules extract --rules-dir /rules
docker compose cp dashboard:/rules/. ./rules-from-trap/
```

The first writes candidates for review in the dashboard; the second copies
promoted rules (and the candidate files, which hold raw attacker payloads)
to the host, for example into a checkout's `rules/`. Audit reports are read
from `deploy/reports/`, mounted read-only:

```
mcpot audit config ~/.cursor/mcp.json -f json -o deploy/reports/cursor.json
```

## How this was tested

The `docker` job in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)
builds the image, starts this compose file and runs
[`tests/e2e/compose_e2e.py`](../tests/e2e/compose_e2e.py): a scanner, an AI
agent and a scripted MCP client visit the trap through Caddy, the sessions
must be labelled `scanner`, `ai_agent` and `mcp_client`, `rules extract` must
write a candidate from the two `kubectl` sessions, and the dashboard must
refuse a wrong token and show both. The Oracle steps above have not been run
on an OCI instance for this release.
