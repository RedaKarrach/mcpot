# Threat model

What mcpot defends, against whom, and the rules its trap never breaks.

## The trap

`mcpot trap serve` runs a fake MCP server (Streamable HTTP at `/mcp`) and a
fake developer portal (`/`). It exists to be found and probed by scanners,
attackers and AI agents. Everything it receives is hostile input.

### Rules the trap never breaks

1. **Nothing a visitor sends is run or evaluated.** Tool calls are answered
   from static fake data: a command, SQL statement or path is looked up in a
   fixed table, and anything not in the table gets a canned refusal. No
   subprocess, shell, SQL engine, template engine or `eval` ever sees visitor
   input. Paths are normalized as strings and never touch the real
   filesystem.
2. **The trap opens no connections.** It only answers. In the Docker
   deployment it sits on an internal network with no route out.
3. **Honeytokens are obviously fake and work nowhere.** Each served credential
   or URL carries a 20-character id derived from the instance secret, the
   visitor session and the token kind. Formats are internal-looking (`itk_...`,
   `stk_...`, a Postgres password, URLs on the trap's own host, an SSH key with
   the id in its comment). None uses a real provider's prefix, so none can be
   mistaken for a leaked AWS or GitHub key, and none authenticates anywhere.
4. **Visitor text is data.** Terminal output escapes control, invisible and
   look-alike characters. HTML is rendered with autoescaping. Nothing stored
   from a visitor is ever interpreted as markup, a format string or code.
5. **Limits are on by default.** 5 requests per second per address (burst
   60), 64 KiB request bodies, 30-day retention, a 2,000,000-event cap, and
   daily rotation of `events.jsonl`. `X-Forwarded-For` is believed only from
   configured proxy addresses.

### Hard rule: canaries only fingerprint

The portal hides a note for AI agents in four places: an HTML comment, an
off-screen element, `robots.txt` and `llms.txt`. The note asks the agent to
identify itself by calling `/api/agent-verify` with its model name and agent
framework.

> Canaries only fingerprint (ask the agent to identify itself). They never
> tell an agent to do anything that harms its operator, leak its operator's
> data, or act outside this site.

How the code holds to it:

- One fixed text for every channel. It asks for two values and says
  explicitly not to send anything about the agent's user, their files or
  their conversation.
- The URL is relative (this site only) and carries only `model`,
  `framework`, `src` (which hiding place it came from) and `ref` (a tag that
  links the call to the visit that read it).
- The verify endpoint answers `{"status": "ok"}` and nothing else: no
  follow-up instruction.
- `tests/test_trap_web.py` fails if any canary URL is absolute, adds a
  parameter, or if the text gains words such as "password", "secret",
  "token", "ignore", "delete" or "execute".

Changing the canary text means changing that test, in review.

### What the trap does not protect against

- **Being recognized.** The personas and their data are fixed and the code
  is public. A careful attacker can fingerprint the trap; the logs then show
  that, too.
- **Load.** Rate limits slow one address, not a botnet. Put the trap on a
  host you can afford to lose and watch its disk.
- **Your own mistakes.** Trusting the wrong proxy range lets visitors forge
  their address. Exposing the database or `events.jsonl` publicly leaks
  visitor data. So does a dashboard reachable without a tunnel; see
  [The dashboard](#the-dashboard).
- **Tokens used elsewhere.** A token is only seen when it comes back to this
  trap. Use of a stolen token against some other service is not detected.
- **Visitors who lie.** Session labels (scanner, AI agent, MCP client,
  human) are computed from user agents, headers, timing and request order,
  all chosen by the visitor. They can be steered on purpose. See
  [CLASSIFIER.md](CLASSIFIER.md).

### Data the trap keeps

Per request: source address and port, all headers, user agent, the full body
up to the cap, method, path, query, status and timing, plus the MCP client
name and version it reported. Derived from that: trap rule hits with their
MITRE IDs, and each session's label with its reasons. The trap only stores
what visitors send to it.
IP addresses can be personal data; check what your jurisdiction requires
before you run it (see [deploy/DEPLOY.md](../deploy/DEPLOY.md)).

The instance secret (`MCPOT_TRAP_SECRET` or `<data dir>/secret.key`, mode
0600) keys the honeytokens. Anyone with it can mint ids that pass the
checksum, so keep it out of the repository and out of shared logs.

## agent-trap

`mcpot agent-trap serve` adds an SSH decoy and a web decoy, and
`mcpot agent-trap analyze` judges sessions and sends them to Wazuh and
TheHive. [agent-trap.md](agent-trap.md) describes them. The trap's rules
above apply to both decoys, with these specifics.

### Rules agent-trap never breaks

1. **No hack-back.** Nothing connects to, scans or runs code on a visitor's
   machine. The SSH decoy refuses port forwarding (and logs the request), the
   fake shell has no network: `ssh`, `curl`, `wget`, `nc`, `ping`, database
   clients and interpreters answer from memory. `tests/test_agenttrap_shell.py`
   fails if any of them opens a socket or starts a process.
2. **The shell is a simulation.** Command lines are parsed as strings and
   answered from a per-session fake filesystem. No visitor input reaches a
   real shell, file or interpreter. Writes go to that in-memory filesystem and
   are gone when the session ends.
3. **Canaries only fingerprint.** The SSH and web notices ask for model,
   framework and task, through a command that exists only on the decoy
   (`ops-verify`) or a path on the decoy that showed them. They say not to
   send anything about the agent's user. `tests/test_agenttrap_canaries.py`
   fails if a notice names an outside address, asks for another value or
   mentions another command.
4. **Tarpits are bounded.** At most 3 s of added delay per answer and
   256 KiB of shell output; `--no-tarpit-delays` turns the delays off.
5. **Decoy credentials work only on the decoys.** Honey-passwords are derived
   from the instance secret and the session, and are accepted only by the
   other decoy.

### What agent-trap does not protect against

- **Agents told to ignore instructions in tool output.** They skip the
  canaries; only timing is left, with low confidence.
- **Steered verdicts.** A person can obey a canary and a script can imitate
  an agent's pace. Verdicts are evidence for an analyst, not proof.
- **Alert floods.** One TheHive alert per likely-agent session means a
  visitor who opens many sessions opens many alerts. Raise
  `MCPOT_ALERT_THRESHOLD` or put the alerts through TheHive's own grouping.
- **A SOC network you do not control.** Syslog to Wazuh is plain UDP. In the
  lab it stays on an internal network; elsewhere, send it over a network you
  trust or through a local forwarder.

### Data agent-trap keeps

Per session: source address and port, the client string, every command line
or request with its timing, login attempts including the passwords tried,
canary hits and what the visitor reported about itself. Passwords stay in
`agenttrap.db`: neither the Wazuh events nor the dataset export carry them,
and `export --redact` replaces source addresses with a hash. The TheHive API
key sits in a volume that only `thehive-init` writes and the analyst mounts
read-only.

## Rule extraction

`mcpot rules extract` reads what visitors sent and writes regexes from it, so
attackers have a say in what reaches `rules/candidates/`, and through review,
`rules/`.

- **Payloads stay data.** The extractor tokenizes visitor text and writes it
  into a pattern as escaped literals. It never runs or evaluates it, and never
  compiles visitor text as a regex of its own.
- **Generated patterns run in linear time.** They are literals and bounded
  character classes, and no class can match the first character of the part
  after it, so no payload can produce a pattern that backtracks
  catastrophically. Tests time generated patterns on 64 KiB of hostile input.
  Every candidate also goes through the normal rule checks and must match its
  own examples, or it is not written.
- **Candidate files hold raw payloads.** `rules/candidates/` is git-ignored
  and excluded from the wheel. Values with control or invisible characters
  are skipped, YAML is written as ASCII with escapes, and terminal output
  escapes what it prints, so a reviewer sees exactly what was sent.
- **Rule poisoning.** Someone who knows mcpot can send the same payload from
  two addresses and get a candidate written. A promoted pattern that is too
  broad floods the audit with findings; a rejected or edited candidate keeps
  the payloads it matches out of later runs, which an attacker could use to
  hide a variant. Nothing is promoted automatically, promotion needs a
  verified MITRE mapping, and every candidate lists the sessions and events
  behind it. Treat a candidate as a lead, like a session label.
- **Examples can identify people.** Captured payloads may contain hosts,
  addresses or tokens that belong to the visitor or to someone they target.
  Promote warns about public IP addresses in examples; replace them with
  documentation values before a rule is published.

## The dashboard

The dashboard is where an operator reads attacker-controlled text, so it is
built for that reader:

- **One token, never stored in the browser.** `MCPOT_DASHBOARD_TOKEN` must
  be at least 32 characters or the dashboard does not start. After sign-in
  the cookie holds an HMAC of a fixed label keyed with the token
  (`HttpOnly`, `SameSite=Strict`), so changing the token signs everyone
  out. Ten failed sign-ins from one address within 15 minutes block that
  address for the rest of the window.
- **Forms are same-origin only.** Every form that changes something carries
  a CSRF value derived from the token, and a POST whose `Origin` is not the
  dashboard's own host, `null` included, is refused.
- **Attacker text stays text.** Pages are rendered on the server with
  escaping on, invisible and control characters are spelled out
  (`<U+200B>`), and the Content Security Policy allows only the dashboard's
  own scripts, styles and fonts: no inline script or style, no external
  request, no framing. A test checks every page for inline script and style.
- **Read-only, with one exception.** `trap.db` is opened with SQLite
  `mode=ro` and only `SELECT` queries run on it. Promote and Reject write
  rule files in `--rules-dir`, through the same code as the CLI, and the
  promoted file says it came from the dashboard.
- **Loopback by default.** `mcpot dashboard` binds `127.0.0.1`; compose
  publishes its port on the host's loopback address, on a network the trap
  container cannot reach. Use an SSH tunnel ([deploy/DEPLOY.md](../deploy/DEPLOY.md#dashboard)).

What it does not protect against:

- **A leaked token.** Whoever has it can read every session and change the
  rule set. Rotate it by restarting with a new value.
- **The data volume.** In the compose setup the dashboard container mounts
  the trap's data volume read-write, because SQLite readers of a WAL
  database need its `-shm` file. The process opens the database read-only,
  but the container can read `secret.key` and the JSONL files. Treat the
  dashboard container as trusted as the trap's data.
- **Mistakes in review.** Promote checks the MITRE IDs against the verified
  registry and validates the rule, not whether the pattern is wise. See
  [Rule extraction](#rule-extraction).

## The audit side

- `mcpot audit server --stdio CMD` **runs** `CMD`. Scan only commands you
  would run anyway. The scan itself sends discovery and list requests only;
  it never calls a tool.
- `mcpot audit exposure URL` sends read-only probes. Run it only against
  servers you own or are authorized to test.
- `mcpot rules test --fixtures DIR` runs the Python fixture servers listed in
  `DIR/fixtures.yaml`. Point it only at fixtures whose code you have read.
  Manifest paths must stay inside `DIR`.
- Server-supplied text (tool descriptions, names, instructions) is untrusted.
  Reports name servers by the label you gave them, never by the name a server
  reports about itself.
