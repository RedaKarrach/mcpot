# Changelog

All notable changes to mcpot. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may
change the rule format or the command line.

## [Unreleased]

### Added

- **agent-trap**, decoys for autonomous AI hacking agents
  ([docs/agent-trap.md](docs/agent-trap.md)), with the `agent-trap` extra
  for the SSH decoy:
  - an SSH decoy with a simulated host and a web admin-panel decoy
    (`mcpot agent-trap serve`), with the MCP trap as the third decoy;
  - canaries in SSH banners, ANSI-concealed output, fake files, HTML
    comments, `robots.txt`, API docs and MCP tool descriptions, which ask an
    agent only to identify itself;
  - per-session verdicts (likely AI agent, script, human) with a confidence,
    from canary hits and timing (`mcpot agent-trap analyze`);
  - tarpits: an endless backup tree, paged logs and exports, and
    honey-credentials that link sessions across decoys;
  - Wazuh syslog events with a decoder and rules, TheHive alerts for
    likely-agent verdicts, generated Sigma rules (`mcpot agent-trap sigma`),
    and ATT&CK and ATLAS mapping;
  - a JSON fingerprint dataset with a published schema
    (`mcpot agent-trap export`);
  - a Docker Compose lab in `deploy/agent-trap/` and an evaluation script in
    `lab/agent_trap/`;
  - Agent trap pages in the dashboard.
- `mcpot trap serve --tool-canary` adds the identify notice to the first
  tool's description.
- ATLAS AML.T0102, AML.T0116 and AML.T0117 (release 2026.11) and sixteen
  ATT&CK techniques in the registry of verified IDs.

### Changed

- The dashboard's secondary text is a slate-blue ink instead of grey, with
  higher contrast in both themes.

## [0.1.3] - 2026-12-07

### Changed

- New logo, README banner and social preview, and a new Marketplace icon (droplet, purple). No change to what the tool does.

## [0.1.2] - 2026-12-06

### Changed

- The action's description is under 125 characters, the GitHub Marketplace
  limit, so the action can be listed there.

## [0.1.1] - 2026-12-06

### Fixed

- Install instructions: mcpot is not on PyPI yet, so the README, the
  deployment guide and the site now install it from GitHub, pinned to a
  release tag, instead of `pip install mcpot`.

### Added

- The GitHub Action is listed on the GitHub Marketplace, with a
  copy-paste workflow and an input table at the top of the README.

- A project site, https://redakarrach.github.io/mcpot/: eight questions, one
  command each, with real output, and a lab that runs the description rules on
  text you paste, in the browser.
- A logo, a wordmark and a demo GIF. `docs/build.py` rebuilds the site's data
  and the GIF from real runs against the test fixtures.

## [0.1.0] - 2026-12-05

First release.

### Added

- **Rule engine.** YAML rules with `regex`, `keyword`, `unicode` and
  `structural` conditions, a loader that reports every problem in one run,
  and a registry of verified MITRE ATLAS and ATT&CK IDs. 24 bundled rules:
  MCPOT-001 to MCPOT-018 for the audit, MCPOT-019 to MCPOT-024 for the trap.
  `mcpot rules list`, `validate` and `test`.
- **Audit.** `mcpot audit server` scans what a stdio or Streamable HTTP
  server advertises without calling any tool. `mcpot audit config` reads MCP
  client configs (Claude Desktop, Claude Code, Cursor, VS Code and Copilot,
  Cline, Windsurf and Devin, Gemini CLI, Codex, Zed, Kiro) for plaintext
  secrets, unpinned packages, plain HTTP and broad filesystem access.
  `mcpot audit exposure` sends read-only probes to an endpoint you are
  authorized to test. `mcpot lock` pins tool hashes and later scans report
  drift. Terminal, JSON and SARIF 2.1.0 output; exit codes 0, 1 and 2.
- **GitHub Action** (`action.yml`) that audits a repository's client configs
  and uploads SARIF to code scanning.
- **Trap.** `mcpot trap serve`: a fake MCP server at `/mcp` with three
  personas and an AI-canary developer portal at `/`. Tools answer from static
  fake data with per-session honeytokens; canaries only ask an agent to
  identify itself. Rate limit, body cap, retention, SQLite store with a
  daily JSON-lines mirror. `sessions` (now with `--json`), `show`,
  `classify`, `export`, `token` and `purge`.
- **Session classifier** with named, weighted signals: scanner, AI agent,
  MCP client, human or unknown, with the reasons for each label.
- **Rule extraction.** `mcpot rules extract` turns captured payloads into
  candidate rules; `promote` (with a verified MITRE mapping) and `reject`
  close the loop from trap to audit.
- **Dashboard.** `mcpot dashboard`: read-only views of sessions, timelines,
  MITRE mapping, candidates (with Promote and Reject) and audit reports,
  behind a token, on loopback by default. Light and dark themes.
- **Deployment.** Dockerfile and Docker Compose file (trap, dashboard, Caddy
  with automatic TLS), hardened containers on internal networks, and a guide
  for an Oracle Cloud Always Free VM.
- **CI.** Lint, type checks, tests on Linux and Windows, package build, the
  action on fixture configs, and an end-to-end run of the compose stack.

### Known limits

- Detections are pattern matches on text. They miss attacks written in other
  ways and flag some harmless servers.
- Session labels come from what visitors choose to send and can be steered.
- Candidate rules follow the shape of payloads, not their meaning.
- The dashboard has one shared token and no user accounts, and no GeoIP or
  ASN data.

[Unreleased]: https://github.com/RedaKarrach/mcpot/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/RedaKarrach/mcpot/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/RedaKarrach/mcpot/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/RedaKarrach/mcpot/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/RedaKarrach/mcpot/releases/tag/v0.1.0
