# Security policy

mcpot runs on purpose where attackers can reach it, so bugs in it matter.
This page is about vulnerabilities in mcpot itself. For what mcpot is meant
to defend against and what it is not, read
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |
| older | no |

Fixes go into the latest release only.

## Reporting a vulnerability

Report it privately through GitHub:
[Report a vulnerability](https://github.com/RedaKarrach/mcpot/security/advisories/new)
(the Security tab of the repository). Please do not open a public issue or
pull request for it.

Include what you can of:

- the mcpot version (`mcpot --version`) and how it runs (Docker compose,
  `pip install`, which persona);
- the steps or requests that trigger the problem, and what happens;
- what an attacker gains.

mcpot is maintained by one person. I aim to acknowledge a report within
7 days and to agree on a disclosure date with you once the problem is
confirmed. You will be credited in the advisory and the changelog unless you
ask not to be.

## What counts

Anything that breaks a rule in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md),
for example:

- the trap running, evaluating or rendering visitor input as code, a shell
  command, SQL, a template or markup;
- the trap opening a connection anywhere, or reading a real file, because of
  something a visitor sent;
- a canary text or response that tells an agent to do anything other than
  identify itself;
- a honeytoken that works against a real service or looks like a real
  provider's credential;
- a way into the dashboard without the token, or to make a signed-in
  operator's browser run script or submit a form (XSS, CSRF);
- visitor text that reaches the operator's terminal as escape sequences;
- a payload that makes `mcpot rules extract` write a pattern that backtracks
  badly, or write outside `rules/candidates/`;
- `mcpot audit server` calling a tool, or `mcpot audit exposure` sending
  anything but its read-only probes.

## What does not

These are known limits, documented in the threat model. Open a normal issue
if you want to discuss them:

- the trap being recognizable as a honeypot;
- the session classifier being fooled by a visitor who controls its own
  user agent, headers and timing;
- detection rules missing an attack or flagging a harmless server (false
  negatives and false positives in rules are bugs, but not security
  vulnerabilities);
- denial of service by sheer volume against a trap on a small host.
