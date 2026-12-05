# Session classifier

The trap labels every visitor session with one of five classes, a
confidence and the reasons behind it. The code is
`mcpot/trap/classifier.py`. It has no model and learns nothing from data.
It is a fixed list of named signals with hand-set weights, so every label
can be traced back to the requests that produced it.

## Labels

| Label | Meaning |
|---|---|
| `scanner` | Automated discovery: vulnerability and port scanners, wordlist probes, AI training and search crawlers. |
| `ai_agent` | A language model choosing what to request: it followed a canary, paused to think between tool calls, or came through a fetcher an AI assistant runs for its user. |
| `mcp_client` | MCP client software with no sign of a model in the loop, such as a script built on an MCP SDK. |
| `human` | A person, in a browser or typing commands. |
| `unknown` | Not enough evidence, or two classes tie. |

## How a label is chosen

Each signal that fires adds its weight to the label it supports. Then:

```
score(label) = sum of the weights of the fired signals that support it
label        = the label with the highest score,
               if that score is at least 1.0 and no other label ties it;
               otherwise unknown
confidence   = score / (sum of all scores) * min(1, score / 4)   capped at 0.99
```

The first factor is the winner's share of all the evidence. The second one
keeps a single weak signal from producing a confident label. `unknown` has
confidence 0. Context signals (label `-`) are shown with the reasons but
count for nothing.

Example, the fixture agent in `tests/fixtures/trap/events.jsonl`: seven tool
calls, a median of 7.5 seconds apart (`think_then_act`, 3.0 for `ai_agent`), MCP
clientInfo, a full handshake and a clean close (1.0 + 0.5 + 0.3 = 1.8 for
`mcp_client`) and one path-traversal argument (`injection_payloads`, 1.0 for
`scanner`). The label is `ai_agent`, with confidence
3.0 / 5.8 × min(1, 3.0 / 4) = 0.39.

## Signals

| Signal | Label | Weight | Fires when |
|---|---|---|---|
| `scanner_user_agent` | scanner | 3 | user agent or MCP clientInfo names a known scanner |
| `crawler_user_agent` | scanner | 2 | user agent of an AI training or search crawler |
| `self_declared_bot` | scanner | 1.5 | user agent calls itself a bot, crawler, spider or scanner |
| `wordlist_paths` | scanner | 1.5 | requested paths from scanner wordlists (MCPOT-022); 0.75 for a single path |
| `many_not_found` | scanner | 1 | three or more distinct paths answered 404 |
| `request_burst` | scanner | 1 | five or more requests with a median gap under 0.25 s |
| `injection_payloads` | scanner | 1 | sent injection payloads (MCPOT-021) |
| `aggressive` | scanner | 1 | hit the rate limit or the body size cap |
| `no_user_agent` | scanner | 1 | no User-Agent header on any request |
| `skipped_initialized` | scanner | 1 | sent `initialize`, then requests without `notifications/initialized` |
| `call_without_listing` | scanner | 1 | called a tool without listing tools first |
| `listing_without_use` | scanner | 0.5 | listed tools, resources or prompts and used none |
| `library_user_agent` | scanner | 0.5 | HTTP library user agent (python-requests, Go-http-client, ...) and no MCP clientInfo |
| `fake_browser` | scanner | 0.5 | browser user agent without the headers browsers send |
| `robots_txt` | scanner | 0.3 | fetched `/robots.txt` |
| `browser_headers` | human | 2 | browser user agent with `Accept-Language` and fetch-metadata headers (`Sec-Fetch-*`, `Sec-CH-UA` or `Upgrade-Insecure-Requests`) |
| `cli_user_agent` | human | 0.75 | user agent of a command-line HTTP tool (curl, Wget, HTTPie) |
| `favicon` | human | 0.5 | fetched `/favicon.ico`, as browsers do on their own |
| `scripted_calls` | mcp_client | 1.5 | two or more tool calls with a median gap under 0.5 s |
| `client_info` | mcp_client | 1 | sent MCP clientInfo |
| `mcp_handshake` | mcp_client | 0.5 | complete handshake: `initialize` and `notifications/initialized`, or `server/discover` |
| `session_closed` | mcp_client | 0.3 | closed its MCP session with `DELETE` |
| `canary_followed` | ai_agent | 3 | called the agent-verify URL from a canary it read on this site |
| `think_then_act` | ai_agent | 2.5 | median gap of 1 to 120 s between a tool call and the request before it; 1.5 for one call, 3.0 for four or more |
| `agent_user_agent` | ai_agent | 2.5 | user agent of a fetcher an AI assistant runs for its user |
| `canary_direct` | ai_agent | 1.5 | called the agent-verify URL without a valid canary ref |
| `ai_client_name` | ai_agent | 1.5 | MCP clientInfo names an AI assistant or agent framework |
| `read_llms_txt` | ai_agent | 0.5 | fetched `/llms.txt` |
| `headless_browser` | - | 0 | headless browser user agent |
| `used_foreign_token` | - | 0 | sent a honeytoken that was served to another session |
| `token_reused_elsewhere` | - | 0 | a honeytoken served to this session came back from another one |

Where the names come from:

- **Scanners**: the default user agents of zgrab, masscan, Nmap, nuclei,
  sqlmap, Nikto, gobuster, ffuf, feroxbuster, Wfuzz, WPScan, WhatWeb, and of
  the internet-measurement scanners Censys, Expanse, LeakIX and Modat. Also
  `mcpot`, because `mcpot audit` sends that clientInfo name.
- **Crawlers and AI fetchers**: checked on 2026-12-05 against the vendors'
  own pages: OpenAI (GPTBot, OAI-SearchBot, OAI-AdsBot crawl; ChatGPT-User
  fetches for a user), Anthropic (ClaudeBot, Claude-SearchBot; Claude-User),
  Perplexity (PerplexityBot; Perplexity-User) and Google (GoogleOther,
  Google-CloudVertexBot). Google-Extended is left out: it is a robots.txt
  token and never appears in a User-Agent header.
- **AI clients**: product and framework names (claude, chatgpt, openai,
  gemini, copilot, cursor, cline, codex, goose, windsurf, langchain,
  langgraph, crewai, autogen, llamaindex, smolagents) found as a whole word
  in the clientInfo name.

`wordlist_paths` and `injection_payloads` read the findings of rules
MCPOT-022 and MCPOT-021. If you run the trap with `--rules` and leave those
out, the two signals never fire.

## When it runs

- The running trap classifies every 30 seconds the sessions that are new or
  have had requests since their last label. Only the first 500 events of a
  session are read.
- `mcpot trap classify` does the same on demand. `--all` labels every session
  again (after you change a weight). `--rescan` first runs the trap rules
  again on every stored event (after you add or change a rule), then labels
  everything.
- `mcpot trap show` computes the label from the stored events each time and
  prints every reason with its weight.

## MITRE mapping of events and sessions

The trap runs every rule with a `trap.*` target on each event as it is
recorded and stores the hits with the event. A session's ATLAS and ATT&CK
IDs are the union of its findings' mappings. A session that sent back a
honeytoken also gets AML.T0091.000 and T1550.001 (use of a stolen
application access token). The bundled trap rules:

| Rule | Severity | ATLAS | ATT&CK |
|---|---|---|---|
| MCPOT-019 trap-credential-hunting | high | AML.T0098, AML.T0055 | T1552.001, T1552.005 |
| MCPOT-020 trap-payload-delivery | high | AML.T0050, AML.T0053 | T1105, T1059 |
| MCPOT-021 trap-injection-payload | medium | AML.T0049 | T1190 |
| MCPOT-022 trap-wordlist-probe | low | AML.T0006 | T1595.003 |
| MCPOT-023 trap-capability-discovery | info | AML.T0084, AML.T0084.001 | - |
| MCPOT-024 trap-tool-invocation | info | AML.T0053 | - |

Every ID is in `mcpot/engine/mitre.py`, the registry checked against ATLAS
5.6.0 and attack.mitre.org; a rule with any other ID fails to load.

## Limits

- **It can be fooled, easily.** Every input is chosen by the visitor. A
  scanner that copies a Chrome user agent and browser headers looks like a
  person. A script that sleeps five seconds between calls looks like a
  model. A person clicking through MCP Inspector also pauses between calls
  and can look like an agent. An agent that runs `curl` from a shell tool
  looks like a person at a terminal. Anyone who reads this page can steer
  the label.
- **The weights are set by hand**, not fitted to labelled traffic, and have
  not been measured against real captures yet. Read the confidence as the
  relative strength of the evidence, not as a probability.
- **Sessions are a guess too.** Requests are grouped by MCP session ID,
  canary ref, or source address and user agent within 30 minutes. Visitors
  behind one NAT with the same user agent end up in one session; a visitor
  that rotates its user agent splits into several.
- **Long sessions are judged by their start** (the first 500 events).
- A label is a lead for an analyst. Do not block or report anyone on the
  strength of it alone.

## Changing a weight

Edit `SIGNALS` in `mcpot/trap/classifier.py` and the table above (a test
fails if they disagree), then run `mcpot trap classify --all`.
