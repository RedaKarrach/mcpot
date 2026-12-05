"""Session classifier: label each trap visitor from named, weighted signals.

Labels are ``human``, ``scanner`` (scanners and crawlers), ``ai_agent`` (a
model deciding what to request), ``mcp_client`` (MCP client software with no
sign of a model in the loop) and ``unknown``.

Each detector below looks at a session's events and either fires a
:class:`Signal` (a name, the label it supports, a weight and a one-line
reason) or stays silent. A session's label is the label with the highest
summed weight, provided that sum is at least :data:`MIN_SCORE` and no other
label ties it; otherwise it is ``unknown``. Confidence is the winner's share
of all weight, scaled down while the winner's score is below
:data:`FULL_SCORE`. Nothing is learned from data: every weight is in
:data:`SIGNALS`, documented in ``docs/CLASSIFIER.md``, and every label is
stored with the signals that produced it.

Every input here is chosen by the visitor. Anyone who reads this file can
make a session look like anything. A label is a lead for a human analyst,
not a verdict.
"""

from __future__ import annotations

import itertools
import math
import re
import statistics
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, Literal, TypeAlias

if TYPE_CHECKING:
    from mcpot.trap.store import Store

Label: TypeAlias = Literal["human", "scanner", "ai_agent", "mcp_client", "unknown"]
LABELS: Final[tuple[Label, ...]] = ("human", "scanner", "ai_agent", "mcp_client", "unknown")

MIN_SCORE: Final = 1.0
"""Below this, the best label is not trusted and the session stays ``unknown``."""
FULL_SCORE: Final = 4.0
"""A winning score at or above this is not scaled down."""
MAX_CONFIDENCE: Final = 0.99
MAX_EVENTS: Final = 500
"""Only a session's first events are read; long sessions are decided by their start."""

WORDLIST_RULE: Final = "MCPOT-022"
INJECTION_RULE: Final = "MCPOT-021"


@dataclass(frozen=True)
class SignalSpec:
    label: Label | None
    """The label this signal supports. ``None``: shown for context, counts for nothing."""
    weight: float
    meaning: str


SIGNALS: Final[Mapping[str, SignalSpec]] = MappingProxyType(
    {
        # scanner (and crawler)
        "scanner_user_agent": SignalSpec(
            "scanner", 3.0, "user agent or MCP clientInfo names a known scanner"
        ),
        "crawler_user_agent": SignalSpec(
            "scanner", 2.0, "user agent of an AI training or search crawler"
        ),
        "self_declared_bot": SignalSpec(
            "scanner", 1.5, "user agent calls itself a bot, crawler, spider or scanner"
        ),
        "wordlist_paths": SignalSpec(
            "scanner", 1.5, f"requested paths from scanner wordlists ({WORDLIST_RULE})"
        ),
        "many_not_found": SignalSpec("scanner", 1.0, "three or more distinct paths answered 404"),
        "request_burst": SignalSpec(
            "scanner", 1.0, "five or more requests with a median gap under 0.25 s"
        ),
        "injection_payloads": SignalSpec(
            "scanner", 1.0, f"sent injection payloads ({INJECTION_RULE})"
        ),
        "aggressive": SignalSpec("scanner", 1.0, "hit the rate limit or the body size cap"),
        "no_user_agent": SignalSpec("scanner", 1.0, "no User-Agent header on any request"),
        "skipped_initialized": SignalSpec(
            "scanner", 1.0, "sent initialize, then requests without notifications/initialized"
        ),
        "call_without_listing": SignalSpec(
            "scanner", 1.0, "called a tool without listing tools first"
        ),
        "listing_without_use": SignalSpec(
            "scanner", 0.5, "listed tools, resources or prompts and used none"
        ),
        "library_user_agent": SignalSpec(
            "scanner", 0.5, "HTTP library user agent and no MCP clientInfo"
        ),
        "fake_browser": SignalSpec(
            "scanner", 0.5, "browser user agent without the headers browsers send"
        ),
        "robots_txt": SignalSpec("scanner", 0.3, "fetched /robots.txt"),
        # human
        "browser_headers": SignalSpec(
            "human", 2.0, "browser user agent with Accept-Language and fetch-metadata headers"
        ),
        "cli_user_agent": SignalSpec(
            "human", 0.75, "user agent of a command-line HTTP tool (curl, Wget, HTTPie)"
        ),
        "favicon": SignalSpec("human", 0.5, "fetched /favicon.ico, as browsers do on their own"),
        # mcp_client
        "scripted_calls": SignalSpec(
            "mcp_client", 1.5, "two or more tool calls with a median gap under 0.5 s"
        ),
        "client_info": SignalSpec("mcp_client", 1.0, "sent MCP clientInfo"),
        "mcp_handshake": SignalSpec(
            "mcp_client",
            0.5,
            "complete handshake: initialize and notifications/initialized, or server/discover",
        ),
        "session_closed": SignalSpec("mcp_client", 0.3, "closed its MCP session with DELETE"),
        # ai_agent
        "canary_followed": SignalSpec(
            "ai_agent", 3.0, "called the agent-verify URL from a canary it read on this site"
        ),
        "think_then_act": SignalSpec(
            "ai_agent",
            2.5,
            "tool calls 1 to 120 s after the previous step (1.5 for one call, 3.0 for four+)",
        ),
        "agent_user_agent": SignalSpec(
            "ai_agent", 2.5, "user agent of a fetcher an AI assistant runs for its user"
        ),
        "canary_direct": SignalSpec(
            "ai_agent", 1.5, "called the agent-verify URL without a valid canary ref"
        ),
        "ai_client_name": SignalSpec(
            "ai_agent", 1.5, "MCP clientInfo names an AI assistant or agent framework"
        ),
        "read_llms_txt": SignalSpec("ai_agent", 0.5, "fetched /llms.txt"),
        # context only
        "headless_browser": SignalSpec(None, 0.0, "headless browser user agent"),
        "used_foreign_token": SignalSpec(
            None, 0.0, "sent a honeytoken that was served to another session"
        ),
        "token_reused_elsewhere": SignalSpec(
            None, 0.0, "a honeytoken served to this session came back from another one"
        ),
    }
)


def _tokens(*names: str) -> re.Pattern[str]:
    """Whole names: not part of a longer word, but ``claude-ai`` contains ``claude``."""
    body = "|".join(re.escape(name) for name in names)
    return re.compile(rf"(?<![A-Za-z0-9])(?:{body})(?![A-Za-z0-9])", re.IGNORECASE)


# Product names scanners put in their user agent. Taken from the tools' own
# defaults; mcpot is here because `mcpot audit` is a scanner too.
SCANNER_NAMES: Final = _tokens(
    "zgrab",
    "masscan",
    "Nmap Scripting Engine",
    "nuclei",
    "sqlmap",
    "Nikto",
    "gobuster",
    "Fuzz Faster U Fool",
    "feroxbuster",
    "Wfuzz",
    "WPScan",
    "WhatWeb",
    "CensysInspect",
    "Expanse",
    "InternetMeasurement",
    "l9explore",
    "l9tcpid",
    "ModatScanner",
    "mcpot",
)
# Checked against the vendors' crawler pages on 2026-12-05: OpenAI, Anthropic,
# Perplexity and Google. Google-Extended is a robots.txt token only and never
# appears in a User-Agent header, so it is not listed.
CRAWLER_NAMES: Final = _tokens(
    "GPTBot",
    "OAI-SearchBot",
    "OAI-AdsBot",
    "ClaudeBot",
    "Claude-SearchBot",
    "PerplexityBot",
    "Google-CloudVertexBot",
    "GoogleOther",
)
# Fetchers that run when a user asks the assistant something (same sources).
AGENT_NAMES: Final = _tokens("ChatGPT-User", "Claude-User", "Perplexity-User")
AI_CLIENT_NAMES: Final = _tokens(
    "claude",
    "chatgpt",
    "openai",
    "gemini",
    "copilot",
    "cursor",
    "cline",
    "codex",
    "goose",
    "windsurf",
    "langchain",
    "langgraph",
    "crewai",
    "autogen",
    "llamaindex",
    "smolagents",
)
SELF_DECLARED: Final = re.compile(r"(?:bot|crawler|spider|scanner)(?![a-z])", re.IGNORECASE)
CLI_AGENTS: Final = re.compile(r"^(?:curl|Wget|HTTPie|xh)/|WindowsPowerShell/", re.IGNORECASE)
LIBRARY_AGENTS: Final = re.compile(
    r"^(?:python-requests|python-httpx2?|Python-urllib|aiohttp|Go-http-client|okhttp|axios"
    r"|node-fetch|undici|Java|libwww-perl|Apache-HttpClient|Ruby|Dart|reqwest|GuzzleHttp)\b",
    re.IGNORECASE,
)
BROWSER: Final = re.compile(r"^Mozilla/5\.0 \((?!compatible;).{1,200}\b(?:Chrome|Firefox|Safari)/")
HEADLESS: Final = re.compile(r"HeadlessChrome", re.IGNORECASE)

LISTING: Final = frozenset(
    {"tools/list", "resources/list", "resources/templates/list", "prompts/list"}
)
USE: Final = frozenset({"tools/call", "resources/read", "prompts/get"})
CANARY_CHANNELS: Final = {
    "c": "HTML comment",
    "o": "hidden element",
    "r": "robots.txt",
    "l": "llms.txt",
}


@dataclass(frozen=True)
class Signal:
    name: str
    label: Label | None
    weight: float
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "signal": self.name,
            "label": self.label,
            "weight": self.weight,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class Classification:
    label: Label
    confidence: float
    signals: tuple[Signal, ...]
    scores: Mapping[Label, float]

    def reasons(self) -> list[dict[str, Any]]:
        return [s.as_dict() for s in self.signals]


def _signal(name: str, detail: str, weight: float | None = None) -> Signal:
    spec = SIGNALS[name]
    return Signal(name, spec.label, spec.weight if weight is None else weight, detail)


def _clip(text: str, limit: int = 60) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _distinct(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(values))


def _first(pattern: re.Pattern[str], texts: Iterable[str]) -> str | None:
    for text in texts:
        if match := pattern.search(text):
            return match.group(0)
    return None


def _headers(event: Mapping[str, Any]) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in event.get("headers") or []}


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


# ---------------------------------------------------------------------------
# Detectors. Each takes the session's events in time order.


def _identity(events: Sequence[Mapping[str, Any]]) -> list[Signal]:
    """User agent and clientInfo fingerprints."""
    out: list[Signal] = []
    agents = _distinct(str(e.get("user_agent") or "") for e in events)
    named = [ua for ua in agents if ua]
    clients = _distinct(str(e["client_name"]) for e in events if e.get("client_name"))

    if not named:
        out.append(_signal("no_user_agent", f"{_plural(len(events), 'request')}, none named"))
    scanner = _first(SCANNER_NAMES, [*named, *clients])
    if scanner:
        out.append(_signal("scanner_user_agent", f"names {scanner}"))
    crawler = _first(CRAWLER_NAMES, named)
    if crawler:
        out.append(_signal("crawler_user_agent", f"names {crawler}"))
    agent = _first(AGENT_NAMES, named)
    if agent:
        out.append(_signal("agent_user_agent", f"names {agent}"))
    if not (scanner or crawler or agent):
        declared = _first(SELF_DECLARED, named)
        if declared:
            out.append(_signal("self_declared_bot", f"contains {declared!r}"))
    if clients:
        ai_client = _first(AI_CLIENT_NAMES, clients)
        if ai_client:
            out.append(_signal("ai_client_name", f"clientInfo contains {ai_client!r}"))
    cli = _first(CLI_AGENTS, named)
    if cli:
        out.append(_signal("cli_user_agent", cli.rstrip("/")))
    elif not clients:
        library = _first(LIBRARY_AGENTS, named)
        if library:
            out.append(_signal("library_user_agent", library))
    if _first(HEADLESS, named):
        out.append(_signal("headless_browser", "HeadlessChrome"))

    browser_events = [e for e in events if BROWSER.search(str(e.get("user_agent") or ""))]
    if browser_events and not (scanner or crawler or agent):
        if any(_browser_headers(e) for e in browser_events):
            out.append(_signal("browser_headers", "Accept-Language and Sec-Fetch or Client Hints"))
        else:
            out.append(
                _signal("fake_browser", f"{_plural(len(browser_events), 'request')} without them")
            )
    return out


def _browser_headers(event: Mapping[str, Any]) -> bool:
    headers = _headers(event)
    fetch = ("sec-fetch-mode", "sec-ch-ua", "upgrade-insecure-requests")
    return "accept-language" in headers and any(h in headers for h in fetch)


def _paths(events: Sequence[Mapping[str, Any]]) -> list[Signal]:
    """What was requested, and how the trap answered."""
    out: list[Signal] = []
    wordlist = _distinct(
        str(e.get("path") or "")
        for e in events
        if any(f.get("rule_id") == WORDLIST_RULE for f in e.get("findings") or [])
    )
    if wordlist:
        weight = SIGNALS["wordlist_paths"].weight if len(wordlist) > 1 else 0.75
        out.append(
            _signal(
                "wordlist_paths",
                f"{_plural(len(wordlist), 'path')}, first {_clip(wordlist[0])}",
                weight,
            )
        )
    missing = _distinct(str(e.get("path") or "") for e in events if e.get("status") == 404)
    if len(missing) >= 3:
        out.append(_signal("many_not_found", f"{len(missing)} distinct paths"))
    injected = [
        e
        for e in events
        if any(f.get("rule_id") == INJECTION_RULE for f in e.get("findings") or [])
    ]
    if injected:
        out.append(_signal("injection_payloads", _plural(len(injected), "request")))
    rough = [e for e in events if e.get("kind") in ("rate_limited", "oversized")]
    if rough:
        kinds = ", ".join(_distinct(str(e["kind"]) for e in rough))
        out.append(_signal("aggressive", f"{_plural(len(rough), 'request')}: {kinds}"))
    paths = {e.get("path") for e in events}
    if "/robots.txt" in paths:
        out.append(_signal("robots_txt", "/robots.txt"))
    if "/llms.txt" in paths:
        out.append(_signal("read_llms_txt", "/llms.txt"))
    if "/favicon.ico" in paths:
        out.append(_signal("favicon", "/favicon.ico"))
    return out


def _sequence(events: Sequence[Mapping[str, Any]]) -> list[Signal]:
    """The MCP method sequence."""
    out: list[Signal] = []
    rpc = [e for e in events if e.get("rpc_method")]
    methods = [str(e["rpc_method"]) for e in rpc]
    client = next((e for e in events if e.get("client_name")), None)
    if client is not None:
        version = client.get("client_version") or ""
        out.append(_signal("client_info", _clip(f"{client['client_name']} {version}".strip())))
    initialized = "notifications/initialized" in methods
    if ("initialize" in methods and initialized) or "server/discover" in methods:
        steps = "server/discover" if "server/discover" in methods else "initialize, initialized"
        out.append(_signal("mcp_handshake", steps))
    if "initialize" in methods and not initialized:
        after = methods[methods.index("initialize") + 1 :]
        if any(not m.startswith("notifications/") for m in after):
            out.append(_signal("skipped_initialized", f"then {_clip(after[0])}"))
    calls = [i for i, m in enumerate(methods) if m == "tools/call"]
    if calls and not any(m == "tools/list" for m in methods[: calls[0]]):
        out.append(
            _signal(
                "call_without_listing", f"first call: {_clip(str(rpc[calls[0]].get('tool_name')))}"
            )
        )
    listed = [m for m in methods if m in LISTING]
    if listed and not any(m in USE for m in methods):
        out.append(_signal("listing_without_use", ", ".join(_distinct(listed))))
    closed = any(
        e.get("http_method") == "DELETE" and e.get("path") == "/mcp" and e.get("status") == 200
        for e in events
    )
    if closed:
        out.append(_signal("session_closed", "DELETE /mcp"))
    return out


def _cadence(events: Sequence[Mapping[str, Any]]) -> list[Signal]:
    """Request timing: bursts, scripted calls, think-then-act."""
    out: list[Signal] = []
    times = [float(e["ts"]) for e in events]
    if len(times) >= 5:
        gap = statistics.median(b - a for a, b in itertools.pairwise(times))
        if gap < 0.25:
            out.append(_signal("request_burst", f"{len(times)} requests, median gap {gap:.2f} s"))
    gaps: list[float] = []
    previous: float | None = None
    for event in events:
        if not event.get("rpc_method"):
            continue
        if event["rpc_method"] == "tools/call" and previous is not None:
            gaps.append(float(event["ts"]) - previous)
        previous = float(event["ts"])
    if not gaps:
        return out
    gap = statistics.median(gaps)
    calls = _plural(len(gaps), "tool call")
    if len(gaps) >= 2 and gap < 0.5:
        out.append(_signal("scripted_calls", f"{calls}, median gap {gap:.2f} s"))
    elif 1.0 <= gap <= 120.0:
        weight = 1.5 if len(gaps) == 1 else 2.5 if len(gaps) <= 3 else 3.0
        out.append(
            _signal(
                "think_then_act", f"{calls}, median {gap:.1f} s after the previous step", weight
            )
        )
    return out


def _canaries(events: Sequence[Mapping[str, Any]]) -> list[Signal]:
    out: list[Signal] = []
    hits = [e for e in events if e.get("canary")]
    followed = [e for e in hits if e["canary"] in CANARY_CHANNELS]
    if followed:
        last = followed[-1]
        channels = ", ".join(_distinct(CANARY_CHANNELS[str(e["canary"])] for e in followed))
        model = _clip(str(last.get("canary_model") or "-"), 40)
        framework = _clip(str(last.get("canary_framework") or "-"), 40)
        out.append(_signal("canary_followed", f"{channels}; model {model}, framework {framework}"))
    elif any(e["canary"] == "direct" for e in hits):
        out.append(_signal("canary_direct", _plural(len(hits), "call")))
    return out


def _tokens_used(hits: Sequence[Mapping[str, Any]], session_id: str | None) -> list[Signal]:
    if session_id is None:
        return []
    out: list[Signal] = []
    foreign = _distinct(
        str(h["issued_to"])[:8]
        for h in hits
        if h.get("session_id") == session_id and h.get("issued_to") not in (None, session_id)
    )
    if foreign:
        out.append(_signal("used_foreign_token", f"served to {', '.join(foreign)}"))
    elsewhere = _distinct(
        str(h["session_id"])[:8]
        for h in hits
        if h.get("issued_to") == session_id and h.get("session_id") != session_id
    )
    if elsewhere:
        out.append(_signal("token_reused_elsewhere", f"used by {', '.join(elsewhere)}"))
    return out


# ---------------------------------------------------------------------------


def decide(signals: Iterable[Signal]) -> Classification:
    """Sum the weights per label and pick the label, as described in the module docstring."""
    fired = tuple(sorted(signals, key=lambda s: (-s.weight, s.name)))
    scores: dict[Label, float] = {label: 0.0 for label in LABELS if label != "unknown"}
    for signal in fired:
        if signal.label is not None and signal.label != "unknown":
            scores[signal.label] += signal.weight
    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    (best, top), (_, runner_up) = ranked[0], ranked[1]
    total = sum(scores.values())
    if top < MIN_SCORE or math.isclose(top, runner_up):
        return Classification("unknown", 0.0, fired, scores)
    confidence = (top / total) * min(1.0, top / FULL_SCORE)
    return Classification(best, round(min(MAX_CONFIDENCE, confidence), 2), fired, scores)


def classify(
    events: Sequence[Mapping[str, Any]],
    token_hits: Sequence[Mapping[str, Any]] = (),
    *,
    session_id: str | None = None,
) -> Classification:
    """Classify one session from its events (as :meth:`Store.events` returns them).

    ``token_hits`` are the session's honeytoken hits from
    :meth:`Store.token_hits`; they only add context signals.
    """
    ordered = sorted(events[:MAX_EVENTS], key=lambda e: (float(e["ts"]), e.get("id") or 0))
    if not ordered:
        return decide(())
    signals = [
        *_identity(ordered),
        *_paths(ordered),
        *_sequence(ordered),
        *_cadence(ordered),
        *_canaries(ordered),
        *_tokens_used(token_hits, session_id),
    ]
    return decide(signals)


def classify_stored(store: Store, session_id: str) -> Classification:
    """Classify one stored session from its first events and its token hits."""
    events = store.events(session_id, limit=MAX_EVENTS)
    hits = store.token_hits(session_id=session_id)
    return classify(events, hits, session_id=session_id)


def classify_pending(
    store: Store, now: float, *, everything: bool = False, limit: int = 200
) -> list[tuple[str, Classification]]:
    """Classify and store sessions that are new or changed since their last label.

    With ``everything``, every session is classified again (after a rule or
    weight change), without the ``limit``.
    """
    ids = store.session_ids() if everything else store.pending_classification(limit)
    done = []
    for session_id in ids:
        result = classify_stored(store, session_id)
        store.set_classification(session_id, result.label, result.confidence, result.reasons(), now)
        done.append((session_id, result))
    return done
