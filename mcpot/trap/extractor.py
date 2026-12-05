"""Captured payloads -> candidate rules (``mcpot rules extract``).

The extractor reads trap events; nothing it reads is evaluated or run.

1. Collect tool-call argument strings, and the paths of web requests the trap
   answered 404 (paths the visitor guessed).
2. Keep argument values that look like payloads (shell operators, file paths,
   URLs, command-line flags, code syntax, encoded data); drop the paths that
   browsers and MCP clients request on their own.
3. Drop values that a reviewed rule, a rejected candidate or an edited
   candidate already matches.
4. Normalize the rest as the matchers do (NFKC, invisible characters removed,
   look-alike letters folded), replace hosts, IP addresses, UUIDs, base64,
   hex, long random words and numbers with placeholders, and split the text
   into word runs, whitespace runs and single punctuation characters.
5. Cluster: payloads with the same tokens form a variant; a variant joins an
   earlier cluster when everything but the words matches and the cluster's
   fixed words that it repeats make up at least 60% of its words.
6. Turn each cluster seen from enough sessions into a regex candidate, with
   the source event ids as provenance.

Every generated pattern is a sequence of literals and bounded character
classes in which no class can match the first character of the element after
it, so a match attempt never backtracks more than one run of characters: the
cost stays linear in the input, with no catastrophic backtracking.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Literal, TypeAlias

from mcpot import __version__
from mcpot.audit.report import visible
from mcpot.engine import Rule, scan, text_item, trap_item
from mcpot.engine.loader import (
    CANDIDATES_DIR,
    RuleError,
    RuleLoadError,
    read_rule_data,
    validate_rule_data,
)
from mcpot.engine.models import compile_pattern
from mcpot.engine.rulefiles import candidate_files, generated_body, render_generated
from mcpot.engine.text import is_invisible, normalize

if TYPE_CHECKING:
    from mcpot.trap.store import Store

Source: TypeAlias = Literal["tool_args", "path"]

SOURCE_TARGET: Final[Mapping[Source, str]] = {"tool_args": "trap.tool_args", "path": "trap.path"}
AUDIT_TARGETS: Final = ("*.description", "server.instructions", "tool.param.value", "config.args")
"""Where a tool-argument payload also means something to the audit: a server
whose descriptions, instructions or parameter values carry it steers agents
into sending it, and a client config whose arguments carry it runs it."""
SUGGESTED_MAPPING: Final[Mapping[Source, tuple[tuple[str, ...], tuple[str, ...]]]] = {
    "tool_args": (("AML.T0053",), ()),
    "path": (("AML.T0006",), ("T1595.003",)),
}
EXTRACTOR: Final = f"mcpot {__version__} extractor/1"

DEFAULT_MIN_SESSIONS: Final = 2
DEFAULT_LIMIT: Final = 50
MAX_PAYLOAD_CHARS: Final = 4096
MAX_TOKENS: Final = 64
MIN_AGREEMENT: Final = 0.6
MIN_SHARED_WORDS: Final = 2
MIN_FIXED_CHARS: Final = 3
MAX_EXAMPLES: Final = 5
MAX_EXAMPLE_CHARS: Final = 300
MAX_EVENT_IDS: Final = 500
MAX_JSONL_LINE: Final = 4 * 1024 * 1024

COMMON_PATHS: Final = re.compile(
    r"/(favicon\.ico|apple-touch-icon[\w.-]{0,40}\.png|sitemap[\w.-]{0,40}\.xml"
    r"|ads\.txt|humans\.txt|\.well-known/[\w./-]{1,200})",
    re.IGNORECASE,
)
"""Requested by browsers, crawlers and MCP clients (OAuth discovery) on their own."""

_SHELL = frozenset("|;&`<>")
_SYNTAX = frozenset('$(){}[]*="')
_ENCODED = re.compile(r"%[0-9a-f]{2}|\\x[0-9a-f]{2}|\\u[0-9a-f]{4}", re.IGNORECASE)
_FILE_PATH = re.compile(r"(?:^|[\s=:'\"])(?:/[\w.~-]|~[\\/]|[a-z]:[\\/])|\.\.[\\/]", re.IGNORECASE)
"""An absolute, home or drive path at the start of the value or after a space, or ``../``."""
_SLUG = re.compile(r"[^a-z0-9]+")

_PLACEHOLDER_SOURCE = r"""
    (?P<host>(?<=://)[\w.-]+)
  | (?P<uuid>(?<![\w-])[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?![\w-]))
  | (?P<ipv4>(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]))
  | (?P<b64>(?<![\w+/=])[a-z0-9+/]{24,}={0,2}(?![\w+/=]))
  | (?P<hex>(?<!\w)[0-9a-f]{16,}(?!\w))
  | (?P<num>(?<!\w)\d+(?!\w))
"""
_PLACEHOLDERS = re.compile(_PLACEHOLDER_SOURCE, re.IGNORECASE | re.VERBOSE)
_PLACEHOLDERS_NO_B64 = re.compile(
    "\n".join(line for line in _PLACEHOLDER_SOURCE.splitlines() if "<b64>" not in line),
    re.IGNORECASE | re.VERBOSE,
)
_TOKEN = re.compile(r"(?P<word>\w+)|(?P<space>\s+)|(?P<punct>.)", re.DOTALL)

# Placeholder -> (pattern with {hi} for its upper bound, lowest upper bound, lookaround class)
_PLACEHOLDER_REGEX: Final[Mapping[str, tuple[str, int, str]]] = {
    "host": (r"[\w.-]{{1,{hi}}}", 253, r"[\w.-]"),
    "uuid": (r"[0-9a-f]{{8}}(?:-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}", 0, r"[\w-]"),
    "ipv4": (r"\d{{1,3}}(?:\.\d{{1,3}}){{3}}", 0, r"[\w.]"),
    "b64": (r"[A-Za-z0-9+/]{{24,{hi}}}={{0,2}}", MAX_PAYLOAD_CHARS, r"[\w+/=]"),
    "hex": (r"[0-9a-f]{{16,{hi}}}", 128, r"\w"),
    "rand": (r"\w{{16,{hi}}}", 64, r"\w"),
    "num": (r"\d{{1,{hi}}}", 12, r"\w"),
}

TokenKind: TypeAlias = Literal["word", "space", "punct", "ph"]


# ---------------------------------------------------------------------------
# Payloads


@dataclass(frozen=True)
class Payload:
    source: Source
    field: str
    text: str
    event_id: int
    session_id: str
    ts: float
    tool_name: str | None = None


@dataclass
class Stats:
    events: int = 0
    malformed: int = 0
    payloads: Counter[str] = field(default_factory=Counter)
    not_payload: int = 0
    common_path: int = 0
    unprintable: int = 0
    covered: Counter[str] = field(default_factory=Counter)
    rejected: int = 0
    held: int = 0
    clusters: int = 0
    too_generic: int = 0
    failed_check: int = 0
    below_min: int = 0
    over_limit: int = 0


def collect(events: Iterable[Mapping[str, Any]], stats: Stats) -> Iterator[Payload]:
    """Tool-call argument strings and probe paths, in event order."""
    for event in events:
        stats.events += 1
        event_id, session_id, ts = event.get("id"), event.get("session_id"), event.get("ts")
        if (
            not isinstance(event_id, int)
            or isinstance(event_id, bool)
            or not isinstance(session_id, str)
            or not isinstance(ts, int | float)
        ):
            stats.malformed += 1
            continue
        if event.get("rpc_method") == "tools/call" and event.get("tool_args") is not None:
            tool = event.get("tool_name")
            for value in trap_item(session_id, event).fields:
                if value.target != "trap.tool_args" or not value.text.strip():
                    continue
                yield Payload(
                    "tool_args",
                    value.field,
                    value.text.strip(),
                    event_id,
                    session_id,
                    float(ts),
                    tool if isinstance(tool, str) else None,
                )
        elif event.get("kind") == "web" and event.get("status") == 404:
            path, query = event.get("path"), event.get("query")
            if isinstance(path, str) and path:
                text = f"{path}?{query}" if isinstance(query, str) and query else path
                yield Payload("path", "path", text, event_id, session_id, float(ts))


def store_events(store: Store, batch: int = 1000) -> Iterator[dict[str, Any]]:
    """Every stored event, read in batches."""
    after = 0
    while chunk := store.events(after_id=after, limit=batch):
        yield from chunk
        after = chunk[-1]["id"]


def jsonl_events(path: Path, stats: Stats) -> Iterator[dict[str, Any]]:
    """Events from ``mcpot trap export`` output; lines that are not JSON objects are counted."""
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            if len(line) > MAX_JSONL_LINE:
                stats.malformed += 1
                continue
            try:
                event = json.loads(line)
            except ValueError:
                stats.malformed += 1
                continue
            if isinstance(event, dict):
                yield event
            else:
                stats.malformed += 1


# ---------------------------------------------------------------------------
# Tokens


@dataclass(frozen=True)
class Token:
    kind: TokenKind
    value: str
    size: int


def _looks_base64(text: str) -> bool:
    core = text.rstrip("=")
    return (
        not core.startswith("/")
        and any(c.isupper() for c in core)
        and any(c.islower() for c in core)
        and any(c.isdigit() for c in core)
        and core.count("/") <= len(core) // 16
    )


def _plain_tokens(text: str) -> Iterator[Token]:
    for match in _TOKEN.finditer(text):
        kind = match.lastgroup
        value = match.group()
        if kind == "word":
            lowered = value.lower()
            if (
                len(value) >= 16
                and any(c.isdigit() for c in value)
                and any(c.isalpha() for c in value)
            ):
                yield Token("ph", "rand", len(value))
            else:
                yield Token("word", lowered, len(value))
        elif kind == "space":
            yield Token("space", " ", len(value))
        else:
            yield Token("punct", value, 1)


def _tokens(text: str, pattern: re.Pattern[str] = _PLACEHOLDERS) -> list[Token]:
    out: list[Token] = []
    position = 0
    for match in pattern.finditer(text):
        name = match.lastgroup or ""
        if name == "b64" and not _looks_base64(match.group()):
            continue  # left to the plain pass below, without the base64 alternative
        out.extend(_gap_tokens(text[position : match.start()], pattern))
        out.append(Token("ph", name, match.end() - match.start()))
        position = match.end()
    out.extend(_gap_tokens(text[position:], pattern))
    return out


def _gap_tokens(text: str, pattern: re.Pattern[str]) -> list[Token]:
    if not text:
        return []
    if pattern is _PLACEHOLDERS and _PLACEHOLDERS.search(text):
        return _tokens(text, _PLACEHOLDERS_NO_B64)
    return list(_plain_tokens(text))


def tokenize(text: str) -> tuple[tuple[Token, ...], bool]:
    """Tokens of a payload's normalized text, and whether it was cut short."""
    truncated = len(text) > MAX_PAYLOAD_CHARS
    view = normalize(text[:MAX_PAYLOAD_CHARS]).text.strip()
    tokens = _tokens(view)
    if len(tokens) > MAX_TOKENS:
        tokens, truncated = tokens[:MAX_TOKENS], True
    while tokens and tokens[-1].kind == "space":
        tokens.pop()
    return tuple(tokens), truncated


def features(source: Source, text: str, tokens: Sequence[Token]) -> tuple[str, ...]:
    """Why a value looks like a payload; empty when it does not."""
    if source == "path":
        return ("probe path",)
    found: list[str] = []
    puncts = {t.value for t in tokens if t.kind == "punct"}
    if puncts & _SHELL:
        found.append("shell operators")
    if _FILE_PATH.search(text):
        found.append("file path")
    if any(t.kind == "ph" and t.value == "host" for t in tokens):
        found.append("URL")
    for first, second, third in zip(tokens, tokens[1:], tokens[2:], strict=False):
        if first.kind == "space" and second.value == "-" and third.kind in ("word", "punct"):
            found.append("command-line flags")
            break
    if puncts & _SYNTAX or text.count("'") >= 2:
        found.append("code syntax")
    if any(t.kind == "ph" and t.value in ("b64", "hex") for t in tokens) or _ENCODED.search(text):
        found.append("encoded data")
    return tuple(found)


def _printable(text: str) -> bool:
    return not any(
        (unicodedata.category(ch) == "Cc" and ch not in "\t\n\r") or is_invisible(ch) for ch in text
    )


# ---------------------------------------------------------------------------
# Clusters


@dataclass
class _Slot:
    kind: TokenKind
    value: str | None  # None once members disagree (words only)
    size: int


@dataclass
class Cluster:
    source: Source
    truncated: bool
    seed: tuple[tuple[str, str], ...]
    slots: list[_Slot]
    payloads: list[Payload] = field(default_factory=list)
    features: Counter[str] = field(default_factory=Counter)

    @property
    def words(self) -> int:
        return sum(1 for slot in self.slots if slot.kind == "word")

    def accepts(self, tokens: Sequence[Token]) -> bool:
        if len(tokens) != len(self.slots):
            return False
        words = shared = 0
        first_word = True
        for slot, token in zip(self.slots, tokens, strict=True):
            if slot.kind != token.kind:
                return False
            if slot.kind != "word":
                if slot.value != token.value:
                    return False
                continue
            words += 1
            same = slot.value is not None and slot.value == token.value
            if first_word and not same:
                return False
            first_word = False
            shared += same
        return shared >= max(MIN_SHARED_WORDS, math.ceil(MIN_AGREEMENT * words))

    def add(
        self, tokens: Sequence[Token], payloads: Sequence[Payload], tags: Iterable[str]
    ) -> None:
        for slot, token in zip(self.slots, tokens, strict=True):
            if slot.kind == "word" and slot.value != token.value:
                slot.value = None
            slot.size = max(slot.size, token.size)
        self.payloads.extend(payloads)
        self.features.update(tags)

    @property
    def sessions(self) -> set[str]:
        return {p.session_id for p in self.payloads}

    @property
    def fixed_chars(self) -> int:
        return sum(len(s.value) for s in self.slots if s.kind == "word" and s.value is not None)


def _skeleton(source: Source, truncated: bool, tokens: Sequence[Token]) -> tuple[Any, ...]:
    first_word = next((t.value for t in tokens if t.kind == "word"), None)
    shape = tuple((t.kind, "" if t.kind == "word" else t.value) for t in tokens)
    return (source, truncated, first_word, shape)


@dataclass
class Variant:
    """Payloads with identical tokens; ``tokens`` keeps the largest size seen per token."""

    source: Source
    truncated: bool
    tokens: tuple[Token, ...]
    tags: tuple[str, ...]
    payloads: list[Payload] = field(default_factory=list)

    def add(self, payload: Payload, tokens: Sequence[Token]) -> None:
        self.payloads.append(payload)
        self.tokens = tuple(
            Token(a.kind, a.value, max(a.size, b.size))
            for a, b in zip(self.tokens, tokens, strict=True)
        )


def cluster(variants: Iterable[Variant]) -> list[Cluster]:
    """Greedy clustering in the order given (first seen first), so ids stay stable."""
    clusters: list[Cluster] = []
    index: dict[tuple[Any, ...], list[Cluster]] = {}
    for variant in variants:
        tokens = variant.tokens
        key = _skeleton(variant.source, variant.truncated, tokens)
        home = next((c for c in index.get(key, ()) if c.accepts(tokens)), None)
        if home is None:
            home = Cluster(
                variant.source,
                variant.truncated,
                tuple((t.kind, t.value) for t in tokens),
                [_Slot(t.kind, t.value, t.size) for t in tokens],
            )
            clusters.append(home)
            index.setdefault(key, []).append(home)
        home.add(tokens, variant.payloads, variant.tags)
    return clusters


# ---------------------------------------------------------------------------
# Patterns


def _bound(size: int, floor: int) -> int:
    return min(MAX_PAYLOAD_CHARS, max(floor, 2 * size))


_SPECIAL = frozenset(".^$*+?{}[]\\|()")


def _escape(text: str) -> str:
    """Escape only what is special outside a character class, so patterns stay readable."""
    return "".join(f"\\{ch}" if ch in _SPECIAL else ch for ch in text)


def _atom(slot: _Slot) -> str:
    if slot.kind == "punct":
        return _escape(slot.value or "")
    if slot.kind == "space":
        return rf"\s{{1,{max(8, slot.size)}}}"
    if slot.kind == "word":
        if slot.value is not None:
            return _escape(slot.value)
        return rf"\w{{1,{_bound(slot.size, 16)}}}"
    template, floor, _ = _PLACEHOLDER_REGEX[slot.value or ""]
    return template.format(hi=_bound(slot.size, floor))


def _edge_class(slot: _Slot) -> str | None:
    """Characters that must not touch this slot from outside, if it can start or end a run."""
    if slot.kind == "word":
        return r"\w"
    if slot.kind == "ph":
        return _PLACEHOLDER_REGEX[slot.value or ""][2]
    return None


def build_pattern(slots: Sequence[_Slot], truncated: bool) -> str:
    body = "".join(_atom(slot) for slot in slots)
    head = _edge_class(slots[0])
    tail = None if truncated else _edge_class(slots[-1])
    prefix = f"(?<!{head})" if head else ""
    suffix = f"(?!{tail})" if tail else ""
    return prefix + body + suffix


def render(slots: Sequence[_Slot]) -> str:
    """The cluster as text with ``<word>`` and placeholder names where members differ."""
    parts = []
    for slot in slots:
        if slot.kind == "ph":
            parts.append(f"<{slot.value}>")
        elif slot.kind == "space":
            parts.append(" ")
        else:
            parts.append(slot.value if slot.value is not None else "<word>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Candidates


@dataclass(frozen=True)
class Candidate:
    id: str
    name: str
    source: Source
    pattern: str
    data: dict[str, Any]
    header: str
    events: int
    sessions: int


@dataclass
class Extraction:
    candidates: list[Candidate]
    stats: Stats


def candidate_id(c: Cluster) -> str:
    """Hash of the cluster's first variant: stable while new events only add members."""
    seed = json.dumps([c.source, c.truncated, c.seed], separators=(",", ":"), ensure_ascii=True)
    return "MCPOT-C-" + hashlib.sha256(seed.encode()).hexdigest()[:8]


def _base_name(c: Cluster) -> str:
    prefix = "args" if c.source == "tool_args" else "path"
    parts: list[str] = []
    for slot in c.slots:
        if slot.kind != "word" or slot.value is None:
            continue
        slug = _SLUG.sub("-", slot.value.lower()).strip("-")[:16].strip("-")
        if len(slug) >= 2 and slug not in parts:
            parts.append(slug)
        if len(parts) == 4:
            break
    name = "-".join([prefix, *parts])
    while len(name) > 40:
        name = name.rsplit("-", 1)[0]
    return name


def _unique_name(base: str, cid: str, taken: Mapping[str, str]) -> str:
    owner = taken.get(base)
    if owner is None or owner == cid:
        return base
    suffix = cid[-8:]
    return f"{base[: 40 - len(suffix) - 1].rstrip('-')}-{suffix}"


def _when(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, tz=UTC)


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" + ("" if count == 1 else "s")


def _describe(c: Cluster, labels: Mapping[str, str | None]) -> str:
    sessions = sorted(c.sessions)
    first = _when(min(p.ts for p in c.payloads))
    last = _when(max(p.ts for p in c.payloads))
    what = "tool-call argument value" if c.source == "tool_args" else "requested path"
    sentence = f"{_plural(len(c.payloads), what)} from {_plural(len(sessions), 'trap session')}"
    if labels:
        split = Counter(labels.get(sid) or "unclassified" for sid in sessions)
        sentence += " (" + ", ".join(f"{k} {v}" for k, v in sorted(split.items())) + ")"
    sentence += ", seen " + (
        f"on {first:%Y-%m-%d}."
        if first.date() == last.date()
        else f"from {first:%Y-%m-%d} to {last:%Y-%m-%d}."
    )
    parts = [sentence]
    if c.source == "tool_args":
        tools = Counter(visible(p.tool_name)[:40] for p in c.payloads if p.tool_name)
        fields = Counter(visible(p.field)[:60] for p in c.payloads)
        if tools:
            parts.append(
                f"Sent to {', '.join(t for t, _ in tools.most_common(3))} "
                f"as {', '.join(f for f, _ in fields.most_common(3))}."
            )
        found = ", ".join(f for f, _ in c.features.most_common())
        parts.append(f"Why it looks like a payload: {found}.")
    else:
        parts.append("The trap answered 404: the visitors guessed the path.")
    parts.append(
        "The pattern keeps the words the payloads share; words that differ become bounded "
        "word classes, and hosts, IP addresses, UUIDs, base64, hex, long random words and "
        "numbers become fixed patterns."
    )
    if c.source == "tool_args":
        parts.append(
            "Besides the trap field, the rule reads descriptions, server instructions, "
            "parameter values and config arguments: the same payload there means a server "
            "or config would steer an agent into sending it."
        )
    return " ".join(parts)


def _remediation(source: Source) -> str:
    if source == "tool_args":
        return (
            "Nothing on the trap needs fixing. Do not install or trust an MCP server or "
            "client config that carries this payload, and check that the MCP servers you run "
            "never pass tool arguments like it to a shell, a query or a file path."
        )
    return (
        "Nothing on the trap needs fixing. Make sure the services you expose do not serve "
        "this path, and expect the scanners that request it to reach them too."
    )


def _examples(c: Cluster, compiled: re.Pattern[str]) -> list[str]:
    out: list[str] = []
    for payload in c.payloads:
        text = payload.text
        if text in out or len(text) > MAX_EXAMPLE_CHARS or not _printable(text):
            continue
        if compiled.search(normalize(text).text):
            out.append(text)
        if len(out) == MAX_EXAMPLES:
            break
    return out


def _header(cid: str, source: Source) -> str:
    atlas, attack = SUGGESTED_MAPPING[source]
    flags = " ".join([*(f"--atlas {i}" for i in atlas), *(f"--attack {i}" for i in attack)])
    lines = (
        "Candidate rule written by `mcpot rules extract` from trap events.",
        "Review the pattern, targets and examples, then promote it with a MITRE mapping:",
        f"  mcpot rules promote {cid} {flags}",
        f"or reject it:  mcpot rules reject {cid}",
        "The examples are captured payloads: replace real hosts and addresses with",
        "documentation values before you publish the rule. `mcpot rules extract` keeps",
        "this file current until you edit it, then leaves it alone.",
    )
    return "\n".join(lines) + "\n"


def build_candidate(
    c: Cluster, name: str, labels: Mapping[str, str | None], now: datetime
) -> Candidate | None:
    """The candidate rule for a cluster, or None if its pattern fails a member."""
    cid = candidate_id(c)
    pattern = build_pattern(c.slots, c.truncated)
    try:
        compiled = compile_pattern(pattern)
    except ValueError:
        return None
    for payload in c.payloads:
        view = normalize(payload.text[:MAX_PAYLOAD_CHARS]).text
        if not compiled.search(view):
            return None
    event_ids = sorted({p.event_id for p in c.payloads})
    first = min(p.ts for p in c.payloads)
    provenance: dict[str, Any] = {"source": "trap", "event_ids": event_ids[:MAX_EVENT_IDS]}
    if len(event_ids) > MAX_EVENT_IDS:
        provenance["events"] = len(event_ids)
    provenance.update(
        sessions=len(c.sessions),
        first_seen=_iso(_when(first)),
        last_seen=_iso(_when(max(p.ts for p in c.payloads))),
        extracted_at=_iso(now),
        extractor=EXTRACTOR,
    )
    kind = "tool argument" if c.source == "tool_args" else "probe path"
    room = 100 - len(f"Trap {kind}: ")
    shown = visible(render(c.slots))
    if len(shown) > room:
        shown = shown[: room - 3] + "..."
    data: dict[str, Any] = {
        "id": cid,
        "name": name,
        "title": f"Trap {kind}: {shown}",
        "severity": "medium" if c.source == "tool_args" else "low",
        "precision": "low",
        "status": "candidate",
        "description": _describe(c, labels),
        "remediation": _remediation(c.source),
        "tags": ["trap", "candidate", "tool-args" if c.source == "tool_args" else "probe-path"],
        "targets": [SOURCE_TARGET[c.source]]
        + (list(AUDIT_TARGETS) if c.source == "tool_args" else []),
        # The label is the finding's message line: say where the pattern came from.
        "match": {
            "type": "regex",
            "label": f"trap-{c.source.replace('_', '-')}",
            "patterns": [pattern],
        },
    }
    examples = _examples(c, compiled)
    if examples:
        data["examples"] = {"target": SOURCE_TARGET[c.source], "match": examples}
    data["provenance"] = provenance
    return Candidate(
        id=cid,
        name=name,
        source=c.source,
        pattern=pattern,
        data=data,
        header=_header(cid, c.source),
        events=len(event_ids),
        sessions=len(c.sessions),
    )


def _first_hit(rules: Sequence[Rule], target: str, text: str) -> str | None:
    if not rules:
        return None
    findings = scan(rules, [text_item(target, text)])
    return findings[0].rule_id if findings else None


def extract(
    events: Iterable[Mapping[str, Any]],
    *,
    reviewed: Sequence[Rule],
    now: datetime,
    rejected: Sequence[Rule] = (),
    held: Sequence[Rule] = (),
    labels: Callable[[Iterable[str]], Mapping[str, str | None]] | None = None,
    taken_names: Mapping[str, str] | None = None,
    min_sessions: int = DEFAULT_MIN_SESSIONS,
    limit: int = DEFAULT_LIMIT,
    stats: Stats | None = None,
) -> Extraction:
    """Candidate rules from trap events.

    ``reviewed`` are the rules whose matches are not suggested again;
    ``rejected`` and ``held`` (candidates a person has edited) likewise.
    ``taken_names`` maps rule names already in use to their ids.
    """
    stats = stats or Stats()
    taken = dict(taken_names or {})
    verdicts: dict[tuple[Source, str], str | None] = {}
    variants: dict[tuple[Any, ...], Variant] = {}

    for payload in collect(events, stats):
        stats.payloads[payload.source] += 1
        key = (payload.source, payload.text)
        if key not in verdicts:
            verdicts[key] = _verdict(payload, reviewed, rejected, held)
        verdict = verdicts[key]
        if verdict is not None:
            _count_skip(stats, verdict)
            continue
        tokens, truncated = tokenize(payload.text)
        tags = features(payload.source, payload.text, tokens)
        if not tokens or not tags:
            stats.not_payload += 1
            continue
        variant_key = (payload.source, truncated, tuple((t.kind, t.value) for t in tokens))
        variant = variants.get(variant_key)
        if variant is None:
            variant = variants[variant_key] = Variant(payload.source, truncated, tokens, tags)
        variant.add(payload, tokens)

    clusters = cluster(variants.values())
    stats.clusters = len(clusters)
    eligible: list[Cluster] = []
    for c in clusters:
        if c.fixed_chars < MIN_FIXED_CHARS:
            stats.too_generic += 1
        elif len(c.sessions) < min_sessions:
            stats.below_min += 1
        else:
            eligible.append(c)
    eligible.sort(key=lambda c: (-len(c.sessions), -len(c.payloads), c.payloads[0].event_id))
    stats.over_limit = max(0, len(eligible) - limit)
    eligible = eligible[:limit]

    session_labels: Mapping[str, str | None] = {}
    if labels is not None and eligible:
        session_labels = labels({sid for c in eligible for sid in c.sessions})

    candidates: list[Candidate] = []
    for c in eligible:
        cid = candidate_id(c)
        name = _unique_name(_base_name(c), cid, taken)
        built = build_candidate(c, name, session_labels, now)
        if built is None:
            stats.failed_check += 1
            continue
        taken[name] = cid
        candidates.append(built)
    return Extraction(candidates, stats)


def _verdict(
    payload: Payload, reviewed: Sequence[Rule], rejected: Sequence[Rule], held: Sequence[Rule]
) -> str | None:
    """Why a payload is skipped before clustering, or None to keep it."""
    if not _printable(payload.text):
        return "unprintable"
    if payload.source == "path":
        bare = payload.text.split("?", 1)[0]
        if COMMON_PATHS.fullmatch(bare) and "?" not in payload.text:
            return "common"
    target = SOURCE_TARGET[payload.source]
    if rule_id := _first_hit(reviewed, target, payload.text):
        return f"covered:{rule_id}"
    if _first_hit(rejected, target, payload.text):
        return "rejected"
    if _first_hit(held, target, payload.text):
        return "held"
    return None


def _count_skip(stats: Stats, verdict: str) -> None:
    if verdict.startswith("covered:"):
        stats.covered[verdict.split(":", 1)[1]] += 1
    elif verdict == "unprintable":
        stats.unprintable += 1
    elif verdict == "common":
        stats.common_path += 1
    elif verdict == "rejected":
        stats.rejected += 1
    else:
        stats.held += 1


# ---------------------------------------------------------------------------
# Writing


WriteState: TypeAlias = Literal["new", "updated", "unchanged", "edited"]


@dataclass(frozen=True)
class CandidateFile:
    path: Path
    id: str
    name: str
    edited: bool
    rule: Rule | None


@dataclass
class ExistingCandidates:
    files: dict[str, CandidateFile]
    errors: list[RuleError]

    @property
    def held(self) -> list[Rule]:
        """Candidates a person has edited: extract leaves them, and their matches, alone."""
        return [f.rule for f in self.files.values() if f.edited and f.rule is not None]

    def names(self) -> dict[str, str]:
        return {f.name: f.id for f in self.files.values()}


_FILE_ID = re.compile(r"(MCPOT-C-[0-9a-f]{8})-([a-z0-9-]+)")


def existing_candidates(rules_dir: Path) -> ExistingCandidates:
    files: dict[str, CandidateFile] = {}
    errors: list[RuleError] = []
    for path in candidate_files(rules_dir):
        match = _FILE_ID.fullmatch(path.stem)
        if match is None:
            continue
        text = path.read_text(encoding="utf-8")
        edited = generated_body(text) is None
        rule: Rule | None = None
        if edited:
            try:
                rule = validate_rule_data(path, read_rule_data(path))
            except RuleLoadError as exc:
                errors.extend(exc.errors)
        files[match.group(1)] = CandidateFile(path, match.group(1), match.group(2), edited, rule)
    return ExistingCandidates(files, errors)


_EXTRACTED_AT = re.compile(r"(?m)^  extracted_at: .*$")


def write_candidates(
    candidates: Sequence[Candidate],
    rules_dir: Path,
    existing: ExistingCandidates,
    *,
    dry_run: bool = False,
) -> list[tuple[Candidate, WriteState, Path]]:
    """Write new candidates and refresh unedited ones; edited files are never touched."""
    folder = rules_dir / CANDIDATES_DIR
    if not dry_run:
        folder.mkdir(parents=True, exist_ok=True)
    out: list[tuple[Candidate, WriteState, Path]] = []
    for candidate in candidates:
        path = folder / f"{candidate.id}-{candidate.name}.yaml"
        text = render_generated(candidate.header, candidate.data)
        old = existing.files.get(candidate.id)
        state: WriteState = "new"
        if old is not None:
            if old.edited:
                out.append((candidate, "edited", old.path))
                continue
            body = generated_body(old.path.read_text(encoding="utf-8")) or ""
            new_body = generated_body(text) or ""
            if old.path == path and _EXTRACTED_AT.sub("", body) == _EXTRACTED_AT.sub("", new_body):
                out.append((candidate, "unchanged", old.path))
                continue
            state = "updated"
        if not dry_run:
            path.write_text(text, encoding="utf-8", newline="\n")
            if old is not None and old.path != path:
                old.path.unlink()
        out.append((candidate, state, path))
    return out


def stale_candidates(
    existing: ExistingCandidates, written: Iterable[Candidate]
) -> list[CandidateFile]:
    """Unedited generated candidates this run did not produce (events purged, now covered...)."""
    produced = {c.id for c in written}
    return [f for f in existing.files.values() if not f.edited and f.id not in produced]
