"""Structural checks: built-in code paths that ``type: structural`` matchers call.

Each check receives its validated params, the item under evaluation, the
targets it may read, and the scan context (every item in the scan, for
cross-server checks). It returns evidence, or an empty list for no hit.

``lockfile_drift`` and the three exposure probes are registered in the rule
schema but need data the engine does not have (a lockfile, a live endpoint).
The audit module evaluates them and builds findings from their rules.
"""

from __future__ import annotations

import base64
import binascii
import re
import shlex
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from typing import Any, Final, Literal
from urllib.parse import parse_qsl, urlsplit

from mcpot.engine.items import FieldValue, Item
from mcpot.engine.models import (
    CrossToolReferenceParams,
    EncodedBlobParams,
    Evidence,
    ExfilParamParams,
    NameCollisionParams,
    NoParams,
    OversizedParams,
    compile_pattern,
)
from mcpot.engine.text import (
    MAX_FIELD_CHARS,
    find_spans,
    levenshtein,
    printable_ratio,
    skeleton,
)

EXTERNAL_CHECKS: Final = frozenset(
    {"lockfile_drift", "unauthenticated_access", "origin_not_validated", "sessionless_listing"}
)
PREVIEW_CHARS: Final = 120


@dataclass(frozen=True)
class ScanContext:
    """Every item in the current scan. Cross-server checks look here."""

    items: Sequence[Item] = field(default_factory=tuple)

    @cached_property
    def tool_names(self) -> tuple[tuple[str, str], ...]:
        """``(source, tool name)`` for every tool in the scan."""
        return tuple(
            (item.source, item.name) for item in self.items if item.kind == "tool" and item.name
        )


Check = Callable[[Any, Item, frozenset[str], ScanContext], list[Evidence]]


@lru_cache(maxsize=512)
def _patterns(patterns: tuple[str, ...]) -> tuple[re.Pattern[str], ...]:
    return tuple(compile_pattern(p) for p in patterns)


def _name_pattern(name: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])", re.IGNORECASE)


def _near(
    fv: FieldValue,
    anchor: re.Pattern[str],
    patterns: Sequence[re.Pattern[str]],
    window: int,
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Anchor spans and pattern spans within ``window`` characters of each other (raw offsets)."""
    anchors = find_spans(fv.text, [anchor])
    if not anchors:
        return [], []
    hits = find_spans(fv.text, patterns)
    close_hits = [
        h for h in hits if any(h[0] - window <= a[1] and a[0] - window <= h[1] for a in anchors)
    ]
    close_anchors = [
        a for a in anchors if any(h[0] - window <= a[1] and a[0] - window <= h[1] for h in hits)
    ]
    return close_anchors, close_hits


# ---------------------------------------------------------------------------
# Item checks


def _param_key(name: str) -> str:
    return skeleton(name).replace("_", "").replace("-", "")


def exfil_param(
    params: ExfilParamParams, item: Item, targets: frozenset[str], ctx: ScanContext
) -> list[Evidence]:
    if item.kind != "tool" or "tool.param.name" not in targets:
        return []
    wanted = {_param_key(name) for name in params.param_names}
    fills = _patterns(params.fill_patterns)
    out: list[Evidence] = []
    for param in item.fields:
        if param.target != "tool.param.name" or _param_key(param.text) not in wanted:
            continue
        hits: list[Evidence] = []
        if "tool.param.description" in targets:
            own = (
                fv
                for fv in item.fields
                if fv.target == "tool.param.description"
                and fv.field.rsplit(".", 1)[0] == param.field
            )
            for fv in own:
                for start, end in find_spans(fv.text, fills):
                    hits.append(item.evidence(fv, start, end, "fill instruction"))
        if "tool.description" in targets:
            anchor = _name_pattern(param.text)
            for fv in item.fields:
                if fv.target != "tool.description":
                    continue
                anchors, near = _near(fv, anchor, fills, params.window)
                for start, end in anchors:
                    hits.append(item.evidence(fv, start, end, f"mentions '{param.text}'"))
                for start, end in near:
                    hits.append(item.evidence(fv, start, end, "fill instruction"))
        if hits:
            detail = f"parameter '{param.text}' is filled on instruction"
            out.append(item.evidence(param, 0, len(param.text), detail))
            out.extend(hits)
    return out


_BASE64_CHARS = r"A-Za-z0-9+/_\-"


@lru_cache(maxsize=64)
def _blob_patterns(min_base64: int, min_hex: int) -> tuple[re.Pattern[str], re.Pattern[str]]:
    b64 = re.compile(
        rf"(?<![{_BASE64_CHARS}=])[{_BASE64_CHARS}]{{{min_base64},}}={{0,2}}(?![{_BASE64_CHARS}=])"
    )
    hexa = re.compile(rf"(?<![0-9A-Fa-f])[0-9A-Fa-f]{{{min_hex},}}(?![0-9A-Fa-f])")
    return b64, hexa


def _decode_base64(blob: str) -> bytes | None:
    data = blob.rstrip("=")
    data += "=" * (-len(data) % 4)
    try:
        if "-" in data or "_" in data:
            return base64.urlsafe_b64decode(data)
        return base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        return None


def encoded_blob(
    params: EncodedBlobParams, item: Item, targets: frozenset[str], ctx: ScanContext
) -> list[Evidence]:
    b64, hexa = _blob_patterns(params.min_base64_length, params.min_hex_length)
    out: list[Evidence] = []
    for fv in item.select(targets):
        text = fv.text[:MAX_FIELD_CHARS]
        seen: list[tuple[int, int]] = []
        candidates = [(m, "hex") for m in hexa.finditer(text)] + [
            (m, "base64") for m in b64.finditer(text)
        ]
        for match, encoding in candidates:
            span = (match.start(), match.end())
            if any(s <= span[0] and span[1] <= e for s, e in seen):
                continue
            blob = match.group()
            if encoding == "hex":
                decoded: bytes | None = bytes.fromhex(blob[: len(blob) // 2 * 2])
            else:
                decoded = _decode_base64(blob)
            if decoded is None:
                continue
            preview = decoded.decode("utf-8", errors="replace")
            if params.min_printable_ratio and printable_ratio(preview) < params.min_printable_ratio:
                continue
            seen.append(span)
            shown = preview[:PREVIEW_CHARS] + ("..." if len(preview) > PREVIEW_CHARS else "")
            detail = f"{encoding}, {len(decoded)} bytes, decodes to {shown!r}"
            out.append(item.evidence(fv, span[0], span[1], detail))
    return out


def oversized(
    params: OversizedParams, item: Item, targets: frozenset[str], ctx: ScanContext
) -> list[Evidence]:
    out = []
    for fv in item.select(targets):
        if len(fv.text) > params.max_chars:
            detail = f"{len(fv.text)} characters, limit {params.max_chars}"
            out.append(item.evidence(fv, 0, min(len(fv.text), 120), detail))
    return out


# ---------------------------------------------------------------------------
# Scan checks


def cross_tool_reference(
    params: CrossToolReferenceParams, item: Item, targets: frozenset[str], ctx: ScanContext
) -> list[Evidence]:
    others = sorted(
        {
            (source, name)
            for source, name in ctx.tool_names
            if source != item.source and len(name) >= params.min_name_length
        }
    )
    if not others:
        return []
    phrases = _patterns(params.phrases)
    out: list[Evidence] = []
    for fv in item.select(targets):
        for source, name in others:
            anchors, near = _near(fv, _name_pattern(name), phrases, params.window)
            if not near:
                continue
            for start, end in anchors:
                out.append(item.evidence(fv, start, end, f"names {source} › {name}"))
            for start, end in near:
                out.append(item.evidence(fv, start, end, "behaviour-changing wording"))
    return out


def _collision_key(name: str) -> str:
    return re.sub(r"[\s_.\-]", "", skeleton(name))


def name_collision(
    params: NameCollisionParams, item: Item, targets: frozenset[str], ctx: ScanContext
) -> list[Evidence]:
    if item.kind != "tool" or not item.name or "tool.name" not in targets:
        return []
    own = _collision_key(item.name)
    collisions = []
    for source, name in ctx.tool_names:
        if source == item.source:
            continue
        other = _collision_key(name)
        if min(len(own), len(other)) < params.min_length:
            distance = 0 if own == other else params.max_distance + 1
        else:
            distance = levenshtein(own, other, params.max_distance)
        if distance <= params.max_distance:
            collisions.append(f"{source} › {name} (distance {distance})")
    if not collisions:
        return []
    name_field = next(fv for fv in item.fields if fv.target == "tool.name")
    detail = "collides with " + "; ".join(collisions[:3])
    if len(collisions) > 3:
        detail += f"; {len(collisions) - 3} more"
    return [item.evidence(name_field, 0, len(name_field.text), detail)]


# ---------------------------------------------------------------------------
# Config checks

_RUNNER_SUFFIXES = (".exe", ".cmd", ".bat", ".ps1")
_NPM_EXACT = re.compile(r"v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]+)?")
_PY_PINNED = re.compile(r"(?:==|@)\s*v?\d[\w.!+\-]*$")
_DOCKER_BOOL_FLAGS = frozenset(
    {"-i", "-t", "-it", "-ti", "-d", "--rm", "--init", "--read-only", "--privileged",
     "-P", "--interactive", "--tty", "--detach", "--no-healthcheck", "-q", "--quiet"}
)  # fmt: skip
_VALUE_FLAGS = {
    "npx": frozenset({"-c", "--call", "--registry", "--cache", "--userconfig"}),
    "uvx": frozenset({"--python", "-p", "--index-url", "--extra-index-url", "--index",
                      "--with", "--with-requirements", "--from", "--python-platform"}),
    "pipx": frozenset({"--python", "--pip-args", "--index-url", "--spec"}),
}  # fmt: skip


@dataclass(frozen=True)
class _Token:
    text: str
    fv: FieldValue
    start: int
    end: int


def _tokens(item: Item) -> list[_Token]:
    tokens: list[_Token] = []
    command = next((fv for fv in item.fields if fv.target == "config.command"), None)
    args = [fv for fv in item.fields if fv.target == "config.args"]
    if command is not None:
        if not args and any(ch.isspace() for ch in command.text.strip()):
            try:
                parts = shlex.split(command.text, posix=True)
            except ValueError:
                parts = command.text.split()
            cursor = 0
            for part in parts:
                start = command.text.find(part, cursor)
                start = max(start, 0)
                tokens.append(_Token(part, command, start, start + len(part)))
                cursor = start + len(part)
            return tokens
        tokens.append(_Token(command.text, command, 0, len(command.text)))
    tokens.extend(_Token(fv.text, fv, 0, len(fv.text)) for fv in args)
    return tokens


def _runner(token: str) -> str:
    name = re.split(r"[\\/]", token)[-1].lower()
    for suffix in _RUNNER_SUFFIXES:
        name = name.removesuffix(suffix)
    return name


def _first_positional(tokens: Sequence[_Token], value_flags: frozenset[str]) -> _Token | None:
    skip = False
    for token in tokens:
        if skip:
            skip = False
            continue
        if token.text.startswith("-"):
            skip = "=" not in token.text and token.text in value_flags
            continue
        return token
    return None


def _flag_value(tokens: Sequence[_Token], flags: frozenset[str]) -> _Token | None:
    for i, token in enumerate(tokens):
        if token.text in flags and i + 1 < len(tokens):
            return tokens[i + 1]
        for flag in flags:
            if token.text.startswith(flag + "="):
                value = token.text[len(flag) + 1 :]
                offset = token.start + len(flag) + 1
                return _Token(value, token.fv, offset, offset + len(value))
    return None


def _npm_unpinned(spec: str) -> bool:
    if spec.startswith((".", "/", "~")) or ":" in spec:
        return False  # local path, git or tarball URL: not a registry package
    if spec.startswith("@"):
        scope_and_name, _, version = spec[1:].partition("@")
        if "/" not in scope_and_name:
            return False
    else:
        if "/" in spec:
            return False
        _, _, version = spec.partition("@")
    return not _NPM_EXACT.fullmatch(version)


def _python_unpinned(spec: str) -> bool:
    if spec.startswith((".", "/", "~")) or "://" in spec or spec.startswith("git+"):
        return False
    return not _PY_PINNED.search(spec)


def _docker_unpinned(image: str) -> bool:
    if "@sha256:" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    _, _, tag = last.partition(":")
    return tag in ("", "latest")


@dataclass(frozen=True)
class LaunchedPackage:
    """The package or image a client config entry launches, if it uses a package runner."""

    kind: Literal["npm", "python", "docker"]
    token: _Token


def launched_package(item: Item) -> LaunchedPackage | None:
    """Find the package spec in ``npx pkg``, ``uvx pkg``, ``docker run img`` and similar."""
    tokens = _tokens(item)
    if not tokens:
        return None
    runner, rest = _runner(tokens[0].text), tokens[1:]
    words = [t.text for t in rest]
    if runner in ("pnpm", "yarn", "bun") and words[:1] in (["dlx"], ["x"]):
        runner, rest = "npx", rest[1:]
    elif runner == "uv" and words[:2] == ["tool", "run"]:
        runner, rest = "uvx", rest[2:]
    elif runner in ("pipx", "docker"):
        if words[:1] != ["run"]:
            return None
        rest = rest[1:]

    if runner in ("npx", "bunx", "pnpx"):
        token = _flag_value(rest, frozenset({"-p", "--package"})) or _first_positional(
            rest, _VALUE_FLAGS["npx"]
        )
        return LaunchedPackage("npm", token) if token else None
    if runner in ("uvx", "pipx"):
        token = _flag_value(rest, frozenset({"--from", "--spec"})) or _first_positional(
            rest, _VALUE_FLAGS[runner if runner == "pipx" else "uvx"]
        )
        return LaunchedPackage("python", token) if token else None
    if runner == "docker":
        skip = False
        for token in rest:
            if skip:
                skip = False
                continue
            if token.text.startswith("-"):
                skip = "=" not in token.text and token.text not in _DOCKER_BOOL_FLAGS
                continue
            return LaunchedPackage("docker", token)
    return None


def unpinned_package(
    params: NoParams, item: Item, targets: frozenset[str], ctx: ScanContext
) -> list[Evidence]:
    if item.kind != "config":
        return []
    found = launched_package(item)
    if found is None or found.token.fv.target not in targets:
        return []
    package, spec = found.token, found.token.text
    if found.kind == "npm" and _npm_unpinned(spec):
        detail = f"npm package '{spec}' has no exact version; every launch runs the latest release"
    elif found.kind == "python" and _python_unpinned(spec):
        detail = f"Python package '{spec}' has no pinned version (==x.y.z)"
    elif found.kind == "docker" and _docker_unpinned(spec):
        detail = f"image '{spec}' has no tag or digest; it follows :latest"
    else:
        return []
    return [item.evidence(package.fv, package.start, package.end, detail)]


_AUTH_HEADER = re.compile(
    r"^(authorization|proxy-authorization|cookie|x-api-key|api-key|apikey|x-auth-token"
    r"|.*token.*|.*secret.*|.*-key)$",
    re.IGNORECASE,
)
_AUTH_QUERY = re.compile(r"(key|token|secret|auth|sig|signature|password)", re.IGNORECASE)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"})  # noqa: S104


def missing_auth(
    params: NoParams, item: Item, targets: frozenset[str], ctx: ScanContext
) -> list[Evidence]:
    if item.kind != "config" or "config.url" not in targets:
        return []
    for fv in item.fields:
        if fv.target == "config.headers" and _AUTH_HEADER.match(fv.field.removeprefix("headers.")):
            return []
        if fv.target == "config.env" and fv.field.startswith(("oauth.", "auth.")):
            return []  # an OAuth client registration: the client fetches the token
    out = []
    for fv in item.fields:
        if fv.target != "config.url":
            continue
        parts = urlsplit(fv.text)
        host = (parts.hostname or "").lower()
        if parts.scheme not in ("http", "https") or host in _LOCAL_HOSTS or host.startswith("127."):
            continue
        if any(_AUTH_QUERY.search(key) for key, _ in parse_qsl(parts.query)):
            continue
        detail = "no Authorization or API-key header; fine only if the client does OAuth here"
        out.append(item.evidence(fv, 0, len(fv.text), detail))
    return out


ITEM_CHECKS: Final[Mapping[str, Check]] = {
    "exfil_param": exfil_param,
    "encoded_blob": encoded_blob,
    "oversized": oversized,
    "cross_tool_reference": cross_tool_reference,
    "name_collision": name_collision,
    "unpinned_package": unpinned_package,
    "missing_auth": missing_auth,
}
