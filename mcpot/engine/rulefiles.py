"""Write rule files, and move candidates out of ``rules/candidates/``.

``mcpot rules extract`` writes candidates with :func:`render_generated`. A
generated file ends its header with a SHA-256 of its body, so the next
extract can tell whether a person has edited the file, and leaves edited
files alone. ``mcpot rules promote`` and ``mcpot rules reject`` move a
candidate out of ``rules/candidates/``. Nothing here runs unless a person
types the command: no candidate is ever promoted automatically.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Final

import yaml

from mcpot.engine.loader import (
    CANDIDATES_DIR,
    RULE_SUFFIXES,
    RuleError,
    RuleLoadError,
    bundled_rules_dir,
    load_rules,
    parse_rule_file,
    read_rule_data,
    validate_rule_data,
)
from mcpot.engine.models import Precision, Rule, RuleStatus, Severity

GENERATED_MARK: Final = "# mcpot-extract-sha256: "
REJECTED_DIR: Final = "rejected"
RULE_KEYS: Final = (
    "id",
    "name",
    "title",
    "severity",
    "precision",
    "status",
    "description",
    "remediation",
    "references",
    "mapping",
    "tags",
    "targets",
    "match",
    "redact",
    "examples",
    "provenance",
)
DOCUMENTATION_NETS: Final = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
CLI: Final = "the CLI"

_CANDIDATE_ID = re.compile(r"MCPOT-C-([0-9a-f]{8})", re.IGNORECASE)
_RULE_ID = re.compile(r"MCPOT-(\d{3})")
_GENERATED = re.compile(r"^" + re.escape(GENERATED_MARK) + r"([0-9a-f]{64})\n", re.MULTILINE)
_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_FLOW_KEYS = frozenset({"tags", "atlas", "attack", "event_ids", "classes"})
_QUOTED_KEYS = frozenset({"patterns", "keywords"})
_PROSE_KEYS = frozenset({"description", "remediation"})


class CandidateError(Exception):
    """A candidate cannot be found, promoted or rejected; the message says why."""


# ---------------------------------------------------------------------------
# YAML output


class _Folded(str):
    __slots__ = ()


class _Quoted(str):
    __slots__ = ()


class _Flow(list[Any]):
    __slots__ = ()


class _Dumper(yaml.SafeDumper):
    """SafeDumper without anchors: the loader refuses aliases in rule files."""

    def ignore_aliases(self, data: Any) -> bool:
        return True


def _represent_folded(dumper: yaml.SafeDumper, value: _Folded) -> yaml.Node:
    return dumper.represent_scalar("tag:yaml.org,2002:str", str(value), style=">")


def _represent_quoted(dumper: yaml.SafeDumper, value: _Quoted) -> yaml.Node:
    return dumper.represent_scalar("tag:yaml.org,2002:str", str(value), style="'")


def _represent_flow(dumper: yaml.SafeDumper, value: _Flow) -> yaml.Node:
    return dumper.represent_sequence("tag:yaml.org,2002:seq", list(value), flow_style=True)


_Dumper.add_representer(_Folded, _represent_folded)
_Dumper.add_representer(_Quoted, _represent_quoted)
_Dumper.add_representer(_Flow, _represent_flow)


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(v) for v in value]
    return value


def _styled(value: Any, key: str | None = None) -> Any:
    """Wrap values so the dump reads like a hand-written rule file."""
    if isinstance(value, dict):
        return {k: _styled(v, k) for k, v in value.items()}
    if isinstance(value, list):
        if key in _FLOW_KEYS and all(isinstance(v, str | int) for v in value):
            return _Flow(value)
        if key in _QUOTED_KEYS:
            return [_Quoted(v) if isinstance(v, str) else _styled(v) for v in value]
        return [_styled(v) for v in value]
    if isinstance(value, str) and key in _PROSE_KEYS and "\n" not in value:
        return _Folded(value)
    return value


def dump_rule(data: Mapping[str, Any]) -> str:
    """A rule mapping as YAML text. Non-ASCII characters are written as escapes.

    The styled dump is loaded back and compared with ``data``; if styling
    changed anything, the plain dump is used instead.
    """
    plain = _plain(data)
    options: dict[str, Any] = {"sort_keys": False, "allow_unicode": False, "width": 88}
    text = yaml.dump(_styled(plain), Dumper=_Dumper, default_flow_style=False, **options)
    if yaml.safe_load(text) != plain:
        text = yaml.dump(plain, Dumper=_Dumper, default_flow_style=False, **options)
    return str(text)


def _digest(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def render_generated(header: str, data: Mapping[str, Any]) -> str:
    """A generated rule file: comment header, body hash, then the rule."""
    body = dump_rule(data)
    lines = "".join(f"# {line}".rstrip() + "\n" for line in header.splitlines())
    return f"{lines}{GENERATED_MARK}{_digest(body)}\n{body}"


def generated_body(text: str) -> str | None:
    """The rule part of a generated file nobody has edited, else None."""
    match = _GENERATED.search(text)
    if match is None:
        return None
    body = text[match.end() :]
    return body if _digest(body) == match.group(1) else None


# ---------------------------------------------------------------------------
# Candidates on disk


def canonical_candidate_id(text: str) -> str:
    match = _CANDIDATE_ID.fullmatch(text.strip())
    if match is None:
        raise CandidateError(f"{text!r} is not a candidate id (MCPOT-C-<8 hex digits>)")
    return f"MCPOT-C-{match.group(1).lower()}"


def candidate_files(rules_dir: Path) -> list[Path]:
    folder = rules_dir / CANDIDATES_DIR
    if not folder.is_dir():
        return []
    return sorted(p for p in folder.iterdir() if p.is_file() and p.suffix in RULE_SUFFIXES)


def find_candidate(rules_dir: Path, candidate_id: str) -> Path:
    """The file of a candidate in ``rules_dir/candidates/``."""
    cid = canonical_candidate_id(candidate_id)
    matches = [p for p in candidate_files(rules_dir) if p.name.startswith(f"{cid}-")]
    if not matches:
        raise CandidateError(f"no candidate {cid} in {rules_dir / CANDIDATES_DIR}")
    if len(matches) > 1:
        names = ", ".join(p.name for p in matches)
        raise CandidateError(f"more than one file for {cid}: {names}")
    return matches[0]


def load_rejected(rules_dir: Path) -> tuple[list[Rule], list[RuleError]]:
    """Rejected candidates kept in ``rules_dir/candidates/rejected/``."""
    folder = rules_dir / CANDIDATES_DIR / REJECTED_DIR
    rules: list[Rule] = []
    errors: list[RuleError] = []
    if not folder.is_dir():
        return rules, errors
    for path in sorted(folder.iterdir()):
        if not path.is_file() or path.suffix not in RULE_SUFFIXES:
            continue
        try:
            rules.append(validate_rule_data(path, read_rule_data(path)))
        except RuleLoadError as exc:
            errors.extend(exc.errors)
    return rules, errors


def next_rule_id(rules: Iterable[Rule]) -> str:
    numbers = [int(m.group(1)) for rule in rules if (m := _RULE_ID.fullmatch(rule.id))]
    number = max(numbers, default=0) + 1
    if number > 999:
        raise CandidateError("every MCPOT-nnn id is taken")
    return f"MCPOT-{number:03d}"


def public_addresses(rule: Rule) -> list[str]:
    """Public IPv4 addresses in a rule's examples (documentation ranges are not public)."""
    found: list[str] = []
    cases = (*rule.examples.match, *rule.examples.no_match) if rule.examples else ()
    for case in cases:
        if not isinstance(case, str):
            continue
        for text in _IPV4.findall(case):
            try:
                address = ipaddress.IPv4Address(text)
            except ValueError:
                continue
            if address.is_global and text not in found:
                found.append(text)
    return found


# ---------------------------------------------------------------------------
# Promote and reject


@dataclass(frozen=True)
class Promotion:
    candidate_id: str
    rule: Rule
    path: Path
    removed: Path


def reviewed_rules(rules_dir: Path) -> list[Rule]:
    """The bundled rules, and the reviewed rules in ``rules_dir`` when it is another folder.

    A rule in ``rules_dir`` replaces the bundled rule with the same id, so a
    folder that holds a copy of the bundled rules works too. Raises
    :class:`RuleLoadError` if either folder has an invalid rule.
    """
    bundled = bundled_rules_dir()
    merged = {rule.id: rule for rule in load_rules([bundled])}
    if rules_dir.is_dir() and rules_dir.resolve() != bundled.resolve():
        merged.update((rule.id, rule) for rule in load_rules([rules_dir]))
    return sorted(merged.values(), key=lambda rule: rule.id)


def promote(
    rules_dir: Path,
    candidate_id: str,
    reviewed: Sequence[Rule],
    *,
    today: date,
    atlas: Sequence[str] = (),
    attack: Sequence[str] = (),
    severity: Severity | None = None,
    precision: Precision | None = None,
    status: RuleStatus = RuleStatus.EXPERIMENTAL,
    rule_id: str | None = None,
    via: str = CLI,
) -> Promotion:
    """Move a candidate to ``rules_dir`` as a reviewed rule with an MCPOT-nnn id.

    ``reviewed`` is every reviewed rule the new one must not clash with (the
    bundled rules and those in ``rules_dir``). The candidate's provenance is
    kept. The new file is written and validated before the candidate file is
    removed, so a failure never loses the candidate. ``via`` names what made the
    change in the file's header comment (the CLI or the dashboard).
    """
    if status is RuleStatus.CANDIDATE:
        raise CandidateError("promote to stable or experimental, not candidate")
    source = find_candidate(rules_dir, candidate_id)
    cid = canonical_candidate_id(candidate_id)
    try:
        candidate = parse_rule_file(source)
    except RuleLoadError as exc:
        raise CandidateError(f"fix {source.name} first:\n{exc}") from None

    new_id = rule_id or next_rule_id(reviewed)
    if not _RULE_ID.fullmatch(new_id):
        raise CandidateError(f"{new_id!r} is not a rule id (MCPOT-nnn)")
    for rule in reviewed:
        if rule.id == new_id:
            raise CandidateError(f"{new_id} is already used by {rule.name}")
        if rule.name == candidate.name:
            raise CandidateError(
                f"name {candidate.name} is already used by {rule.id}; "
                f"change `name:` and the file name of {source.name}, then promote again"
            )

    data = read_rule_data(source)
    raw_mapping = data.get("mapping")
    mapping: dict[str, Any] = raw_mapping if isinstance(raw_mapping, dict) else {}
    merged = {
        "atlas": list(dict.fromkeys([*mapping.get("atlas", ()), *atlas])),
        "attack": list(dict.fromkeys([*mapping.get("attack", ()), *attack])),
    }
    if not merged["atlas"] and not merged["attack"]:
        raise CandidateError(
            f"{cid} has no MITRE mapping; add ATLAS or ATT&CK IDs with --atlas and --attack"
        )
    data["id"] = new_id
    data["status"] = status.value
    data["mapping"] = {key: ids for key, ids in merged.items() if ids}
    if severity is not None:
        data["severity"] = severity.value
    if precision is not None:
        data["precision"] = precision.value
    tags = [tag for tag in data.get("tags") or () if tag != "candidate"]
    data["tags"] = tags
    ordered: dict[str, Any] = {key: data[key] for key in RULE_KEYS if key in data}
    ordered.update((key, value) for key, value in data.items() if key not in ordered)
    if not tags:
        del ordered["tags"]

    destination = rules_dir / f"{new_id}-{candidate.name}.yaml"
    if destination.exists():
        raise CandidateError(f"{destination} already exists")
    try:
        rule = validate_rule_data(destination, ordered)
    except RuleLoadError as exc:
        raise CandidateError(str(exc)) from None
    tool = "`mcpot rules promote`" if via == CLI else via
    header = f"# Promoted from {cid} with {tool} on {today.isoformat()}.\n"
    with destination.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(header + dump_rule(ordered))
    try:
        parse_rule_file(destination)
    except RuleLoadError as exc:
        destination.unlink()
        raise CandidateError(str(exc)) from None
    source.unlink()
    return Promotion(cid, rule, destination, source)


def reject(
    rules_dir: Path, candidate_id: str, *, today: date, reason: str = "", via: str = CLI
) -> Path:
    """Move a candidate to ``candidates/rejected/``.

    ``mcpot rules extract`` reads rejected candidates and skips payloads they
    match, so the same suggestion does not come back.
    """
    source = find_candidate(rules_dir, candidate_id)
    folder = source.parent / REJECTED_DIR
    folder.mkdir(exist_ok=True)
    destination = folder / source.name
    tool = "`mcpot rules reject`" if via == CLI else via
    note = f"# Rejected with {tool} on {today.isoformat()}"
    if reason.strip():
        note += ": " + " ".join(reason.split())[:200]
    text = source.read_text(encoding="utf-8")
    destination.write_text(f"{note}\n{text}", encoding="utf-8", newline="\n")
    source.unlink()
    return destination
