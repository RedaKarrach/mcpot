"""Load and validate rule files.

One file holds one rule and is named ``<id>-<name>.yaml``. Reviewed rules live
in ``rules/``; candidates produced by ``mcpot rules extract`` live in
``rules/candidates/`` and are only loaded when asked for. Every error in every
file is collected and reported together, so one run shows all problems.
"""

from __future__ import annotations

from collections.abc import Hashable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import yaml
from pydantic import ValidationError
from yaml.composer import ComposerError
from yaml.constructor import ConstructorError
from yaml.nodes import MappingNode, Node

from mcpot.engine.models import Rule, RuleStatus

RULE_SUFFIXES: Final = (".yaml", ".yml")
CANDIDATES_DIR: Final = "candidates"
MAX_RULE_FILE_BYTES: Final = 256 * 1024

_PACKAGE_DIR = Path(__file__).resolve().parents[1]


def bundled_rules_dir() -> Path:
    """Rules shipped in the wheel (``mcpot/rules``), else the repo checkout's ``rules/``."""
    packaged = _PACKAGE_DIR / "rules"
    if packaged.is_dir():
        return packaged
    return _PACKAGE_DIR.parent / "rules"


@dataclass(frozen=True)
class RuleError:
    path: Path
    message: str

    def __str__(self) -> str:
        return f"{self.path}: {self.message}"


class RuleLoadError(Exception):
    def __init__(self, errors: list[RuleError]) -> None:
        self.errors = errors
        super().__init__("\n".join(str(error) for error in errors))


@dataclass(frozen=True)
class RuleSet:
    rules: tuple[Rule, ...]
    sources: Mapping[str, Path] = field(default_factory=dict)

    def __iter__(self) -> Iterator[Rule]:
        return iter(self.rules)

    def __len__(self) -> int:
        return len(self.rules)

    def get(self, rule_id: str) -> Rule | None:
        return next((rule for rule in self.rules if rule.id == rule_id), None)


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate keys and aliases.

    PyYAML keeps the last of two duplicate keys without a word, so a rule with
    two ``severity:`` lines would load silently. Aliases add nothing to a rule
    file and are the usual vehicle for YAML expansion bombs.
    """

    def compose_node(self, parent: Node | None, index: int) -> Node | None:
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()  # type: ignore[no-untyped-call]
            raise ComposerError(
                None, None, "aliases (*name) are not allowed in rule files", event.start_mark
            )
        return super().compose_node(parent, index)

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        seen: set[Any] = set()
        for key_node, _value in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in seen
            except TypeError:
                continue  # unhashable key; the base constructor reports it
            if duplicate:
                raise ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _read_yaml(path: Path) -> Any:
    size = path.stat().st_size
    if size > MAX_RULE_FILE_BYTES:
        raise ValueError(f"file is {size} bytes; the limit is {MAX_RULE_FILE_BYTES}")
    text = path.read_text(encoding="utf-8")
    documents = list(yaml.load_all(text, Loader=_StrictLoader))  # SafeLoader subclass
    if len(documents) != 1:
        raise ValueError(f"expected one YAML document, found {len(documents)}")
    return documents[0]


def _validation_messages(exc: ValidationError) -> list[str]:
    messages = []
    for err in exc.errors(include_url=False):
        loc = ".".join(str(part) for part in err["loc"])
        msg = str(err["msg"]).removeprefix("Value error, ")
        messages.append(f"{loc}: {msg}" if loc else msg)
    return messages


def read_rule_data(path: Path) -> dict[str, Any]:
    """The mapping in a rule file, unvalidated. Raises :class:`RuleLoadError`."""
    try:
        data = _read_yaml(path)
    except yaml.YAMLError as exc:
        message = str(exc)
        if "while scanning an alias" in message:
            message += '\nhint: quote values that start with *, e.g. "*.description"'
        raise RuleLoadError([RuleError(path, message)]) from None
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise RuleLoadError([RuleError(path, str(exc))]) from None
    if not isinstance(data, dict):
        raise RuleLoadError([RuleError(path, "a rule file must contain one mapping")])
    return data


def validate_rule_data(path: Path, data: Mapping[str, Any]) -> Rule:
    """Validate a rule mapping read from ``path``. Raises :class:`RuleLoadError`."""
    try:
        return Rule.model_validate(data)
    except ValidationError as exc:
        raise RuleLoadError([RuleError(path, m) for m in _validation_messages(exc)]) from None


def parse_rule_file(path: Path) -> Rule:
    """Parse and validate one rule file. Raises :class:`RuleLoadError`."""
    rule = validate_rule_data(path, read_rule_data(path))
    expected = f"{rule.id}-{rule.name}"
    if path.stem != expected:
        raise RuleLoadError([RuleError(path, f"file must be named {expected}{path.suffix}")])
    in_candidates = path.parent.name == CANDIDATES_DIR
    if rule.status is RuleStatus.CANDIDATE and not in_candidates:
        raise RuleLoadError(
            [RuleError(path, f"candidate rules belong in {CANDIDATES_DIR}/ until promoted")]
        )
    if rule.status is not RuleStatus.CANDIDATE and in_candidates:
        raise RuleLoadError(
            [RuleError(path, f"only status: candidate rules belong in {CANDIDATES_DIR}/")]
        )
    return rule


def _rule_files(path: Path, include_candidates: bool) -> list[Path]:
    if path.is_file():
        return [path]
    files = sorted(p for p in path.iterdir() if p.is_file() and p.suffix in RULE_SUFFIXES)
    candidates = path / CANDIDATES_DIR
    if include_candidates and candidates.is_dir():
        files += sorted(
            p for p in candidates.iterdir() if p.is_file() and p.suffix in RULE_SUFFIXES
        )
    return files


def load_rules(paths: Iterable[Path] | None = None, *, include_candidates: bool = False) -> RuleSet:
    """Load every rule under ``paths`` (files or directories).

    Directories are read one level deep; their ``candidates/`` subdirectory is
    read only with ``include_candidates``. Raises :class:`RuleLoadError` with
    every problem found if any file is invalid or two rules share an id or name.
    """
    roots = list(paths) if paths is not None else [bundled_rules_dir()]
    errors: list[RuleError] = []
    rules: list[Rule] = []
    sources: dict[str, Path] = {}
    names: dict[str, Path] = {}

    for root in roots:
        if not root.exists():
            errors.append(RuleError(root, "no such file or directory"))
            continue
        for path in _rule_files(root, include_candidates):
            try:
                rule = parse_rule_file(path)
            except RuleLoadError as exc:
                errors.extend(exc.errors)
                continue
            if rule.id in sources:
                errors.append(RuleError(path, f"id {rule.id} already used by {sources[rule.id]}"))
                continue
            if rule.name in names:
                errors.append(
                    RuleError(path, f"name {rule.name} already used by {names[rule.name]}")
                )
                continue
            sources[rule.id] = path
            names[rule.name] = path
            rules.append(rule)

    if errors:
        raise RuleLoadError(errors)
    rules.sort(key=lambda rule: rule.id)
    return RuleSet(tuple(rules), sources)
