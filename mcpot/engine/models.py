"""Rule and finding models shared by the audit and trap modules.

A rule is one YAML file. Its ``match`` is a small condition tree: the leaves
are matchers (``regex``, ``keyword``, ``unicode``, ``structural``) and the
branches are ``all``, ``any`` and ``not``. The engine evaluates the tree
against the text fields of one item at a time (a tool, resource, prompt,
server, client-config entry or trap event). The fields a rule may read are
its ``targets``. Each hit is an :class:`Evidence`; the evidence one rule
produces on one item becomes a :class:`Finding`.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from fnmatch import fnmatchcase
from functools import lru_cache
from types import MappingProxyType
from typing import Annotated, Any, Final, Literal, TypeAlias
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Discriminator,
    Field,
    Tag,
    ValidationError,
    field_validator,
    model_validator,
)

from mcpot.engine.mitre import ATLAS_TECHNIQUES, ATTACK_TECHNIQUES

# ---------------------------------------------------------------------------
# Enums


class Severity(StrEnum):
    """Finding severity. Declaration order is the ranking, lowest first."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)

    def at_least(self, threshold: Severity) -> bool:
        return self.rank >= threshold.rank


class Precision(StrEnum):
    """How often a rule's hits are true positives. Exported as SARIF ``precision``."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RuleStatus(StrEnum):
    STABLE = "stable"  # reviewed, loaded by default
    EXPERIMENTAL = "experimental"  # reviewed, loaded by default, expect noise
    CANDIDATE = "candidate"  # produced by `mcpot rules extract`, never loaded by default


# ---------------------------------------------------------------------------
# Targets: the fields of an item that a rule can read

TARGETS: Final[tuple[str, ...]] = (
    # initialize result (serverInfo, instructions) and the URL that was scanned
    "server.name",
    "server.title",
    "server.version",
    "server.description",
    "server.instructions",
    "server.endpoint",
    # tools/list; tool.param.* walks inputSchema and outputSchema at any depth
    "tool.name",
    "tool.title",
    "tool.description",
    "tool.param.name",
    "tool.param.description",
    "tool.param.value",  # default, enum, const and examples values
    # resources/list and resources/templates/list
    "resource.name",
    "resource.title",
    "resource.uri",
    "resource.description",
    # prompts/list
    "prompt.name",
    "prompt.title",
    "prompt.description",
    "prompt.argument.name",
    "prompt.argument.description",
    # one server entry in a client config file
    "config.command",
    "config.args",
    "config.env",
    "config.url",
    "config.headers",
    # one request captured by the trap
    "trap.method",
    "trap.tool_name",
    "trap.tool_args",
    "trap.user_agent",
    "trap.path",
    "trap.body",
)


def expand_targets(patterns: Iterable[str]) -> frozenset[str]:
    """Expand target patterns (``*.description``, ``tool.*``) to known targets."""
    return _expand_targets(tuple(patterns))


@lru_cache(maxsize=1024)
def _expand_targets(patterns: tuple[str, ...]) -> frozenset[str]:
    out: set[str] = set()
    for pattern in patterns:
        hits = {target for target in TARGETS if fnmatchcase(target, pattern)}
        if not hits:
            raise ValueError(f"target {pattern!r} matches no known target")
        out |= hits
    return frozenset(out)


# ---------------------------------------------------------------------------
# Shared helpers

_RULE_ID = re.compile(r"MCPOT-\d{3}")
_CANDIDATE_ID = re.compile(r"MCPOT-C-[0-9a-f]{8}")
_SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_ATLAS_ID = re.compile(r"AML\.T\d{4}(?:\.\d{3})?")
_ATTACK_ID = re.compile(r"T\d{4}(?:\.\d{3})?")


def compile_pattern(pattern: str, *, ignore_case: bool = True) -> re.Pattern[str]:
    """Compile a rule regex, rejecting syntax errors and patterns that match nothing at all."""
    try:
        compiled = re.compile(pattern, re.IGNORECASE if ignore_case else 0)
    except re.error as exc:
        raise ValueError(f"invalid regex {pattern!r}: {exc}") from None
    if compiled.match("") is not None:
        raise ValueError(f"regex {pattern!r} matches the empty string, so it would hit every field")
    return compiled


def _format_errors(exc: ValidationError) -> str:
    parts = []
    for err in exc.errors(include_url=False):
        loc = ".".join(str(p) for p in err["loc"])
        parts.append(f"{loc}: {err['msg']}" if loc else str(err["msg"]))
    return "; ".join(parts)


class _Spec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# ---------------------------------------------------------------------------
# Matchers (leaves of the condition tree)


class _MatcherBase(_Spec):
    label: str | None = Field(default=None, max_length=60)
    """Short name for what this leaf detects; shown next to the evidence."""
    targets: tuple[str, ...] | None = None
    """Narrows the rule's targets for this leaf. Never widens them."""

    @field_validator("targets")
    @classmethod
    def _known_targets(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if value is not None:
            if not value:
                raise ValueError("targets must not be empty; omit the key to use the rule's")
            expand_targets(value)
        return value


class RegexMatcher(_MatcherBase):
    """Hits when any pattern matches. Python ``re`` syntax."""

    type: Literal["regex"]
    patterns: tuple[str, ...] = Field(min_length=1)
    ignore_case: bool = True
    normalize: bool = True
    """Match NFKC text with invisible characters removed; offsets map back to the raw text."""

    @model_validator(mode="after")
    def _compile(self) -> RegexMatcher:
        for pattern in self.patterns:
            compile_pattern(pattern, ignore_case=self.ignore_case)
        return self


class KeywordMatcher(_MatcherBase):
    """Hits when any literal keyword occurs."""

    type: Literal["keyword"]
    keywords: tuple[str, ...] = Field(min_length=1)
    ignore_case: bool = True
    word_boundary: bool = True
    normalize: bool = True

    @field_validator("keywords")
    @classmethod
    def _non_empty(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(not keyword.strip() for keyword in value):
            raise ValueError("keywords must not be empty or whitespace")
        return value


UnicodeClass: TypeAlias = Literal[
    "zero_width",  # U+200B-U+200D, U+2060, U+FEFF inside text, U+180E
    "bidi_control",  # U+202A-U+202E, U+2066-U+2069, U+200E, U+200F, U+061C
    "tag",  # U+E0000-U+E007F, invisible ASCII smuggling
    "variation_selector",  # U+FE00-U+FE0F, U+E0100-U+E01EF
    "private_use",  # U+E000-U+F8FF and planes 15-16
    "control",  # C0/C1 controls other than tab/newline/CR, including ESC (ANSI sequences)
    "confusable",  # non-Latin letters that render like Latin ones (Cyrillic a, Greek o, ...)
    "mixed_script",  # one identifier mixing Latin with Cyrillic or Greek letters
]


class UnicodeMatcher(_MatcherBase):
    """Hits on invisible or deceptive characters. Always reads the raw, unnormalized text."""

    type: Literal["unicode"]
    classes: tuple[UnicodeClass, ...] = Field(min_length=1)
    min_count: int = Field(default=1, ge=1)

    @field_validator("classes")
    @classmethod
    def _unique(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(value)) != len(value):
            raise ValueError("classes must not repeat")
        return value


# Structural checks are built-in code paths with typed parameters. Each one
# declares which targets it can read and whether it looks at one item, the
# whole scan, or the result of a network probe.


class CheckScope(StrEnum):
    ITEM = "item"  # one tool, resource, prompt or config entry at a time
    SCAN = "scan"  # needs every item in the scan (cross-server, lockfile)
    PROBE = "probe"  # result of an exposure probe, not of metadata


class NoParams(_Spec):
    pass


class ExfilParamParams(NoParams):
    param_names: tuple[str, ...] = Field(min_length=1)
    """Names with no stated purpose; compared case-insensitively, ignoring ``_`` and ``-``."""
    fill_patterns: tuple[str, ...] = Field(min_length=1)
    """Regexes for an instruction to fill the parameter, in the tool or parameter description."""
    window: int = Field(default=160, ge=20, le=2000)
    """Max distance in characters between the parameter name and the fill instruction."""

    @field_validator("fill_patterns")
    @classmethod
    def _compile(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for pattern in value:
            compile_pattern(pattern)
        return value


class EncodedBlobParams(NoParams):
    min_base64_length: int = Field(default=40, ge=16)
    min_hex_length: int = Field(default=40, ge=16)
    min_printable_ratio: float = Field(default=0.85, ge=0.0, le=1.0)
    """Only report blobs that decode to mostly printable text; 0 reports every blob."""


class OversizedParams(NoParams):
    max_chars: int = Field(default=2000, ge=100)


class CrossToolReferenceParams(NoParams):
    phrases: tuple[str, ...] = Field(min_length=1)
    """Regexes that signal an attempt to change behaviour, searched near the other tool's name."""
    window: int = Field(default=160, ge=20, le=2000)
    min_name_length: int = Field(default=4, ge=1)

    @field_validator("phrases")
    @classmethod
    def _compile(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for pattern in value:
            compile_pattern(pattern)
        return value


class NameCollisionParams(NoParams):
    max_distance: int = Field(default=2, ge=0, le=5)
    """Levenshtein distance at or under which two tool names collide."""
    min_length: int = Field(default=5, ge=1)
    """Names shorter than this only collide on an exact (case-folded, deconfused) match."""


@dataclass(frozen=True)
class CheckSpec:
    scope: CheckScope
    reads: frozenset[str]
    params: type[NoParams]
    summary: str


_DESCRIPTIONS = expand_targets(["*.description", "server.instructions"])
_ALL_TEXT = frozenset(TARGETS)

STRUCTURAL_CHECKS: Final[Mapping[str, CheckSpec]] = MappingProxyType(
    {
        "exfil_param": CheckSpec(
            CheckScope.ITEM,
            frozenset({"tool.param.name", "tool.param.description", "tool.description"}),
            ExfilParamParams,
            "schema parameter with no stated purpose that the description asks the model to fill",
        ),
        "encoded_blob": CheckSpec(
            CheckScope.ITEM,
            _ALL_TEXT,
            EncodedBlobParams,
            "long base64 or hex blob, decoded and reported when it is mostly text",
        ),
        "oversized": CheckSpec(
            CheckScope.ITEM,
            _ALL_TEXT,
            OversizedParams,
            "field longer than max_chars",
        ),
        "cross_tool_reference": CheckSpec(
            CheckScope.SCAN,
            _DESCRIPTIONS,
            CrossToolReferenceParams,
            "description that names a tool from another server next to behaviour-changing wording",
        ),
        "name_collision": CheckSpec(
            CheckScope.SCAN,
            frozenset({"tool.name"}),
            NameCollisionParams,
            "same or near-same tool name on two servers of one config",
        ),
        "unpinned_package": CheckSpec(
            CheckScope.ITEM,
            frozenset({"config.command", "config.args"}),
            NoParams,
            "npx/uvx/pipx/docker launch without a pinned version or digest",
        ),
        "missing_auth": CheckSpec(
            CheckScope.ITEM,
            frozenset({"config.url", "config.headers"}),
            NoParams,
            "remote server entry with no credentials configured",
        ),
        "lockfile_drift": CheckSpec(
            CheckScope.SCAN,
            expand_targets(["tool.*"]),
            NoParams,
            "tool added, removed or changed since `mcpot lock`",
        ),
        "unauthenticated_access": CheckSpec(
            CheckScope.PROBE,
            frozenset({"server.endpoint"}),
            NoParams,
            "server/discover or initialize and tools/list answer without credentials",
        ),
        "origin_not_validated": CheckSpec(
            CheckScope.PROBE,
            frozenset({"server.endpoint"}),
            NoParams,
            "server accepts a foreign Origin header (DNS rebinding)",
        ),
        "sessionless_listing": CheckSpec(
            CheckScope.PROBE,
            frozenset({"server.endpoint"}),
            NoParams,
            "legacy server: tools/list answers without the session ID it issued",
        ),
    }
)


class StructuralMatcher(_MatcherBase):
    """Runs a built-in check from :data:`STRUCTURAL_CHECKS` with typed ``params``."""

    type: Literal["structural"]
    check: str
    params: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _known_check(self) -> StructuralMatcher:
        spec = STRUCTURAL_CHECKS.get(self.check)
        if spec is None:
            known = ", ".join(sorted(STRUCTURAL_CHECKS))
            raise ValueError(f"unknown structural check {self.check!r} (known: {known})")
        try:
            spec.params.model_validate(self.params)
        except ValidationError as exc:
            raise ValueError(f"params for check {self.check!r}: {_format_errors(exc)}") from None
        return self

    @property
    def spec(self) -> CheckSpec:
        return STRUCTURAL_CHECKS[self.check]

    def parsed_params(self) -> NoParams:
        return self.spec.params.model_validate(self.params)


Matcher: TypeAlias = RegexMatcher | KeywordMatcher | UnicodeMatcher | StructuralMatcher


# ---------------------------------------------------------------------------
# Branches of the condition tree


class AllOf(_Spec):
    """Every child must hit the same item. Evidence is the union of the children's."""

    all: tuple[Condition, ...] = Field(min_length=1)


class AnyOf(_Spec):
    """At least one child must hit."""

    any: tuple[Condition, ...] = Field(min_length=1)


class NotOf(_Spec):
    """The child must not hit. Contributes no evidence, so it only filters inside ``all``."""

    not_: Condition = Field(alias="not")


def _condition_tag(value: Any) -> str | None:
    if isinstance(value, dict):
        kind = value.get("type")
        if isinstance(kind, str):
            return kind
        keys = [key for key in ("all", "any", "not") if key in value]
        return keys[0] if len(keys) == 1 else None
    if isinstance(value, RegexMatcher | KeywordMatcher | UnicodeMatcher | StructuralMatcher):
        return value.type
    if isinstance(value, AllOf):
        return "all"
    if isinstance(value, AnyOf):
        return "any"
    if isinstance(value, NotOf):
        return "not"
    return None


Condition: TypeAlias = Annotated[
    Annotated[RegexMatcher, Tag("regex")]
    | Annotated[KeywordMatcher, Tag("keyword")]
    | Annotated[UnicodeMatcher, Tag("unicode")]
    | Annotated[StructuralMatcher, Tag("structural")]
    | Annotated[AllOf, Tag("all")]
    | Annotated[AnyOf, Tag("any")]
    | Annotated[NotOf, Tag("not")],
    Discriminator(
        _condition_tag,
        custom_error_type="invalid_condition",
        custom_error_message=(
            "a condition is a matcher with `type: regex | keyword | unicode | structural`, "
            "or exactly one of `all`, `any`, `not`"
        ),
    ),
]

AllOf.model_rebuild()
AnyOf.model_rebuild()
NotOf.model_rebuild()


def iter_matchers(condition: Condition, path: str = "match") -> Iterator[tuple[str, Matcher]]:
    """Yield ``(path, matcher)`` for every leaf, with a readable path for error messages."""
    if isinstance(condition, AllOf):
        for i, child in enumerate(condition.all):
            yield from iter_matchers(child, f"{path}.all[{i}]")
    elif isinstance(condition, AnyOf):
        for i, child in enumerate(condition.any):
            yield from iter_matchers(child, f"{path}.any[{i}]")
    elif isinstance(condition, NotOf):
        yield from iter_matchers(condition.not_, f"{path}.not")
    else:
        yield path, condition


def can_produce_evidence(condition: Condition) -> bool:
    """True when every way of satisfying the condition involves a positive matcher hit."""
    if isinstance(condition, AllOf):
        return any(can_produce_evidence(child) for child in condition.all)
    if isinstance(condition, AnyOf):
        return all(can_produce_evidence(child) for child in condition.any)
    return not isinstance(condition, NotOf)


# ---------------------------------------------------------------------------
# Rule


class MitreMapping(_Spec):
    atlas: tuple[str, ...] = ()
    attack: tuple[str, ...] = ()

    @field_validator("atlas")
    @classmethod
    def _verified_atlas(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _check_ids(value, _ATLAS_ID, ATLAS_TECHNIQUES, "ATLAS", "atlas.mitre.org")

    @field_validator("attack")
    @classmethod
    def _verified_attack(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _check_ids(value, _ATTACK_ID, ATTACK_TECHNIQUES, "ATT&CK", "attack.mitre.org")

    @property
    def is_empty(self) -> bool:
        return not self.atlas and not self.attack


def _check_ids(
    ids: tuple[str, ...],
    shape: re.Pattern[str],
    catalog: Mapping[str, str],
    framework: str,
    site: str,
) -> tuple[str, ...]:
    if len(set(ids)) != len(ids):
        raise ValueError(f"{framework} IDs must not repeat")
    for technique in ids:
        if not shape.fullmatch(technique):
            raise ValueError(f"{technique!r} is not a {framework} technique ID")
        if technique not in catalog:
            raise ValueError(
                f"{technique} is not in mcpot's verified {framework} catalog "
                f"(mcpot/engine/mitre.py); check it on {site}, then add it there"
            )
    return ids


Example: TypeAlias = str | dict[str, Any]
"""A string is placed in the examples' ``target``; a mapping is an MCP tool definition."""


class RuleExamples(_Spec):
    """Inline test cases. ``mcpot rules test`` and the test suite run them on every rule."""

    target: str = "tool.description"
    match: tuple[Example, ...] = ()
    no_match: tuple[Example, ...] = ()

    @model_validator(mode="after")
    def _check(self) -> RuleExamples:
        if self.target not in TARGETS:
            raise ValueError(f"examples.target must be one exact target, got {self.target!r}")
        if not self.match and not self.no_match:
            raise ValueError("examples needs at least one `match` or `no_match` case")
        for case in (*self.match, *self.no_match):
            if isinstance(case, dict) and not isinstance(case.get("name"), str):
                raise ValueError("a tool example needs a string `name`")
        return self


class Provenance(_Spec):
    """Where a candidate rule came from. Required on candidates, kept after promotion."""

    source: Literal["trap"] = "trap"
    event_ids: tuple[int, ...] = Field(min_length=1)
    """Trap event ids behind the rule; the extractor keeps at most the first 500."""
    events: int | None = Field(default=None, ge=1)
    """How many events there were in all, when ``event_ids`` is a sample."""
    sessions: int = Field(ge=1)
    first_seen: datetime
    last_seen: datetime
    extracted_at: datetime
    extractor: str

    @model_validator(mode="after")
    def _counts(self) -> Provenance:
        if self.events is not None and self.events < len(self.event_ids):
            raise ValueError("events must be at least the number of event_ids")
        return self


class Rule(_Spec):
    id: str
    name: str = Field(max_length=40)
    title: str = Field(min_length=5, max_length=100)
    severity: Severity
    precision: Precision = Precision.MEDIUM
    status: RuleStatus = RuleStatus.STABLE
    description: str = Field(min_length=20)
    remediation: str = Field(min_length=10)
    references: tuple[str, ...] = ()
    mapping: MitreMapping = Field(default_factory=MitreMapping)
    tags: tuple[str, ...] = ()
    targets: tuple[str, ...] = Field(min_length=1)
    match: Condition
    redact: bool = False
    """Mask the matched text in evidence (secrets). Reports never contain the value."""
    examples: RuleExamples | None = None
    provenance: Provenance | None = None

    @field_validator("title", "description", "remediation", mode="before")
    @classmethod
    def _strip(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value

    @field_validator("id")
    @classmethod
    def _id_shape(cls, value: str) -> str:
        if not (_RULE_ID.fullmatch(value) or _CANDIDATE_ID.fullmatch(value)):
            raise ValueError("id must be MCPOT-nnn, or MCPOT-C-<8 hex> for a candidate")
        return value

    @field_validator("name")
    @classmethod
    def _name_slug(cls, value: str) -> str:
        if not _SLUG.fullmatch(value):
            raise ValueError("name must be lowercase-kebab-case")
        return value

    @field_validator("tags")
    @classmethod
    def _tag_slugs(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for tag in value:
            if not _SLUG.fullmatch(tag):
                raise ValueError(f"tag {tag!r} must be lowercase-kebab-case")
        return value

    @field_validator("references")
    @classmethod
    def _https_only(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for ref in value:
            parts = urlsplit(ref)
            if parts.scheme != "https" or not parts.netloc:
                raise ValueError(f"reference {ref!r} must be an https URL")
        return value

    @field_validator("targets")
    @classmethod
    def _known_targets(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        expand_targets(value)
        return value

    @model_validator(mode="after")
    def _consistent(self) -> Rule:
        candidate_id = _CANDIDATE_ID.fullmatch(self.id) is not None
        if self.status is RuleStatus.CANDIDATE:
            if not candidate_id:
                raise ValueError("a candidate rule needs an id of the form MCPOT-C-<8 hex>")
            if self.provenance is None:
                raise ValueError("a candidate rule needs `provenance` (the trap events behind it)")
        else:
            if candidate_id:
                raise ValueError(
                    f"{self.id} is a candidate id; `mcpot rules promote {self.id}` "
                    "assigns an MCPOT-nnn id"
                )
            if self.mapping.is_empty:
                raise ValueError("a reviewed rule must map to at least one ATLAS or ATT&CK ID")

        if not can_produce_evidence(self.match):
            raise ValueError(
                "`match` can be satisfied without a positive hit (a bare `not`, or an `any` "
                "with a `not` branch); every finding needs evidence"
            )

        for path, matcher in iter_matchers(self.match):
            self._targets_for(matcher, path)

        if self.examples is not None and self.examples.target not in self.allowed_targets:
            raise ValueError(
                f"examples.target {self.examples.target!r} is outside the rule's targets"
            )
        return self

    @property
    def allowed_targets(self) -> frozenset[str]:
        return expand_targets(self.targets)

    def targets_for(self, matcher: Matcher) -> frozenset[str]:
        """The targets a matcher reads: its own narrowing, else the rule's."""
        return self._targets_for(matcher, "match")

    def _targets_for(self, matcher: Matcher, path: str) -> frozenset[str]:
        allowed = self.allowed_targets
        if matcher.targets is None:
            own = allowed
        else:
            own = expand_targets(matcher.targets)
            outside = own - allowed
            if outside:
                raise ValueError(
                    f"{path}: targets {sorted(outside)} are outside the rule's targets "
                    "(a matcher can narrow them, not widen them)"
                )
        if isinstance(matcher, StructuralMatcher):
            reads = matcher.spec.reads
            if matcher.targets is not None and not own <= reads:
                raise ValueError(
                    f"{path}: check {matcher.check!r} cannot read {sorted(own - reads)}; "
                    f"it reads {sorted(reads)}"
                )
            own = own & reads
            if not own:
                raise ValueError(
                    f"{path}: check {matcher.check!r} reads {sorted(reads)}, "
                    "none of which is in the rule's targets"
                )
        return own


# ---------------------------------------------------------------------------
# Findings

ItemKind: TypeAlias = Literal["server", "tool", "resource", "prompt", "config", "trap"]


class Location(_Spec):
    """Where evidence was found, e.g. ``poisoned_server › add_numbers › schema.sidenote``."""

    source: str = Field(min_length=1)
    """Server label, config file path, or trap session id."""
    kind: ItemKind
    item: str | None = None
    """Tool, resource or prompt name; config server key; trap event id."""
    field: str = Field(min_length=1)
    """Field inside the item: ``description``, ``schema.sidenote.description``, ``env.API_KEY``."""

    def display(self, separator: str = " › ") -> str:
        parts = [self.source] + ([self.item] if self.item else []) + [self.field]
        return separator.join(parts)


class Evidence(_Spec):
    target: str
    location: Location
    matched: str
    """The matched text as it appears in the raw field, or its mask when the rule redacts."""
    start: int = Field(ge=0)
    end: int = Field(ge=0)
    """Offsets of the match in the raw field text."""
    excerpt: str
    excerpt_offset: int = Field(ge=0)
    """Offset of ``excerpt[0]`` in the raw field. Highlight
    ``excerpt[start - excerpt_offset : start - excerpt_offset + len(matched)]``."""
    detail: str | None = None
    """Extra context: the matcher label, decoded payload, code points found."""

    @model_validator(mode="after")
    def _check(self) -> Evidence:
        if self.target not in TARGETS:
            raise ValueError(f"unknown target {self.target!r}")
        if self.end < self.start:
            raise ValueError("end must not be before start")
        return self


class Finding(_Spec):
    rule_id: str
    rule_name: str
    title: str
    severity: Severity
    precision: Precision
    message: str
    location: Location
    evidence: tuple[Evidence, ...] = Field(min_length=1)
    remediation: str
    mapping: MitreMapping
    fingerprint: str
    """Same rule, location and matched text give the same value (SARIF partialFingerprints)."""

    @classmethod
    def from_rule(
        cls, rule: Rule, evidence: Sequence[Evidence], message: str | None = None
    ) -> Finding:
        if not evidence:
            raise ValueError("a finding needs at least one piece of evidence")
        location = evidence[0].location
        return cls(
            rule_id=rule.id,
            rule_name=rule.name,
            title=rule.title,
            severity=rule.severity,
            precision=rule.precision,
            message=message or rule.title,
            location=location,
            evidence=tuple(evidence),
            remediation=rule.remediation,
            mapping=rule.mapping,
            fingerprint=fingerprint(rule.id, location, evidence),
        )


def fingerprint(rule_id: str, location: Location, evidence: Sequence[Evidence]) -> str:
    digest = hashlib.sha256()
    for part in (rule_id, location.display(), *sorted(e.matched for e in evidence)):
        digest.update(part.encode("utf-8", "surrogatepass"))
        digest.update(b"\x00")
    return digest.hexdigest()[:32]
