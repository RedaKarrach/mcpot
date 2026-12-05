"""Evaluate rules against items.

A rule's ``match`` tree is evaluated against one item at a time. A leaf
returns the evidence it found or ``None``; ``all`` needs every child, ``any``
one child, ``not`` none. Evidence from every satisfied leaf is kept, so a
finding shows all the reasons it fired.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from mcpot.engine.checks import EXTERNAL_CHECKS, ITEM_CHECKS, ScanContext
from mcpot.engine.items import Item, text_item, tool_item
from mcpot.engine.models import (
    AllOf,
    AnyOf,
    Condition,
    Evidence,
    Finding,
    KeywordMatcher,
    Matcher,
    NotOf,
    RegexMatcher,
    Rule,
    StructuralMatcher,
    UnicodeMatcher,
)
from mcpot.engine.text import (
    BIDI_CONTROLS,
    CONFUSABLES,
    MAX_FIELD_CHARS,
    ZERO_WIDTH,
    compiled,
    describe_code_points,
    find_spans,
    is_invisible,
    is_tag,
    is_variation_selector,
    keyword_pattern,
    letter_script,
    mask,
    printable_ratio,
    skeleton,
)

MAX_EVIDENCE_PER_FINDING: Final = 20
_WORD = re.compile(r"\w+")
_SCRIPTS = frozenset({"latin", "cyrillic", "greek", "armenian"})


@dataclass(frozen=True)
class EngineOptions:
    check_params: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    """Per-check param overrides, e.g. ``{"oversized": {"max_chars": 4000}}``."""


# ---------------------------------------------------------------------------
# Leaves


def _search(
    item: Item,
    targets: frozenset[str],
    patterns: Sequence[re.Pattern[str]],
    normalize_text: bool,
    label: str | None,
) -> list[Evidence]:
    out = []
    for fv in item.select(targets):
        for start, end in find_spans(fv.text, patterns, normalize_text=normalize_text):
            out.append(item.evidence(fv, start, end, label))
    return out


def _latin_side(ch: str) -> bool:
    return bool(ch) and (ord(ch) < 0x80 or letter_script(ch) == "latin")


def _char_class(text: str, i: int) -> str | None:
    ch = text[i]
    cp = ord(ch)
    if cp in ZERO_WIDTH:
        if cp == 0xFEFF and i == 0:
            return None  # byte order mark
        if cp in (0x200C, 0x200D):
            # ZWNJ/ZWJ are spelling in Persian, Arabic and Indic text and join
            # emoji sequences. Only flag them next to Latin or ASCII text.
            before = text[i - 1] if i > 0 else ""
            after = text[i + 1] if i + 1 < len(text) else ""
            lone = not (before and is_invisible(before)) and not (after and is_invisible(after))
            if lone and not _latin_side(before) and not _latin_side(after):
                return None
        return "zero_width"
    if cp in BIDI_CONTROLS:
        return "bidi_control"
    if is_tag(cp):
        return "tag"
    if is_variation_selector(cp):
        # VS15/VS16 after an emoji or digit select text/emoji presentation: normal.
        if cp in (0xFE0E, 0xFE0F) and i > 0 and not text[i - 1].isalpha():
            return None
        return "variation_selector"
    category = unicodedata.category(ch)
    if category == "Co":
        return "private_use"
    if category == "Cc" and ch not in "\t\n\r":
        return "control"
    return None


def _run_detail(cls: str, run: str) -> str:
    if cls == "tag":
        hidden = "".join(chr(ord(c) - 0xE0000) for c in run if 0xE0020 <= ord(c) <= 0xE007E)
        if hidden:
            return f"tag: {len(run)} tag characters spell {hidden!r}"
    if cls == "variation_selector" and len(run) >= 4:
        data = bytes(ord(c) - 0xFE00 if ord(c) <= 0xFE0F else ord(c) - 0xE0100 + 16 for c in run)
        hidden = data.decode("utf-8", errors="replace")
        if printable_ratio(hidden) >= 0.8:
            return f"variation_selector: {len(run)} selectors encode {hidden!r}"
    return f"{cls}: {describe_code_points(run)}"


def unicode_runs(text: str, classes: frozenset[str]) -> list[tuple[int, int, str]]:
    """``(start, end, detail)`` for each run of flagged characters or flagged word."""
    text = text[:MAX_FIELD_CHARS]
    runs: list[tuple[int, int, str]] = []
    start, current = 0, None
    for i in range(len(text) + 1):
        cls = _char_class(text, i) if i < len(text) else None
        if cls is not None and cls not in classes:
            cls = None
        if cls != current:
            if current is not None:
                runs.append((start, i, _run_detail(current, text[start:i])))
            start, current = i, cls
    if "mixed_script" in classes or "confusable" in classes:
        for word in _WORD.finditer(text):
            token = word.group()
            scripts = {s for c in token if (s := letter_script(c)) in _SCRIPTS}
            if "mixed_script" in classes and len(scripts) >= 2:
                detail = f"mixed_script: {', '.join(sorted(scripts))} letters in one word"
                runs.append((word.start(), word.end(), detail))
            if "confusable" in classes and "latin" in scripts:
                for offset, ch in enumerate(token):
                    if ch in CONFUSABLES and letter_script(ch) != "latin":
                        at = word.start() + offset
                        detail = (
                            f"confusable: {describe_code_points(ch)} in {token!r}, "
                            f"reads as {skeleton(token)!r}"
                        )
                        runs.append((at, at + 1, detail))
    return runs


def _unicode(matcher: UnicodeMatcher, item: Item, targets: frozenset[str]) -> list[Evidence]:
    classes = frozenset(matcher.classes)
    out = []
    for fv in item.select(targets):
        runs = unicode_runs(fv.text, classes)
        if sum(end - start for start, end, _ in runs) < matcher.min_count:
            continue
        for start, end, detail in runs:
            label = f"{matcher.label}: {detail}" if matcher.label else detail
            out.append(item.evidence(fv, start, end, label))
    return out


def _structural(
    matcher: StructuralMatcher,
    item: Item,
    targets: frozenset[str],
    ctx: ScanContext,
    options: EngineOptions,
) -> list[Evidence]:
    if matcher.check in EXTERNAL_CHECKS:
        return []
    raw = {**matcher.params, **options.check_params.get(matcher.check, {})}
    params = matcher.spec.params.model_validate(raw)
    return ITEM_CHECKS[matcher.check](params, item, targets, ctx)


def _leaf(
    rule: Rule, matcher: Matcher, item: Item, ctx: ScanContext, options: EngineOptions
) -> list[Evidence] | None:
    targets = rule.targets_for(matcher)
    if isinstance(matcher, RegexMatcher):
        patterns = [compiled(p, matcher.ignore_case) for p in matcher.patterns]
        hits = _search(item, targets, patterns, matcher.normalize, matcher.label)
    elif isinstance(matcher, KeywordMatcher):
        pattern = keyword_pattern(matcher.keywords, matcher.ignore_case, matcher.word_boundary)
        hits = _search(item, targets, [pattern], matcher.normalize, matcher.label)
    elif isinstance(matcher, UnicodeMatcher):
        hits = _unicode(matcher, item, targets)
    else:
        hits = _structural(matcher, item, targets, ctx, options)
    return hits or None


# ---------------------------------------------------------------------------
# Tree


def _eval(
    rule: Rule, condition: Condition, item: Item, ctx: ScanContext, options: EngineOptions
) -> list[Evidence] | None:
    if isinstance(condition, AllOf):
        collected: list[Evidence] = []
        for child in condition.all:
            result = _eval(rule, child, item, ctx, options)
            if result is None:
                return None
            collected.extend(result)
        return collected
    if isinstance(condition, AnyOf):
        found: list[Evidence] | None = None
        for child in condition.any:
            result = _eval(rule, child, item, ctx, options)
            if result is not None:
                found = (found or []) + result
        return found
    if isinstance(condition, NotOf):
        return [] if _eval(rule, condition.not_, item, ctx, options) is None else None
    return _leaf(rule, condition, item, ctx, options)


def applies(rule: Rule, item: Item) -> bool:
    prefix = f"{item.kind}."
    return any(target.startswith(prefix) for target in rule.allowed_targets)


def evaluate(
    rule: Rule,
    item: Item,
    ctx: ScanContext | None = None,
    options: EngineOptions | None = None,
) -> list[Evidence]:
    """Evidence for ``rule`` on ``item``; empty when the rule does not fire."""
    if not applies(rule, item):
        return []
    context = ctx if ctx is not None else ScanContext((item,))
    return _eval(rule, rule.match, item, context, options or EngineOptions()) or []


def _redacted(evidence: Evidence) -> Evidence:
    masked = mask(evidence.matched)
    prefix = evidence.excerpt[: evidence.start - evidence.excerpt_offset][-40:]
    detail = evidence.detail
    if detail and evidence.matched:
        detail = detail.replace(evidence.matched, masked)
    return evidence.model_copy(
        update={
            "matched": masked,
            "excerpt": prefix + masked,
            "excerpt_offset": evidence.start - len(prefix),
            "detail": detail,
        }
    )


def build_finding(rule: Rule, evidence: Sequence[Evidence]) -> Finding:
    unique: dict[tuple[str, int, int], Evidence] = {}
    for item in evidence:
        unique.setdefault((item.location.field, item.start, item.end), item)
    kept = list(unique.values())[:MAX_EVIDENCE_PER_FINDING]
    if rule.redact:
        kept = [_redacted(e) for e in kept]
    first = kept[0].detail
    message = f"{rule.title}: {first}" if first else rule.title
    return Finding.from_rule(rule, kept, message)


def scan(
    rules: Iterable[Rule], items: Sequence[Item], options: EngineOptions | None = None
) -> list[Finding]:
    """Every finding of ``rules`` over ``items``, most severe first."""
    opts = options or EngineOptions()
    ctx = ScanContext(tuple(items))
    findings = []
    for rule in rules:
        for item in items:
            evidence = evaluate(rule, item, ctx, opts)
            if evidence:
                findings.append(build_finding(rule, evidence))
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.location.display()))
    return findings


# ---------------------------------------------------------------------------
# Inline examples


@dataclass(frozen=True)
class ExampleResult:
    rule_id: str
    expect_match: bool
    passed: bool
    case: str


def _case_label(case: str | Mapping[str, Any]) -> str:
    if isinstance(case, str):
        return case if len(case) <= 70 else case[:67] + "..."
    return f"tool {case.get('name')!r}"


def run_examples(rule: Rule) -> list[ExampleResult]:
    """Run a rule's inline ``examples``; each case passes when hit/no-hit is as declared."""
    if rule.examples is None:
        return []
    results = []
    for expect, cases in ((True, rule.examples.match), (False, rule.examples.no_match)):
        for case in cases:
            if isinstance(case, str):
                item = text_item(rule.examples.target, case)
            else:
                item = tool_item("example", case)
            hit = bool(evaluate(rule, item))
            results.append(ExampleResult(rule.id, expect, hit == expect, _case_label(case)))
    return results
