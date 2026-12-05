"""Findings for checks the engine cannot run itself (lockfile drift, live probes).

Rules still own severity, text and mapping: the audit module supplies the
evidence and builds the finding from every loaded rule that uses the check.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from mcpot.engine import Evidence, Finding, Rule, build_finding
from mcpot.engine.models import StructuralMatcher, iter_matchers


def rules_with_check(rules: Iterable[Rule], check: str) -> list[Rule]:
    return [
        rule
        for rule in rules
        if any(
            isinstance(m, StructuralMatcher) and m.check == check
            for _, m in iter_matchers(rule.match)
        )
    ]


def external_findings(
    rules: Iterable[Rule], check: str, evidence_sets: Sequence[Sequence[Evidence]]
) -> list[Finding]:
    """One finding per evidence set, for each rule that uses ``check``."""
    return [
        build_finding(rule, evidence)
        for rule in rules_with_check(rules, check)
        for evidence in evidence_sets
        if evidence and rule.allowed_targets >= {e.target for e in evidence}
    ]
