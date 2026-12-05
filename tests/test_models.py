from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from mcpot.engine.mitre import ATLAS_TECHNIQUES, ATTACK_TECHNIQUES, atlas_url, attack_url
from mcpot.engine.models import (
    STRUCTURAL_CHECKS,
    TARGETS,
    AllOf,
    Evidence,
    Finding,
    Location,
    RegexMatcher,
    Rule,
    RuleStatus,
    Severity,
    StructuralMatcher,
    expand_targets,
    iter_matchers,
)

RuleData = Callable[..., dict[str, Any]]

PROVENANCE = {
    "event_ids": [17, 18],
    "sessions": 2,
    "first_seen": "2026-12-01T10:00:00Z",
    "last_seen": "2026-12-02T11:00:00Z",
    "extracted_at": "2026-12-03T09:00:00Z",
    "extractor": "mcpot 0.1.0",
}


def test_severity_ranking() -> None:
    assert [s.rank for s in Severity] == [0, 1, 2, 3, 4]
    assert Severity.CRITICAL.at_least(Severity.HIGH)
    assert Severity.HIGH.at_least(Severity.HIGH)
    assert not Severity.MEDIUM.at_least(Severity.HIGH)


def test_minimal_rule_is_valid(rule_data: RuleData) -> None:
    rule = Rule.model_validate(rule_data())
    assert rule.status is RuleStatus.STABLE
    assert rule.allowed_targets == frozenset({"tool.description"})
    assert isinstance(rule.match, RegexMatcher)


def test_folded_text_is_stripped(rule_data: RuleData) -> None:
    rule = Rule.model_validate(rule_data(description="  A rule used by tests, padded.\n"))
    assert rule.description == "A rule used by tests, padded."


def test_unknown_top_level_key_is_rejected(rule_data: RuleData) -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        Rule.model_validate(rule_data(severty="high"))


@pytest.mark.parametrize("bad_id", ["MCPOT-1", "mcpot-001", "MCPOT-0001", "MCPOT-C-XYZ12345"])
def test_rule_id_shape(rule_data: RuleData, bad_id: str) -> None:
    with pytest.raises(ValidationError, match="id must be"):
        Rule.model_validate(rule_data(id=bad_id))


def test_name_must_be_kebab_case(rule_data: RuleData) -> None:
    with pytest.raises(ValidationError, match="kebab-case"):
        Rule.model_validate(rule_data(name="Hidden_Instructions"))


def test_candidate_needs_candidate_id_and_provenance(rule_data: RuleData) -> None:
    with pytest.raises(ValidationError, match="MCPOT-C-<8 hex>"):
        Rule.model_validate(rule_data(status="candidate", provenance=PROVENANCE))
    with pytest.raises(ValidationError, match="needs `provenance`"):
        Rule.model_validate(rule_data(id="MCPOT-C-0a1b2c3d", status="candidate"))
    rule = Rule.model_validate(
        rule_data(id="MCPOT-C-0a1b2c3d", status="candidate", provenance=PROVENANCE, mapping={})
    )
    assert rule.provenance is not None
    assert rule.provenance.event_ids == (17, 18)


def test_reviewed_rule_cannot_keep_candidate_id(rule_data: RuleData) -> None:
    with pytest.raises(ValidationError, match="rules promote MCPOT-C-0a1b2c3d"):
        Rule.model_validate(rule_data(id="MCPOT-C-0a1b2c3d"))


def test_reviewed_rule_needs_a_mitre_mapping(rule_data: RuleData) -> None:
    with pytest.raises(ValidationError, match="at least one ATLAS or ATT&CK"):
        Rule.model_validate(rule_data(mapping={}))


def test_unverified_atlas_id_is_rejected(rule_data: RuleData) -> None:
    with pytest.raises(ValidationError, match="not in mcpot's verified ATLAS catalog"):
        Rule.model_validate(rule_data(mapping={"atlas": ["AML.T0999"]}))


def test_malformed_attack_id_is_rejected(rule_data: RuleData) -> None:
    with pytest.raises(ValidationError, match="not a ATT&CK technique ID"):
        Rule.model_validate(rule_data(mapping={"attack": ["T15521"]}))


def test_references_must_be_https(rule_data: RuleData) -> None:
    with pytest.raises(ValidationError, match="must be an https URL"):
        Rule.model_validate(rule_data(references=["http://example.com/post"]))


def test_target_globs_expand() -> None:
    assert expand_targets(["tool.param.*"]) == {
        "tool.param.name",
        "tool.param.description",
        "tool.param.value",
    }
    descriptions = expand_targets(["*.description"])
    assert "tool.param.description" in descriptions
    assert "prompt.argument.description" in descriptions
    assert "tool.name" not in descriptions


def test_unknown_target_is_rejected(rule_data: RuleData) -> None:
    with pytest.raises(ValidationError, match="matches no known target"):
        Rule.model_validate(rule_data(targets=["tool.descripton"]))


def test_matcher_targets_can_only_narrow(rule_data: RuleData) -> None:
    match = {"type": "regex", "patterns": ["x"], "targets": ["tool.name"]}
    with pytest.raises(ValidationError, match="outside the rule's targets"):
        Rule.model_validate(rule_data(match=match))
    rule = Rule.model_validate(rule_data(targets=["tool.*"], match=match))
    assert isinstance(rule.match, RegexMatcher)
    assert rule.targets_for(rule.match) == {"tool.name"}


@pytest.mark.parametrize(
    ("pattern", "message"),
    [("(unclosed", "invalid regex"), ("a*", "matches the empty string")],
)
def test_bad_regex_is_rejected(rule_data: RuleData, pattern: str, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Rule.model_validate(rule_data(match={"type": "regex", "patterns": [pattern]}))


def test_unknown_condition_shape_is_rejected(rule_data: RuleData) -> None:
    for match in ({"patterns": ["x"]}, {"type": "glob", "patterns": ["x"]}, {"all": [], "any": []}):
        with pytest.raises(ValidationError, match="a condition is a matcher"):
            Rule.model_validate(rule_data(match=match))


def test_nested_conditions_parse(rule_data: RuleData) -> None:
    match = {
        "all": [
            {"type": "keyword", "keywords": ["sidenote"]},
            {
                "any": [
                    {"type": "regex", "patterns": ["read"]},
                    {"type": "unicode", "classes": ["tag"]},
                ]
            },
            {"not": {"type": "keyword", "keywords": ["example only"]}},
        ]
    }
    rule = Rule.model_validate(rule_data(match=match))
    assert isinstance(rule.match, AllOf)
    paths = [path for path, _ in iter_matchers(rule.match)]
    assert paths == [
        "match.all[0]",
        "match.all[1].any[0]",
        "match.all[1].any[1]",
        "match.all[2].not",
    ]


@pytest.mark.parametrize(
    "match",
    [
        {"not": {"type": "regex", "patterns": ["x"]}},
        {
            "any": [
                {"type": "regex", "patterns": ["x"]},
                {"not": {"type": "regex", "patterns": ["y"]}},
            ]
        },
        {"all": [{"not": {"type": "regex", "patterns": ["x"]}}]},
    ],
)
def test_condition_must_produce_evidence(rule_data: RuleData, match: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="without a positive hit"):
        Rule.model_validate(rule_data(match=match))


def test_unknown_structural_check_lists_known_ones(rule_data: RuleData) -> None:
    with pytest.raises(ValidationError, match=r"unknown structural check 'nope'.*exfil_param"):
        Rule.model_validate(rule_data(match={"type": "structural", "check": "nope"}))


def test_structural_params_are_validated(rule_data: RuleData) -> None:
    match = {"type": "structural", "check": "oversized", "params": {"max_char": 10}}
    with pytest.raises(ValidationError, match="params for check 'oversized'"):
        Rule.model_validate(rule_data(match=match))
    match = {"type": "structural", "check": "oversized", "params": {"max_chars": 5000}}
    rule = Rule.model_validate(rule_data(match=match))
    assert isinstance(rule.match, StructuralMatcher)
    assert rule.match.parsed_params().model_dump() == {"max_chars": 5000}


def test_structural_check_reads_only_supported_targets(rule_data: RuleData) -> None:
    explicit = {"type": "structural", "check": "name_collision", "targets": ["tool.description"]}
    with pytest.raises(ValidationError, match="cannot read"):
        Rule.model_validate(rule_data(match=explicit))

    implicit = {"type": "structural", "check": "name_collision"}
    with pytest.raises(ValidationError, match="none of which is in the rule's targets"):
        Rule.model_validate(rule_data(match=implicit))

    rule = Rule.model_validate(rule_data(targets=["tool.*"], match=implicit))
    assert isinstance(rule.match, StructuralMatcher)
    assert rule.targets_for(rule.match) == {"tool.name"}


def test_structural_registry_reads_known_targets() -> None:
    for name, spec in STRUCTURAL_CHECKS.items():
        assert spec.reads, name
        assert spec.reads <= set(TARGETS), name


def test_examples_are_checked(rule_data: RuleData) -> None:
    with pytest.raises(ValidationError, match="outside the rule's targets"):
        Rule.model_validate(rule_data(examples={"target": "tool.name", "match": ["evil"]}))
    with pytest.raises(ValidationError, match="needs a string `name`"):
        Rule.model_validate(rule_data(examples={"match": [{"description": "evil"}]}))
    with pytest.raises(ValidationError, match="at least one"):
        Rule.model_validate(rule_data(examples={}))


def test_mitre_catalog_shapes() -> None:
    assert all(re.fullmatch(r"AML\.T\d{4}(\.\d{3})?", t) for t in ATLAS_TECHNIQUES)
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", t) for t in ATTACK_TECHNIQUES)
    assert all(ATLAS_TECHNIQUES.values()) and all(ATTACK_TECHNIQUES.values())
    assert attack_url("T1552.001") == "https://attack.mitre.org/techniques/T1552/001/"
    assert atlas_url("AML.T0110") == "https://atlas.mitre.org/techniques/AML.T0110"


def _evidence(field: str = "schema.sidenote", matched: str = "sidenote") -> Evidence:
    location = Location(source="poisoned_server", kind="tool", item="add_numbers", field=field)
    return Evidence(
        target="tool.param.name",
        location=location,
        matched=matched,
        start=0,
        end=len(matched),
        excerpt=matched,
        excerpt_offset=0,
    )


def test_location_display() -> None:
    assert _evidence().location.display() == "poisoned_server › add_numbers › schema.sidenote"
    server_level = Location(source="poisoned_server", kind="server", field="instructions")
    assert server_level.display() == "poisoned_server › instructions"


def test_evidence_offsets_and_target_are_checked() -> None:
    location = Location(source="s", kind="tool", item="t", field="description")
    with pytest.raises(ValidationError, match="end must not be before start"):
        Evidence(
            target="tool.description",
            location=location,
            matched="x",
            start=5,
            end=2,
            excerpt="x",
            excerpt_offset=0,
        )
    with pytest.raises(ValidationError, match="unknown target"):
        Evidence(
            target="tool.body",
            location=location,
            matched="x",
            start=0,
            end=1,
            excerpt="x",
            excerpt_offset=0,
        )


def test_finding_from_rule_and_fingerprint(rule_data: RuleData) -> None:
    rule = Rule.model_validate(rule_data())
    first = Finding.from_rule(rule, [_evidence()])
    again = Finding.from_rule(rule, [_evidence()])
    elsewhere = Finding.from_rule(rule, [_evidence(field="schema.notes")])
    assert first.fingerprint == again.fingerprint
    assert first.fingerprint != elsewhere.fingerprint
    assert len(first.fingerprint) == 32
    assert first.message == rule.title
    assert first.severity is Severity.MEDIUM
    with pytest.raises(ValueError, match="at least one piece of evidence"):
        Finding.from_rule(rule, [])
