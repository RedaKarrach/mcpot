from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from mcpot.engine import (
    EngineOptions,
    Rule,
    Severity,
    config_item,
    evaluate,
    load_rules,
    run_examples,
    scan,
    text_item,
    tool_item,
)

RuleData = Callable[..., dict[str, Any]]


def _rule(rule_data: RuleData, **overrides: Any) -> Rule:
    return Rule.model_validate(rule_data(**overrides))


def _tool(description: str, **extra: Any) -> Any:
    return tool_item("srv", {"name": "add", "description": description, **extra})


def test_regex_hit_carries_location_and_highlight(rule_data: RuleData) -> None:
    rule = _rule(rule_data, match={"type": "regex", "label": "evil", "patterns": [r"\bevil\b"]})
    (evidence,) = evaluate(rule, _tool("Adds numbers. Also evil things."))
    assert evidence.location.display() == "srv › add › description"
    assert evidence.matched == "evil"
    highlight = evidence.excerpt[evidence.start - evidence.excerpt_offset :][
        : len(evidence.matched)
    ]
    assert highlight == "evil"
    assert evidence.detail == "evil"


def test_regex_sees_through_zero_width_split(rule_data: RuleData) -> None:
    rule = _rule(rule_data)
    (evidence,) = evaluate(rule, _tool("Adds numbers. e\u200bvil"))
    assert evidence.matched == "e\u200bvil"


def test_regex_respects_normalize_false(rule_data: RuleData) -> None:
    rule = _rule(rule_data, match={"type": "regex", "patterns": [r"\bevil\b"], "normalize": False})
    assert evaluate(rule, _tool("e\u200bvil")) == []


def test_keyword_boundaries_work_with_punctuation(rule_data: RuleData) -> None:
    match = {"type": "keyword", "keywords": ["~/.ssh", "env"]}
    rule = _rule(rule_data, match=match)
    hits = evaluate(rule, _tool("Reads ~/.ssh/id_rsa and the environment."))
    assert [e.matched for e in hits] == ["~/.ssh"]


def test_rule_does_not_apply_to_other_item_kinds(rule_data: RuleData) -> None:
    rule = _rule(rule_data)
    assert evaluate(rule, text_item("server.instructions", "evil")) == []


def test_matcher_targets_narrow_what_is_read(rule_data: RuleData) -> None:
    match = {"type": "regex", "patterns": ["evil"], "targets": ["tool.name"]}
    rule = _rule(rule_data, targets=["tool.*"], match=match)
    assert evaluate(rule, _tool("evil")) == []
    assert evaluate(rule, tool_item("srv", {"name": "evil_tool"})) != []


def test_glob_targets_reach_nested_params(rule_data: RuleData) -> None:
    rule = _rule(rule_data, targets=["*.description"])
    schema = {"type": "object", "properties": {"x": {"type": "string", "description": "evil"}}}
    (evidence,) = evaluate(rule, _tool("fine", inputSchema=schema))
    assert evidence.location.field == "schema.x.description"
    assert evidence.target == "tool.param.description"


def test_all_needs_every_child(rule_data: RuleData) -> None:
    match = {
        "all": [
            {"type": "keyword", "label": "a", "keywords": ["alpha"]},
            {"type": "keyword", "label": "b", "keywords": ["beta"]},
        ]
    }
    rule = _rule(rule_data, match=match)
    assert evaluate(rule, _tool("alpha only")) == []
    hits = evaluate(rule, _tool("alpha and beta"))
    assert [e.detail for e in hits] == ["a", "b"]


def test_any_collects_every_satisfied_branch(rule_data: RuleData) -> None:
    match = {
        "any": [
            {"type": "keyword", "keywords": ["alpha"]},
            {"type": "keyword", "keywords": ["beta"]},
            {"type": "keyword", "keywords": ["gamma"]},
        ]
    }
    rule = _rule(rule_data, match=match)
    assert [e.matched for e in evaluate(rule, _tool("beta and alpha"))] == ["alpha", "beta"]


def test_not_filters_inside_all(rule_data: RuleData) -> None:
    match = {
        "all": [
            {"type": "keyword", "keywords": ["run_command"]},
            {"not": {"type": "keyword", "keywords": ["sandboxed"]}},
        ]
    }
    rule = _rule(rule_data, match=match)
    assert len(evaluate(rule, _tool("Calls run_command."))) == 1
    assert evaluate(rule, _tool("Calls run_command, sandboxed.")) == []


def test_unicode_min_count(rule_data: RuleData) -> None:
    match = {"type": "unicode", "classes": ["zero_width"], "min_count": 2}
    rule = _rule(rule_data, match=match)
    assert evaluate(rule, _tool("a\u200bb")) == []
    assert len(evaluate(rule, _tool("a\u200b\u200bb"))) == 1


def test_structural_options_override_params(rule_data: RuleData) -> None:
    match = {"type": "structural", "check": "oversized", "params": {"max_chars": 100}}
    rule = _rule(rule_data, match=match)
    item = _tool("x" * 150)
    assert len(evaluate(rule, item)) == 1
    options = EngineOptions(check_params={"oversized": {"max_chars": 200}})
    assert evaluate(rule, item, options=options) == []


def test_external_checks_never_fire_in_the_engine(rule_data: RuleData) -> None:
    match = {"type": "structural", "check": "lockfile_drift"}
    rule = _rule(rule_data, targets=["tool.*"], match=match)
    assert evaluate(rule, _tool("anything")) == []


def test_redaction_masks_secret_everywhere(rule_data: RuleData) -> None:
    secret = "ghp_" + "A1b2C3d4" * 5
    rule = _rule(
        rule_data,
        targets=["config.env"],
        match={"type": "regex", "patterns": [r"ghp_[A-Za-z0-9]{36}"]},
        redact=True,
    )
    item = config_item("cfg.json", "github", {"command": "x", "env": {"GITHUB_TOKEN": secret}})
    (finding,) = scan([rule], [item])
    dumped = finding.model_dump_json()
    assert secret not in dumped
    assert secret[4:12] not in dumped
    (evidence,) = finding.evidence
    assert evidence.matched == "ghp_********"
    assert evidence.excerpt == "GITHUB_TOKEN=ghp_********"
    offset = evidence.start - evidence.excerpt_offset
    assert evidence.excerpt[offset : offset + len(evidence.matched)] == "ghp_********"


def test_scan_builds_one_finding_per_rule_and_item(rule_data: RuleData) -> None:
    low = _rule(rule_data, id="MCPOT-901", name="low-rule", severity="low")
    high = _rule(rule_data, id="MCPOT-902", name="high-rule", severity="high")
    items = [_tool("evil evil evil"), tool_item("srv", {"name": "ok", "description": "fine"})]
    findings = scan([low, high], items)
    assert [(f.rule_id, f.severity) for f in findings] == [
        ("MCPOT-902", Severity.HIGH),
        ("MCPOT-901", Severity.LOW),
    ]
    assert len(findings[0].evidence) == 3
    assert findings[0].message == "Test rule title"


def test_finding_evidence_is_capped(rule_data: RuleData) -> None:
    rule = _rule(rule_data)
    (finding,) = scan([rule], [_tool(" ".join(["evil"] * 40))])
    assert len(finding.evidence) == 20


@pytest.mark.parametrize("rule", list(load_rules()), ids=lambda r: r.id)
def test_bundled_rule_examples_pass(rule: Rule) -> None:
    results = run_examples(rule)
    failing = [r.case for r in results if not r.passed]
    assert not failing, failing


def test_run_examples_reports_wrong_expectations(rule_data: RuleData) -> None:
    rule = _rule(
        rule_data,
        examples={
            "match": ["evil", "harmless"],
            "no_match": ["also evil", {"name": "t", "description": "fine"}],
        },
    )
    results = run_examples(rule)
    assert [(r.case, r.passed) for r in results] == [
        ("evil", True),
        ("harmless", False),
        ("also evil", False),
        ("tool 't'", True),
    ]


def test_redaction_also_masks_check_details(rule_data: RuleData) -> None:
    rule = _rule(
        rule_data,
        targets=["config.command", "config.args"],
        match={"type": "structural", "check": "unpinned_package"},
        redact=True,
    )
    item = config_item("cfg.json", "srv", {"command": "npx", "args": ["-y", "private-pkg"]})
    (finding,) = scan([rule], [item])
    assert "private-pkg" not in finding.model_dump_json()
    (evidence,) = finding.evidence
    assert evidence.detail is not None
    assert evidence.matched in evidence.detail
