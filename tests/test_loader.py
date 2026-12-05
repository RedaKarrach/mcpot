from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from mcpot.engine.loader import (
    MAX_RULE_FILE_BYTES,
    RuleLoadError,
    bundled_rules_dir,
    load_rules,
    parse_rule_file,
)

RuleData = Callable[..., dict[str, Any]]
WriteRule = Callable[..., Path]

CANDIDATE = {
    "id": "MCPOT-C-0a1b2c3d",
    "name": "captured-payload",
    "status": "candidate",
    "mapping": {},
    "provenance": {
        "event_ids": [4],
        "sessions": 1,
        "first_seen": "2026-12-01T10:00:00Z",
        "last_seen": "2026-12-01T10:00:00Z",
        "extracted_at": "2026-12-02T09:00:00Z",
        "extractor": "mcpot 0.1.0",
    },
}


def _messages(exc: RuleLoadError) -> list[str]:
    return [error.message for error in exc.errors]


def test_bundled_rules_load() -> None:
    ruleset = load_rules()
    assert len(ruleset) >= 1
    assert ruleset.get("MCPOT-001") is not None
    for rule_id, path in ruleset.sources.items():
        assert path.parent == bundled_rules_dir(), rule_id


def test_loads_a_directory(rule_data: RuleData, write_rule: WriteRule) -> None:
    path = write_rule(rule_data())
    ruleset = load_rules([path.parent])
    assert [rule.id for rule in ruleset] == ["MCPOT-900"]
    assert ruleset.sources["MCPOT-900"] == path


def test_duplicate_yaml_key_is_rejected(write_rule: WriteRule) -> None:
    text = "id: MCPOT-900\nseverity: low\nseverity: critical\n"
    path = write_rule(text)
    with pytest.raises(RuleLoadError, match="duplicate key 'severity'"):
        parse_rule_file(path)


def test_yaml_alias_is_rejected(write_rule: WriteRule) -> None:
    text = "id: MCPOT-900\ntargets: &t [tool.description]\nother: *t\n"
    path = write_rule(text)
    with pytest.raises(RuleLoadError, match="aliases"):
        parse_rule_file(path)


def test_unquoted_glob_target_is_reported(write_rule: WriteRule) -> None:
    # `*.description` unquoted is a YAML alias, not a string.
    path = write_rule("id: MCPOT-900\ntargets:\n  - *.description\n")
    hint = re.escape('quote values that start with *, e.g. "*.description"')
    with pytest.raises(RuleLoadError, match=hint):
        parse_rule_file(path)


def test_multiple_documents_are_rejected(write_rule: WriteRule) -> None:
    path = write_rule("id: MCPOT-900\n---\nid: MCPOT-901\n")
    with pytest.raises(RuleLoadError, match="one YAML document, found 2"):
        parse_rule_file(path)


def test_non_mapping_is_rejected(write_rule: WriteRule) -> None:
    path = write_rule("- just\n- a list\n")
    with pytest.raises(RuleLoadError, match="one mapping"):
        parse_rule_file(path)


def test_oversized_file_is_rejected(write_rule: WriteRule) -> None:
    path = write_rule("# " + "x" * MAX_RULE_FILE_BYTES + "\n")
    with pytest.raises(RuleLoadError, match="the limit is"):
        parse_rule_file(path)


def test_file_name_must_match_id_and_name(rule_data: RuleData, write_rule: WriteRule) -> None:
    path = write_rule(rule_data(), filename="MCPOT-900-other.yaml")
    with pytest.raises(RuleLoadError, match=re.escape("must be named MCPOT-900-test-rule.yaml")):
        parse_rule_file(path)


def test_validation_errors_carry_field_paths(rule_data: RuleData, write_rule: WriteRule) -> None:
    path = write_rule(rule_data(severity="urgent"))
    with pytest.raises(RuleLoadError) as info:
        parse_rule_file(path)
    assert any(m.startswith("severity:") for m in _messages(info.value))


def test_errors_from_all_files_are_collected(rule_data: RuleData, write_rule: WriteRule) -> None:
    write_rule(rule_data(id="MCPOT-901", name="first", severity="urgent"))
    path = write_rule(rule_data(id="MCPOT-902", name="second", targets=["nowhere"]))
    with pytest.raises(RuleLoadError) as info:
        load_rules([path.parent])
    assert len(info.value.errors) == 2
    assert {error.path.name for error in info.value.errors} == {
        "MCPOT-901-first.yaml",
        "MCPOT-902-second.yaml",
    }


def test_duplicate_ids_and_names_are_rejected(
    rule_data: RuleData, write_rule: WriteRule, tmp_path: Path
) -> None:
    write_rule(rule_data(), directory=tmp_path / "a")
    write_rule(rule_data(name="other-name"), directory=tmp_path / "b")
    write_rule(rule_data(id="MCPOT-903"), directory=tmp_path / "c")
    with pytest.raises(RuleLoadError) as info:
        load_rules([tmp_path / "a", tmp_path / "b", tmp_path / "c"])
    messages = _messages(info.value)
    assert any("id MCPOT-900 already used" in m for m in messages)
    assert any("name test-rule already used" in m for m in messages)


def test_candidates_load_only_on_request(rule_data: RuleData, write_rule: WriteRule) -> None:
    reviewed = write_rule(rule_data())
    write_rule(rule_data(**CANDIDATE), directory=reviewed.parent / "candidates")
    assert [r.id for r in load_rules([reviewed.parent])] == ["MCPOT-900"]
    with_candidates = load_rules([reviewed.parent], include_candidates=True)
    assert [r.id for r in with_candidates] == ["MCPOT-900", "MCPOT-C-0a1b2c3d"]


def test_candidate_outside_candidates_dir_is_rejected(
    rule_data: RuleData, write_rule: WriteRule
) -> None:
    path = write_rule(rule_data(**CANDIDATE))
    with pytest.raises(RuleLoadError, match="belong in candidates/ until promoted"):
        parse_rule_file(path)


def test_reviewed_rule_inside_candidates_dir_is_rejected(
    rule_data: RuleData, write_rule: WriteRule, tmp_path: Path
) -> None:
    path = write_rule(rule_data(), directory=tmp_path / "rules" / "candidates")
    with pytest.raises(RuleLoadError, match="only status: candidate"):
        parse_rule_file(path)


def test_missing_path_is_reported(tmp_path: Path) -> None:
    with pytest.raises(RuleLoadError, match="no such file or directory"):
        load_rules([tmp_path / "missing"])
