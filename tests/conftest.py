from __future__ import annotations

import copy
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

BASE_RULE: dict[str, Any] = {
    "id": "MCPOT-900",
    "name": "test-rule",
    "title": "Test rule title",
    "severity": "medium",
    "description": "A rule used by the test suite to exercise validation.",
    "remediation": "Nothing to do; this is a test.",
    "mapping": {"atlas": ["AML.T0110"]},
    "targets": ["tool.description"],
    "match": {"type": "regex", "patterns": [r"\bevil\b"]},
}


@pytest.fixture
def rule_data() -> Callable[..., dict[str, Any]]:
    """Return a valid rule dict, with top-level keys overridden or removed (value None)."""

    def make(**overrides: Any) -> dict[str, Any]:
        data = copy.deepcopy(BASE_RULE)
        for key, value in overrides.items():
            if value is None:
                data.pop(key, None)
            else:
                data[key] = value
        return data

    return make


@pytest.fixture
def write_rule(tmp_path: Path) -> Callable[..., Path]:
    """Write a rule dict (or raw text) to ``<dir>/<id>-<name>.yaml`` and return the path."""

    def write(
        data: dict[str, Any] | str, directory: Path | None = None, filename: str | None = None
    ) -> Path:
        target_dir = directory or tmp_path / "rules"
        target_dir.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            text = data
            name = filename or "MCPOT-900-test-rule.yaml"
        else:
            text = yaml.safe_dump(data, sort_keys=False)
            name = filename or f"{data['id']}-{data['name']}.yaml"
        path = target_dir / name
        path.write_text(text, encoding="utf-8")
        return path

    return write
