"""Shared rule engine: rule models, loader, items and matchers."""

from mcpot.engine.checks import ScanContext
from mcpot.engine.items import (
    FieldValue,
    Item,
    config_item,
    prompt_item,
    resource_item,
    server_item,
    text_item,
    tool_item,
    trap_item,
)
from mcpot.engine.loader import RuleError, RuleLoadError, RuleSet, bundled_rules_dir, load_rules
from mcpot.engine.matcher import (
    EngineOptions,
    ExampleResult,
    build_finding,
    evaluate,
    run_examples,
    scan,
)
from mcpot.engine.models import (
    Evidence,
    Finding,
    Location,
    Precision,
    Rule,
    RuleStatus,
    Severity,
)

__all__ = [
    "EngineOptions",
    "Evidence",
    "ExampleResult",
    "FieldValue",
    "Finding",
    "Item",
    "Location",
    "Precision",
    "Rule",
    "RuleError",
    "RuleLoadError",
    "RuleSet",
    "RuleStatus",
    "ScanContext",
    "Severity",
    "build_finding",
    "bundled_rules_dir",
    "config_item",
    "evaluate",
    "load_rules",
    "prompt_item",
    "resource_item",
    "run_examples",
    "scan",
    "server_item",
    "text_item",
    "tool_item",
    "trap_item",
]
