"""Audit output: terminal, JSON and SARIF 2.1.0.

Server names, tool names and excerpts come from the scanned server and are
untrusted. In the terminal they are built as ``rich.text.Text`` (never parsed
as markup), and invisible, control and look-alike characters are shown as
``<U+200B>`` escapes so the reader sees what the rule saw.
"""

from __future__ import annotations

import unicodedata
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from mcpot import __version__
from mcpot.engine import Finding, Rule, Severity
from mcpot.engine.mitre import atlas_url, attack_url
from mcpot.engine.text import CONFUSABLES, is_invisible, is_tag

PROJECT_URL: Final = "https://github.com/RedaKarrach/mcpot"
SARIF_SCHEMA: Final = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
SEVERITY_STYLE: Final[Mapping[Severity, str]] = {
    Severity.CRITICAL: "bold #FF4D4F",
    Severity.HIGH: "bold #FF8A3D",
    Severity.MEDIUM: "#F5C542",
    Severity.LOW: "#4DA3FF",
    Severity.INFO: "#C9D1D9",
}
SEVERITIES: Final = sorted(Severity, key=lambda s: -s.rank)
_SARIF_LEVEL: Final = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SECURITY_SEVERITY: Final = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "2.0",
}
"""GitHub code scanning buckets: 9.0+ critical, 7.0+ high, 4.0+ medium, else low."""
_EXCERPT_CHARS: Final = 160
SEPARATOR: Final = " › "


def joined(source: str, item: str | None, field: str) -> str:
    return SEPARATOR.join([source, *([item] if item else []), field])


def visible(text: str, *, identifier: bool = False) -> str:
    """Escape what a terminal would hide or disguise.

    Invisible, control and private-use characters always; in identifiers (tool
    and server names) also non-Latin letters that look like Latin ones.
    """
    out = []
    tags: list[str] = []
    for ch in text:
        cp = ord(ch)
        if is_tag(cp):  # Unicode tag characters spell hidden ASCII: show it decoded
            tags.append(chr(cp - 0xE0000) if 0xE0020 <= cp <= 0xE007E else "")
            continue
        if tags:
            out.append(f"<hidden tag text: {''.join(tags)!r}>")
            tags = []
        category = unicodedata.category(ch)
        hidden = (
            is_invisible(ch)
            or (category[0] == "C" and ch not in "\n\t")
            or category in ("Zl", "Zp")
        )
        if hidden or (identifier and ch in CONFUSABLES):
            out.append(f"<U+{cp:04X}>")
        elif ch in "\n\t":
            out.append(" ")
        else:
            out.append(ch)
    if tags:
        out.append(f"<hidden tag text: {''.join(tags)!r}>")
    return "".join(out)


def location_text(finding: Finding, line: int | None = None) -> str:
    loc = finding.location
    source = f"{loc.source}:{line}" if line else loc.source
    parts = [visible(source, identifier=True)]
    if loc.item:
        parts.append(visible(loc.item, identifier=True))
    parts.append(visible(loc.field, identifier=True))
    return SEPARATOR.join(parts)


def detail_of(finding: Finding) -> str | None:
    """The finding's message without the rule title it starts with."""
    prefix = f"{finding.title}: "
    if finding.message.startswith(prefix):
        return finding.message[len(prefix) :]
    return None if finding.message == finding.title else finding.message


def _excerpt(finding: Finding) -> Text:
    evidence = finding.evidence[0]
    start = max(0, evidence.start - evidence.excerpt_offset)
    end = min(len(evidence.excerpt), start + len(evidence.matched))
    before, match, after = (
        evidence.excerpt[:start],
        evidence.excerpt[start:end],
        evidence.excerpt[end:],
    )
    room = max(0, _EXCERPT_CHARS - len(match)) // 2
    lead = "..." if evidence.excerpt_offset > 0 or len(before) > room else ""
    before = before[-room:] if room else ""
    if len(after) > room:
        after = after[:room] + "..."
    if len(match) > _EXCERPT_CHARS:
        match = match[:_EXCERPT_CHARS] + "..."
    return Text.assemble(
        lead + visible(before),
        (visible(match, identifier=True), "bold underline"),
        visible(after),
        style="dim",
    )


def severity_tag(severity: Severity) -> Text:
    return Text(f"[{severity.value.upper()}]", style=SEVERITY_STYLE[severity])


def count_line(findings: Sequence[Finding]) -> str:
    if not findings:
        return "no findings"
    counts = Counter(f.severity for f in findings)
    parts = [f"{counts[s]} {s.value}" for s in SEVERITIES if counts[s]]
    noun = "finding" if len(findings) == 1 else "findings"
    return f"{len(findings)} {noun} ({', '.join(parts)})"


def print_findings(
    console: Console,
    findings: Sequence[Finding],
    *,
    lines: Mapping[str, int] | None = None,
    verbose: bool = False,
) -> None:
    """One block per finding, grouped by severity, then a count table."""
    lines = lines or {}
    current: Severity | None = None
    for finding in findings:
        if current is not None and finding.severity != current:
            console.print()
        current = finding.severity
        console.print(
            Text.assemble(
                severity_tag(finding.severity),
                " ",
                (finding.rule_id, "bold"),
                " ",
                finding.rule_name,
                " ",
                location_text(finding, lines.get(finding.fingerprint)),
            ),
            soft_wrap=True,
        )
        if detail := detail_of(finding):
            console.print(Text.assemble("    ", visible(detail)), soft_wrap=True)
        console.print(Text.assemble("    ", _excerpt(finding)), soft_wrap=True)
        if verbose:
            console.print(
                Text.assemble("    fix: ", finding.remediation, style="dim"), soft_wrap=True
            )
            ids = [*finding.mapping.atlas, *finding.mapping.attack]
            if ids:
                console.print(Text("    maps to: " + " ".join(ids), style="dim"), soft_wrap=True)
    if findings:
        console.print()
        table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold")
        table.add_column("SEVERITY")
        table.add_column("COUNT", justify="right")
        counts = Counter(f.severity for f in findings)
        for severity in SEVERITIES:
            if counts[severity]:
                table.add_row(
                    Text(severity.value.upper(), style=SEVERITY_STYLE[severity]),
                    str(counts[severity]),
                )
        console.print(table)


# ---------------------------------------------------------------------------
# Machine-readable output


@dataclass
class Report:
    """What one audit command produced, for the JSON and SARIF writers."""

    command: str
    findings: list[Finding]
    rules: list[Rule]
    fail_on: Severity | None
    scanned: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    lines: dict[str, int] = field(default_factory=dict)
    """Line numbers for findings in files, by fingerprint."""
    files: dict[str, Path] = field(default_factory=dict)
    """Finding source label to the file it came from, for SARIF locations."""

    @property
    def failing(self) -> list[Finding]:
        threshold = self.fail_on
        if threshold is None:
            return []
        return [f for f in self.findings if f.severity.at_least(threshold)]


def to_json(report: Report) -> dict[str, Any]:
    findings = []
    for finding in report.findings:
        data = finding.model_dump(mode="json")
        if line := report.lines.get(finding.fingerprint):
            data["line"] = line
        findings.append(data)
    counts = Counter(f.severity for f in report.findings)
    return {
        "tool": {"name": "mcpot", "version": __version__},
        "command": report.command,
        "scanned": report.scanned,
        "errors": report.errors,
        "notes": report.notes,
        "findings": findings,
        "summary": {
            "total": len(report.findings),
            "by_severity": {s.value: counts[s] for s in SEVERITIES},
            "fail_on": report.fail_on.value if report.fail_on else "none",
            "failed": bool(report.failing),
        },
    }


def _sarif_rule(rule: Rule) -> dict[str, Any]:
    refs = [*rule.references]
    mitre = [atlas_url(t) for t in rule.mapping.atlas] + [
        attack_url(t) for t in rule.mapping.attack
    ]
    markdown = rule.remediation
    if refs or mitre:
        markdown += "\n\n" + "\n".join(f"- {url}" for url in [*refs, *mitre])
    properties: dict[str, Any] = {
        "tags": ["security", *rule.tags, *rule.mapping.atlas, *rule.mapping.attack],
        "precision": rule.precision.value,
    }
    if rule.severity in _SECURITY_SEVERITY:
        properties["security-severity"] = _SECURITY_SEVERITY[rule.severity]
    out: dict[str, Any] = {
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "help": {"text": rule.remediation, "markdown": markdown},
        "defaultConfiguration": {"level": _SARIF_LEVEL[rule.severity]},
        "properties": properties,
    }
    if refs:
        out["helpUri"] = refs[0]
    return out


def _artifact(path: Path, cwd: Path) -> dict[str, Any]:
    resolved = path.expanduser().resolve()
    try:
        return {"uri": resolved.relative_to(cwd.resolve()).as_posix(), "uriBaseId": "%SRCROOT%"}
    except ValueError:
        return {"uri": resolved.as_uri()}


def _sarif_result(
    finding: Finding, index: Mapping[str, int], report: Report, cwd: Path
) -> dict[str, Any]:
    loc = finding.location
    where = joined(loc.source, loc.item, loc.field)
    location: dict[str, Any] = {
        "logicalLocations": [
            {"fullyQualifiedName": where, "name": loc.item or loc.field, "kind": loc.kind}
        ]
    }
    source_file = report.files.get(loc.source)
    if source_file is not None:
        physical: dict[str, Any] = {"artifactLocation": _artifact(source_file, cwd)}
        if line := report.lines.get(finding.fingerprint):
            physical["region"] = {"startLine": line}
        location["physicalLocation"] = physical
    evidence = [
        {
            "location": joined(e.location.source, e.location.item, e.location.field),
            "matched": e.matched,
            "detail": e.detail,
        }
        for e in finding.evidence
    ]
    return {
        "ruleId": finding.rule_id,
        "ruleIndex": index[finding.rule_id],
        "level": _SARIF_LEVEL[finding.severity],
        "message": {"text": f"{finding.message} ({where})"},
        "locations": [location],
        "partialFingerprints": {"mcpotFingerprint/v1": finding.fingerprint},
        "properties": {"severity": finding.severity.value, "evidence": evidence},
    }


def to_sarif(report: Report, cwd: Path | None = None) -> dict[str, Any]:
    """A SARIF 2.1.0 log GitHub code scanning accepts.

    Every loaded rule is listed, so a rule with no results still shows as
    checked. Findings from files (client configs) get a file location;
    findings about live servers only have a logical location.
    """
    cwd = cwd or Path.cwd()
    rules = sorted({r.id: r for r in report.rules}.values(), key=lambda r: r.id)
    index = {rule.id: i for i, rule in enumerate(rules)}
    for finding in report.findings:  # a finding from a rule outside the list (defensive)
        if finding.rule_id not in index:
            raise ValueError(f"finding for unknown rule {finding.rule_id}")
    notifications = [
        {"level": "error", "message": {"text": f"{e['target']}: {e['message']}"}}
        for e in report.errors
    ]
    invocation: dict[str, Any] = {"executionSuccessful": not report.errors}
    if notifications:
        invocation["toolExecutionNotifications"] = notifications
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcpot",
                        "version": __version__,
                        "informationUri": PROJECT_URL,
                        "rules": [_sarif_rule(rule) for rule in rules],
                    }
                },
                "automationDetails": {"id": f"mcpot/{report.command.replace(' ', '-')}/"},
                "invocations": [invocation],
                "originalUriBaseIds": {"%SRCROOT%": {"uri": cwd.resolve().as_uri() + "/"}},
                "results": [_sarif_result(f, index, report, cwd) for f in report.findings],
            }
        ],
    }
