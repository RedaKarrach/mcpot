"""``mcpot rules extract|promote|reject``: the trap -> rule loop.

Candidates hold payloads that trap visitors sent. Everything printed from
them goes through :func:`mcpot.audit.report.visible` and ``rich.text.Text``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer
from rich import box
from rich.table import Table
from rich.text import Text

from mcpot.audit.report import visible
from mcpot.clikit import console, display_path, error, load_rules_or_exit, print_wide
from mcpot.engine import Rule, RuleLoadError, bundled_rules_dir
from mcpot.engine.loader import CANDIDATES_DIR, parse_rule_file
from mcpot.engine.mitre import ATLAS_TECHNIQUES, ATTACK_TECHNIQUES
from mcpot.engine.models import Precision, RuleStatus, Severity
from mcpot.engine.rulefiles import (
    DOCUMENTATION_NETS,
    CandidateError,
    canonical_candidate_id,
    find_candidate,
    load_rejected,
    promote,
    public_addresses,
    reject,
)
from mcpot.trap.commands import DataDirOpt, open_store
from mcpot.trap.extractor import (
    DEFAULT_LIMIT,
    DEFAULT_MIN_SESSIONS,
    SUGGESTED_MAPPING,
    Candidate,
    Source,
    Stats,
    WriteState,
    existing_candidates,
    extract,
    jsonl_events,
    stale_candidates,
    store_events,
    write_candidates,
)

if TYPE_CHECKING:
    from mcpot.trap.store import Store

RulesDirOpt = Annotated[
    Path,
    typer.Option(
        "--rules-dir",
        help="Rules folder: reviewed rules, with candidates in its candidates/ folder.",
        file_okay=False,
    ),
]
_DEFAULT_RULES = Path("rules")
_DEFAULT_DATA = Path("data")
_SOURCE_LABEL: Mapping[Source, str] = {"tool_args": "tool args", "path": "probe path"}


def _reviewed(rules_dir: Path) -> list[Rule]:
    """The bundled rules, and the reviewed rules in ``rules_dir`` when it is another folder.

    A rule in ``rules_dir`` replaces the bundled rule with the same id, so a
    folder that holds a copy of the bundled rules works too.
    """
    bundled = bundled_rules_dir()
    merged = {rule.id: rule for rule in load_rules_or_exit([bundled], False, exit_code=2)}
    if rules_dir.is_dir() and rules_dir.resolve() != bundled.resolve():
        merged.update(
            (rule.id, rule) for rule in load_rules_or_exit([rules_dir], False, exit_code=2)
        )
    return sorted(merged.values(), key=lambda rule: rule.id)


def _warn(message: str | Text) -> None:
    console.print(Text.assemble(("warning ", "bold #FAAD14"), message), soft_wrap=True)


def _suggested_flags(source: Source) -> str:
    atlas, attack = SUGGESTED_MAPPING[source]
    parts = [*(f"--atlas {i}" for i in atlas), *(f"--attack {i}" for i in attack)]
    return " ".join(parts)


def _plural(count: int, noun: str, plural: str | None = None) -> str:
    return f"{count} {noun if count == 1 else plural or noun + 's'}"


# ---------------------------------------------------------------------------
# extract


def rules_extract(
    data_dir: DataDirOpt = _DEFAULT_DATA,
    events: Annotated[
        Path | None,
        typer.Option(
            "--events",
            help="Read a `mcpot trap export` file instead of the trap database.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    rules_dir: RulesDirOpt = _DEFAULT_RULES,
    min_sessions: Annotated[
        int,
        typer.Option("--min-sessions", min=1, help="Skip clusters seen from fewer sessions."),
    ] = DEFAULT_MIN_SESSIONS,
    limit: Annotated[
        int, typer.Option("--limit", min=1, help="Write at most this many, most sessions first.")
    ] = DEFAULT_LIMIT,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show what would be written; write nothing.")
    ] = False,
) -> None:
    """Turn captured payloads into candidate rules in rules/candidates/.

    Candidates are never promoted automatically: review one, then run
    `mcpot rules promote <id>`.
    """
    reviewed = _reviewed(rules_dir)
    rejected, rejected_errors = load_rejected(rules_dir)
    existing = existing_candidates(rules_dir)
    for problem in [*rejected_errors, *existing.errors]:
        _warn(f"{display_path(problem.path)}: {problem.message} (file ignored)")

    stats = Stats()
    store: Store | None = None
    labels: Callable[[Iterable[str]], Mapping[str, str | None]] | None = None
    stream: Iterator[dict[str, Any]]
    if events is not None:
        origin = display_path(events)
        stream = jsonl_events(events, stats)
    else:
        store = open_store(data_dir)
        origin = display_path(data_dir / "trap.db")
        stream = store_events(store)
        labels = store.labels
    try:
        result = extract(
            stream,
            reviewed=reviewed,
            rejected=rejected,
            held=existing.held,
            labels=labels,
            taken_names={rule.name: rule.id for rule in reviewed} | existing.names(),
            min_sessions=min_sessions,
            limit=limit,
            stats=stats,
            now=datetime.now(UTC),
        )
    finally:
        if store is not None:
            store.close()
    written = write_candidates(result.candidates, rules_dir, existing, dry_run=dry_run)
    _print_extraction(origin, stats, written, min_sessions, limit)
    folder = display_path(rules_dir / CANDIDATES_DIR)
    counts = {state: sum(1 for _, s, _ in written if s == state) for state in _STATES}
    summary = ", ".join(f"{counts[state]} {state}" for state in _STATES)
    if dry_run:
        console.print(f"dry run, nothing written: would be {summary} in {folder}")
    elif written:
        console.print(f"{summary} in {folder}")
    for stale in stale_candidates(existing, result.candidates):
        _warn(
            f"{stale.id} was not produced by this run (events purged, or now matched by "
            f"a rule); reject it with `mcpot rules reject {stale.id}` or delete "
            f"{display_path(stale.path)}"
        )
    first = next((c for c, state, _ in written if state != "edited"), None)
    if first is not None and not dry_run:
        console.print(
            f"next: review {first.id}, then "
            f"`mcpot rules promote {first.id} {_suggested_flags(first.source)}`"
        )


_STATES: tuple[WriteState, ...] = ("new", "updated", "unchanged", "edited")


def _print_extraction(
    origin: str,
    stats: Stats,
    written: Sequence[tuple[Candidate, WriteState, Path]],
    min_sessions: int,
    limit: int,
) -> None:
    args = stats.payloads["tool_args"]
    paths = stats.payloads["path"]
    console.print(
        Text(
            f"read {_plural(stats.events, 'event')} from {origin}: "
            f"{_plural(args, 'tool-call argument')}, {_plural(paths, 'probe path')}"
        ),
        soft_wrap=True,
    )
    skipped = []
    covered = sum(stats.covered.values())
    if covered:
        by_rule = ", ".join(f"{rule} {n}" for rule, n in stats.covered.most_common())
        skipped.append(f"{covered} matched by reviewed rules ({by_rule})")
    for count, what in (
        (stats.rejected, "matched by rejected candidates"),
        (stats.held, "matched by edited candidates"),
        (stats.not_payload, "not payload-like"),
        (stats.unprintable, "with control or invisible characters"),
    ):
        if count:
            skipped.append(f"{count} {what}")
    if stats.common_path:
        skipped.append(
            _plural(
                stats.common_path,
                "path browsers or clients request on their own",
                "paths browsers or clients request on their own",
            )
        )
    if stats.malformed:
        skipped.append(_plural(stats.malformed, "malformed event"))
    if skipped:
        console.print(Text("skipped " + ", ".join(skipped)), soft_wrap=True)

    if written:
        table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold")
        for column in ("CANDIDATE", "SOURCE"):
            table.add_column(column, no_wrap=True)
        table.add_column("SESSIONS", justify="right", no_wrap=True)
        table.add_column("EVENTS", justify="right", no_wrap=True)
        table.add_column("FILE", no_wrap=True)
        table.add_column("PATTERN", overflow="fold")
        for candidate, state, _ in written:
            table.add_row(
                Text(candidate.id),
                Text(_SOURCE_LABEL[candidate.source]),
                str(candidate.sessions),
                str(candidate.events),
                Text(state),
                Text(visible(candidate.pattern)),
            )
        print_wide(table, min_width=120)
    else:
        console.print("no candidates")

    notes = []
    if stats.below_min:
        notes.append(
            f"{_plural(stats.below_min, 'cluster')} seen from fewer than "
            f"{_plural(min_sessions, 'session')} (lower --min-sessions to see them)"
        )
    if stats.too_generic:
        notes.append(f"{_plural(stats.too_generic, 'cluster')} too generic to make a rule")
    if stats.failed_check:
        notes.append(f"{_plural(stats.failed_check, 'cluster')} whose pattern missed a member")
    if stats.over_limit:
        notes.append(f"{stats.over_limit} more over --limit {limit}")
    for note in notes:
        console.print(Text(note), soft_wrap=True)


# ---------------------------------------------------------------------------
# promote and reject


def _today() -> date:
    return datetime.now(UTC).date()


def _candidate_source(rules_dir: Path, candidate: str) -> Source | None:
    try:
        rule = parse_rule_file(find_candidate(rules_dir, candidate))
    except (CandidateError, RuleLoadError):
        return None
    if "trap.tool_args" in rule.allowed_targets:
        return "tool_args"
    if "trap.path" in rule.allowed_targets:
        return "path"
    return None


def rules_promote(
    candidate: Annotated[str, typer.Argument(help="Candidate id, e.g. MCPOT-C-1a2b3c4d.")],
    atlas: Annotated[
        list[str] | None,
        typer.Option("--atlas", help="MITRE ATLAS technique ID (repeat for more)."),
    ] = None,
    attack: Annotated[
        list[str] | None,
        typer.Option("--attack", help="MITRE ATT&CK technique ID (repeat for more)."),
    ] = None,
    severity: Annotated[
        Severity | None, typer.Option("--severity", case_sensitive=False, help="Override it.")
    ] = None,
    precision: Annotated[
        Precision | None, typer.Option("--precision", case_sensitive=False, help="Override it.")
    ] = None,
    stable: Annotated[
        bool, typer.Option("--stable", help="Promote as stable instead of experimental.")
    ] = False,
    rules_dir: RulesDirOpt = _DEFAULT_RULES,
) -> None:
    """Move a reviewed candidate to rules/ with the next free MCPOT-nnn id.

    The rule needs at least one ATLAS or ATT&CK ID, in the file or given here.
    Exits 2 when the candidate cannot be promoted, and changes nothing.
    """
    reviewed = _reviewed(rules_dir)
    status = RuleStatus.STABLE if stable else RuleStatus.EXPERIMENTAL
    try:
        done = promote(
            rules_dir,
            candidate,
            reviewed,
            today=_today(),
            atlas=atlas or (),
            attack=attack or (),
            severity=severity,
            precision=precision,
            status=status,
        )
    except CandidateError as exc:
        error(str(exc))
        source = _candidate_source(rules_dir, candidate)
        if source is not None and "no MITRE mapping" in str(exc):
            atlas_ids, attack_ids = SUGGESTED_MAPPING[source]
            names = [ATLAS_TECHNIQUES[i] for i in atlas_ids]
            names += [ATTACK_TECHNIQUES[i] for i in attack_ids]
            console.print(
                f"every {_SOURCE_LABEL[source]} candidate fits {_suggested_flags(source)} "
                f"({'; '.join(names)}); add IDs for what this payload does, listed in "
                "mcpot/engine/mitre.py",
                soft_wrap=True,
            )
        raise typer.Exit(code=2) from None

    rule = done.rule
    mapping = " ".join([*rule.mapping.atlas, *rule.mapping.attack])
    console.print(
        Text.assemble(
            ("promoted ", "bold"),
            f"{done.candidate_id} -> {rule.id}  ",
            display_path(done.path),
            f"  {rule.status.value}, {rule.severity.value}, {mapping}",
        ),
        soft_wrap=True,
    )
    addresses = public_addresses(rule)
    if addresses:
        _warn(
            f"examples contain public addresses ({', '.join(addresses)}); replace them with "
            f"documentation ones ({', '.join(DOCUMENTATION_NETS)}) before you publish the rule"
        )
    if done.path.parent.resolve() == bundled_rules_dir().resolve():
        console.print(
            "next: `mcpot rules test` to run its examples, and `mcpot trap classify --rescan` "
            "to apply it to stored events",
            soft_wrap=True,
        )
    else:
        folder = display_path(done.path.parent)
        console.print(
            f"next: `mcpot rules test {folder}` to run its examples. The audit and the trap "
            f"load the bundled rules unless given --rules, which replaces them: "
            f"`--rules {folder}` loads only that folder",
            soft_wrap=True,
        )


def rules_reject(
    candidate: Annotated[str, typer.Argument(help="Candidate id, e.g. MCPOT-C-1a2b3c4d.")],
    reason: Annotated[str, typer.Option("--reason", help="Kept as a comment in the file.")] = "",
    rules_dir: RulesDirOpt = _DEFAULT_RULES,
) -> None:
    """Move a candidate to rules/candidates/rejected/.

    `mcpot rules extract` skips payloads that a rejected candidate matches, so
    the suggestion does not come back. Move the file back to undo.
    """
    try:
        destination = reject(rules_dir, candidate, today=_today(), reason=reason)
    except CandidateError as exc:
        error(str(exc))
        raise typer.Exit(code=2) from None
    console.print(
        Text.assemble(
            ("rejected ", "bold"),
            canonical_candidate_id(candidate),
            "  ",
            display_path(destination),
        ),
        soft_wrap=True,
    )
