"""Shared pieces of the command-line interface.

Anything printed may contain text from untrusted servers or trap visitors, so
dynamic values go through ``rich.text.Text`` and are never parsed as markup.
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console, RenderableType
from rich.text import Text

from mcpot.engine import RuleLoadError, RuleSet, load_rules

console = Console(highlight=False)
err_console = Console(stderr=True, highlight=False)


def display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def load_rules_or_exit(
    paths: list[Path] | None, include_candidates: bool, *, exit_code: int = 1
) -> RuleSet:
    """Load rules, or print every problem and exit."""
    try:
        return load_rules(paths or None, include_candidates=include_candidates)
    except RuleLoadError as exc:
        print_rule_errors(exc)
        raise typer.Exit(code=exit_code) from None


def print_rule_errors(exc: RuleLoadError) -> None:
    for error in exc.errors:
        err_console.print(
            Text.assemble(
                ("error ", "bold #FF4D4F"),
                (display_path(error.path), "bold"),
                "  ",
                error.message,
            ),
            soft_wrap=True,
        )
    noun = "problem" if len(exc.errors) == 1 else "problems"
    err_console.print(f"{len(exc.errors)} {noun} found")


def print_wide(renderable: RenderableType, min_width: int) -> None:
    """Print without squeezing below ``min_width`` columns.

    On a narrower terminal the lines wrap instead of columns being truncated,
    so no value is cut short.
    """
    if console.width >= min_width:
        console.print(renderable)
        return
    wide = Console(
        width=min_width,
        file=console.file,
        highlight=False,
        force_terminal=console.is_terminal,
        no_color=console.no_color,
    )
    wide.print(renderable, crop=False)


def error(message: str | Text) -> None:
    err_console.print(Text.assemble(("error ", "bold #FF4D4F"), message), soft_wrap=True)


def warn(message: str | Text) -> None:
    err_console.print(Text.assemble(("warning ", "bold #F5C542"), message), soft_wrap=True)
