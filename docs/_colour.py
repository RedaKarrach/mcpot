"""Run mcpot as a true-colour terminal would show it; docs/build.py runs every command through this.

Captured on a pipe, Rich picks its colours from the console it detects. On
Windows it takes a pipe for a legacy console and drops every colour code, and
elsewhere it falls back to 16 colours. Both patches below only change which
colour codes are written: same program, same arguments, same text.
"""

import sys

import rich.console
from rich.color import ColorSystem

rich.console.detect_legacy_windows = lambda: False
rich.console.Console._detect_color_system = lambda self: (  # type: ignore[method-assign]
    ColorSystem.TRUECOLOR if self.is_terminal else None
)

from mcpot.cli import app  # noqa: E402

sys.argv[0] = "mcpot"
app()
