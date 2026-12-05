"""Render docs/assets/demo.gif: one trip around mcpot's loop, from real output.

    pip install -e ".[docs]"
    python docs/make_gif.py

Scenes: a scan catching the poisoned fixture server, the trap's visitors
labelled, a payload no rule knows turned into a candidate, the candidate
promoted, and the audit flagging the same command in a client config.
docs/build.py calls ``render`` with the runs it just made, so the GIF and the
site show the same session; run on its own, this script runs them again.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

DOCS = Path(__file__).resolve().parent
sys.path.insert(0, str(DOCS))

from termgif import Scene, build, cut_before  # noqa: E402

WRAP = 120  # columns of the terminal in the GIF; longer lines wrap as they would there

SCENES = [
    # (run, window title, hold frames, cut the output before this line)
    ("scan", "mcpot: check a server before your agent trusts it", 24, None),
    ("classify", "mcpot: who came to the trap", 18, None),
    ("extract", "mcpot: a payload no rule knows becomes a candidate", 22, None),
    ("promote", "mcpot: a person reviews it and makes it a rule", 14, "next:"),
    ("config2", "mcpot: the audit now checks your own setup for it", 28, None),
]


def render(runs: dict[str, Any], out: Path) -> None:
    scenes = []
    for name, title, hold, before in SCENES:
        run = runs[name]
        text = cut_before(run.out, before) if before else run.out
        scenes.append(Scene(title, run.cmd, text, hold=hold))
    build(scenes, out, wrap=WRAP)


if __name__ == "__main__":
    from build import capture

    render(capture(), DOCS / "assets" / "demo.gif")
