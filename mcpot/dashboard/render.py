"""HTML pieces built in Python: highlighted JSON and YAML, marked matches, the event chart.

Every piece of text that reaches the page goes through :func:`visible` (so
invisible and control characters show as ``<U+200B>``) and then
:func:`markupsafe.escape`. Only the tags written here are markup.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Final
from urllib.parse import urlencode

from markupsafe import Markup, escape

from mcpot.audit.report import visible
from mcpot.dashboard.data import CLASSES, Bucket, TimeRange, local_time

MAX_CODE_CHARS: Final = 200_000


def vis(value: Any, identifier: bool = False) -> str:
    """Text with hidden characters spelled out; the template escapes it."""
    return visible("" if value is None else str(value), identifier=identifier)


def _lines(text: str) -> str:
    """``visible`` per line, keeping line breaks (``visible`` turns them into spaces)."""
    return "\n".join(visible(line) for line in text.split("\n"))


def span(css: str, text: str) -> Markup:
    return Markup('<span class="{}">{}</span>').format(css, text)


# ---------------------------------------------------------------------------
# Marked matches


def marked(text: str, start: int | None, end: int | None, *, radius: int = 120) -> Markup:
    """``text`` with ``text[start:end]`` in a ``<mark>``, cut to ``radius`` characters around it."""
    if start is None or end is None or not 0 <= start <= end <= len(text):
        cut = text[: 2 * radius]
        return Markup("{}{}").format(_lines(cut), "…" if len(text) > len(cut) else "")
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return Markup("{}{}<mark>{}</mark>{}{}").format(
        "…" if left else "",
        _lines(text[left:start]),
        _lines(text[start:end]),
        _lines(text[end:right]),
        "…" if right < len(text) else "",
    )


def excerpt_marked(excerpt: str, offset: int, start: int, matched: str) -> Markup:
    """An audit evidence excerpt with the matched text marked."""
    rel = max(0, min(len(excerpt), start - offset))
    end = min(len(excerpt), rel + len(matched))
    return Markup("{}{}<mark>{}</mark>{}").format(
        "…" if offset > 0 else "",
        _lines(excerpt[:rel]),
        _lines(excerpt[rel:end]),
        _lines(excerpt[end:]),
    )


# ---------------------------------------------------------------------------
# Code


_JSON_TOKEN = re.compile(
    r'(?P<str>"(?:[^"\\]|\\.)*")(?P<colon>\s*:)?'
    r"|(?P<num>-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)"
    r"|(?P<lit>true|false|null)"
    r"|(?P<punct>[{}\[\],])"
    r"|(?P<ws>\s+)"
    r"|(?P<other>.)",
    re.DOTALL,
)


def json_html(text: str) -> Markup:
    """A JSON body pretty-printed and highlighted; other text shown as it is."""
    try:
        pretty = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
    except (ValueError, RecursionError):
        return Markup("{}").format(_lines(text[:MAX_CODE_CHARS]))
    out: list[str] = []
    for m in _JSON_TOKEN.finditer(pretty[:MAX_CODE_CHARS]):
        kind = m.lastgroup
        if m.group("str") is not None:
            css = "k" if m.group("colon") else "s"
            out.append(span(css, visible(m.group("str"))))
            if m.group("colon"):
                out.append(span("p", m.group("colon")))
        elif kind == "num":
            out.append(span("n", m.group()))
        elif kind == "lit":
            out.append(span("l", m.group()))
        elif kind == "punct":
            out.append(span("p", m.group()))
        elif kind == "ws":
            out.append(str(escape(m.group())))
        else:
            out.append(str(escape(visible(m.group()))))
    if len(pretty) > MAX_CODE_CHARS:
        out.append(str(span("c", "\n… cut for display")))
    return Markup("".join(out))  # noqa: S704 - every part escaped above


_YAML_KEY = re.compile(r"^(\s*(?:- )*)([\w.@-]+)(:)(?=\s|$)(.*)$")
_YAML_ITEM = re.compile(r"^(\s*- )(.*)$")


def _yaml_value(value: str) -> Markup:
    stripped = value.strip()
    if not stripped:
        return Markup("{}").format(value)
    if stripped.startswith(("'", '"')):
        return span("s", visible(value))
    if stripped.startswith(("[", "{")):
        return span("p", visible(value))
    if re.fullmatch(r"\s*-?\d+(\.\d+)?", value) or stripped in ("true", "false", "null"):
        return span("n", visible(value))
    if stripped in (">-", ">", "|", "|-"):
        return span("p", visible(value))
    return span("v", visible(value))


def yaml_html(text: str) -> Markup:
    """Rule YAML with comments, keys and values told apart, one ``<span>`` per line."""
    lines: list[str] = []
    for line in text[:MAX_CODE_CHARS].split("\n"):
        if line.lstrip().startswith("#"):
            body: Markup = span("c", visible(line))
        elif m := _YAML_KEY.match(line):
            body = Markup("{}{}{}{}").format(
                visible(m.group(1)), span("k", m.group(2)), span("p", ":"), _yaml_value(m.group(4))
            )
        elif m := _YAML_ITEM.match(line):
            body = Markup("{}{}").format(visible(m.group(1)), _yaml_value(m.group(2)))
        else:
            body = _yaml_value(line) if line.strip() else Markup("")
        lines.append(str(Markup('<span class="line">{}</span>').format(body)))
    return Markup("".join(lines))  # noqa: S704 - every part escaped above; lines are blocks


# ---------------------------------------------------------------------------
# Time


def utc(ts: float | None, seconds: bool = True) -> str:
    if ts is None:
        return "-"
    fmt = "%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M"
    return datetime.fromtimestamp(ts, UTC).strftime(fmt)


def short_time(ts: float | None) -> str:
    """``12-05 15:21:09``: compact, for table cells."""
    if ts is None:
        return "-"
    return datetime.fromtimestamp(ts, UTC).strftime("%m-%d %H:%M:%S")


def ago(ts: float | None, now: float) -> str:
    if ts is None:
        return "never"
    delta = max(0.0, now - ts)
    if delta < 60:
        return f"{int(delta)}s ago"
    if delta < 3600:
        return f"{int(delta // 60)}m ago"
    if delta < 86_400:
        return f"{int(delta // 3600)}h ago"
    return f"{int(delta // 86_400)}d ago"


def duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.2f}s"
    if seconds < 3600:
        return f"{int(seconds // 60)}m {int(seconds % 60):02d}s"
    return f"{int(seconds // 3600)}h {int(seconds % 3600 // 60):02d}m"


def step_text(step: int) -> str:
    """``5-minute bars`` for a chart step in seconds."""
    for size, unit in ((86_400, "day"), (3600, "hour"), (60, "minute")):
        if step >= size and step % size == 0:
            n = step // size
            return f"{n}-{unit} bars" if n > 1 else f"1-{unit} bars"
    return f"{step}-second bars"


def compact(value: Any, limit: int = 600) -> str:
    """A JSON value on one line, cut to ``limit`` characters, for table cells."""
    text = json.dumps(value, ensure_ascii=False, separators=(", ", ": "), default=str)
    return text if len(text) <= limit else text[:limit] + "…"


def range_text(window: TimeRange) -> str:
    if window.key == "custom":
        return f"{utc(window.start, False)} to {utc(window.end, False)} UTC"
    return f"the last {window.key}"


# ---------------------------------------------------------------------------
# Links


def url(path: str, params: Mapping[str, Any] | None = None, **changes: Any) -> str:
    """``path`` with ``params`` updated by ``changes``; empty values are dropped."""
    merged = {**(params or {}), **{k.rstrip("_"): v for k, v in changes.items()}}
    kept = {k: v for k, v in merged.items() if v not in (None, "", False)}
    return path + ("?" + urlencode(kept) if kept else "")


# ---------------------------------------------------------------------------
# Charts: server-side SVG styled by app.css. Hover text rides on data-tip
# attributes (app.js draws the tooltip), with an aria-label for screen readers.

RANGE_LABELS: Final = {
    "15m": "Last 15 minutes",
    "1h": "Last hour",
    "24h": "Last 24 hours",
    "7d": "Last 7 days",
}
FILTER_LABELS: Final = {
    "class": "Class",
    "severity": "Severity",
    "ip": "Source IP",
    "rule": "Rule",
    "technique": "Technique",
    "tools": "Tool calls",
    "canary": "Canary",
    "tokens": "Honeytokens",
    "q": "Text",
}


CLASS_NAMES: Final = {"ai_agent": "AI agent", "mcp_client": "MCP client"}


def class_name(label: str | None) -> str:
    """``AI agent`` for ``ai_agent``; a session the classifier has not seen is ``Pending``."""
    if not label:
        return "Pending"
    return CLASS_NAMES.get(label, label.replace("_", " ").capitalize())


def drop(path: str, params: Mapping[str, Any], *keys: str) -> str:
    """``path`` with ``params`` minus ``keys`` (and the page number)."""
    gone = {*keys, "page", "partial"}
    return url(path, {k: v for k, v in params.items() if k not in gone})


def _nice_ceiling(value: int) -> int:
    if value <= 4:
        return max(1, value)
    power = 10 ** math.floor(math.log10(value))
    for factor in (1, 2, 2.5, 5, 10):
        if value <= factor * power:
            return int(factor * power)
    return int(10 * power)


def _ticks(peak: int) -> list[int]:
    if peak <= 4:
        return list(range(peak + 1))
    parts = 4 if peak % 4 == 0 else 2 if peak % 2 == 0 else 1
    return [peak * i // parts for i in range(parts + 1)]


def _tick_label(ts: float, window: TimeRange) -> str:
    moment = datetime.fromtimestamp(ts, UTC)
    if window.step >= 86_400:
        return moment.strftime("%b %d")
    if window.end - window.start > 86_400:
        return moment.strftime("%b %d %H:%M")
    return moment.strftime("%H:%M")


def _tip(title: str, rows: Sequence[tuple[str, str]]) -> str:
    """``data-tip-title`` and ``data-tip`` attributes; rows are ``label|value`` joined by ``;``."""
    body = ";".join(f"{label}|{value}" for label, value in rows)
    return f' data-tip-title="{escape(title)}" data-tip="{escape(body)}"'


def _column(x: float, y: float, w: float, h: float, radius: float) -> str:
    """A column with rounded top corners and a square base, as an SVG path."""
    r = min(radius, w / 2, h)
    return (
        f"M{x:.1f},{y + h:.1f}V{y + r:.1f}Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f}"
        f"H{x + w - r:.1f}Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f}V{y + h:.1f}Z"
    )


def class_totals(buckets: Sequence[Bucket]) -> dict[str, int]:
    """Events per class over all buckets, in class order, classes with none left out."""
    totals = dict.fromkeys(CLASSES, 0)
    for bucket in buckets:
        for label, n in bucket.counts.items():
            totals[label] = totals.get(label, 0) + n
    return {label: n for label, n in totals.items() if n}


def event_chart(buckets: Sequence[Bucket], window: TimeRange, base: Mapping[str, str]) -> Markup:
    """Stacked columns of events per class. Each column links to its sessions."""
    width, height = 760, 236  # about the rendered size beside the class donut at 1440 px
    left, right, top, bottom = 34, 6, 10, 26
    plot_w, plot_h = width - left - right, height - top - bottom
    peak = _nice_ceiling(max((b.total for b in buckets), default=0))
    count = max(1, len(buckets))
    slot = plot_w / count
    bar = min(24.0, max(2.0, slot * 0.62))
    gap = 2.0 if bar > 4 else 1.0
    parts = [
        f'<svg class="chart" viewBox="0 0 {width} {height}" role="img"'
        ' aria-label="Events per interval, stacked by session class">'
    ]
    for value in _ticks(peak):
        y = top + plot_h * (1 - value / peak)
        css = "baseline" if value == 0 else "gridline"
        parts.append(
            f'<line class="{css}" x1="{left}" x2="{width - right}" y1="{y:.1f}" y2="{y:.1f}"/>'
            f'<text class="axis" x="{left - 8}" y="{y + 4:.1f}" text-anchor="end">{value}</text>'
        )
    every = max(1, math.ceil(count / 7))
    for i, bucket in enumerate(buckets):
        center = left + (i + 0.5) * slot
        if i % every == 0 and center < width - right - 20:
            tick = escape(_tick_label(bucket.start, window))
            parts.append(
                f'<text class="axis" x="{center:.1f}" y="{height - 6}"'
                f' text-anchor="middle">{tick}</text>'
            )
        if not bucket.total:
            continue
        link = url(
            "/sessions",
            {k: v for k, v in base.items() if k not in ("range", "from", "to", "page")},
            range="custom",
            **{"from": local_time(bucket.start), "to": local_time(bucket.end)},
        )
        when = (
            f"{_tick_label(bucket.start, window)} to "
            f"{datetime.fromtimestamp(bucket.end, UTC).strftime('%H:%M')} UTC"
        )
        rows = [(class_name(c), str(bucket.counts[c])) for c in CLASSES if bucket.counts.get(c)]
        rows.append(("Total", f"{bucket.total} events"))
        detail = ", ".join(f"{name} {n}" for name, n in rows[:-1])
        parts.append(
            f'<a class="col" href="{escape(link)}"'
            f' aria-label="{escape(when)}: {bucket.total} events, {escape(detail)}"'
            f"{_tip(when, rows)}>"
            f'<rect class="hit" x="{left + i * slot:.1f}" y="{top}" width="{slot:.1f}"'
            f' height="{plot_h}"/>'
        )
        x = center - bar / 2
        y = top + plot_h
        present = [c for c in CLASSES if bucket.counts.get(c)]
        for label in present:
            h = plot_h * bucket.counts[label] / peak
            y -= h
            if label == present[-1]:
                parts.append(f'<path class="seg c-{label}" d="{_column(x, y, bar, h, 4)}"/>')
            else:
                visible_h = max(h - gap, 0.75)
                parts.append(
                    f'<rect class="seg c-{label}" x="{x:.1f}" y="{y + gap:.1f}"'
                    f' width="{bar:.1f}" height="{visible_h:.1f}"/>'
                )
        parts.append("</a>")
    parts.append("</svg>")
    return Markup("".join(parts))  # noqa: S704 - numbers and escaped text only


def donut(rows: Sequence[Mapping[str, Any]], total: int) -> Markup:
    """Sessions per class as a ring, with the total in the middle."""
    size, radius, stroke = 168, 64, 20
    center = size / 2
    circumference = 2 * math.pi * radius
    shown = [row for row in rows if row["sessions"]]
    label = ", ".join(f"{class_name(row['label'])} {row['sessions']}" for row in shown)
    parts = [
        f'<svg class="donut" viewBox="0 0 {size} {size}" role="img"'
        f' aria-label="Sessions by class: {escape(label)}">'
        f'<circle class="donut-track" cx="{center}" cy="{center}" r="{radius}"'
        f' fill="none" stroke-width="{stroke}"/>'
    ]
    offset = 0.0
    gap = 2.0 if len(shown) > 1 else 0.0
    for row in shown:
        length = circumference * row["sessions"] / max(total, 1)
        share = 100 * row["sessions"] / max(total, 1)
        tip = _tip(class_name(row["label"]), [("Sessions", str(row["sessions"])),
                                              ("Share", f"{share:.0f}%")])  # fmt: skip
        parts.append(
            f'<circle class="seg c-{row["label"]}" cx="{center}" cy="{center}" r="{radius}"'
            f' fill="none" stroke-width="{stroke}"'
            f' stroke-dasharray="{max(length - gap, 0.5):.2f} {circumference:.2f}"'
            f' stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 {center} {center})"'
            f"{tip}/>"
        )
        offset += length
    parts.append(
        f'<text class="donut-value" x="{center}" y="{center + 2}"'
        f' text-anchor="middle">{total}</text>'
        f'<text class="donut-label" x="{center}" y="{center + 20}" text-anchor="middle">'
        f"{'session' if total == 1 else 'sessions'}</text></svg>"
    )
    return Markup("".join(parts))  # noqa: S704 - numbers and escaped text only


def meter(value: float, peak: float) -> Markup:
    """A 6 px bar for a value against the largest in its list (SVG: no inline style)."""
    share = 0.0 if peak <= 0 else max(0.0, min(100.0, 100.0 * value / peak))
    fill = f'<rect class="meter-fill" width="{share:.2f}%" height="6" rx="3"/>' if share else ""
    return Markup(  # noqa: S704 - a number formatted into fixed markup
        '<svg class="meter" width="100%" height="6" aria-hidden="true">'
        f'<rect class="meter-track" width="100%" height="6" rx="3"/>{fill}</svg>'
    )
