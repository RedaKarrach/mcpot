"""Text helpers for the matchers.

Everything here works on untrusted input: field lengths are capped before any
regex runs, and every match is mapped back to offsets in the raw text so the
evidence shows the bytes the server actually sent.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Final

MAX_FIELD_CHARS: Final = 65_536
"""Regex and keyword matchers only read this many characters of a field."""
MAX_SPANS_PER_FIELD: Final = 50
EXCERPT_RADIUS: Final = 60

# ---------------------------------------------------------------------------
# Code point classes

ZERO_WIDTH: Final = frozenset({0x180E, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})
BIDI_CONTROLS: Final = frozenset(
    {0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}
)


def is_tag(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def is_variation_selector(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def is_invisible(ch: str) -> bool:
    """Format characters (zero-width, bidi, tags, BOM, soft hyphen) and variation selectors."""
    cp = ord(ch)
    return unicodedata.category(ch) == "Cf" or is_variation_selector(cp) or cp in ZERO_WIDTH


# Letters from other scripts that render like Latin ones. Only the common
# look-alikes; NFKC already folds fullwidth and mathematical alphanumerics.
# Listed by Unicode name so the table can be reviewed without trusting a font.
_LOOKALIKES: Final[dict[str, tuple[str, ...]]] = {
    "a": ("CYRILLIC SMALL LETTER A", "GREEK SMALL LETTER ALPHA", "LATIN SMALL LETTER ALPHA"),
    "c": ("CYRILLIC SMALL LETTER ES",),
    "d": ("CYRILLIC SMALL LETTER KOMI DE",),
    "e": ("CYRILLIC SMALL LETTER IE",),
    "g": ("ARMENIAN SMALL LETTER CO", "LATIN SMALL LETTER SCRIPT G"),
    "h": ("CYRILLIC SMALL LETTER SHHA", "ARMENIAN SMALL LETTER HO"),
    "i": (
        "CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I",
        "CYRILLIC SMALL LETTER YI",
        "GREEK SMALL LETTER IOTA",
        "LATIN SMALL LETTER DOTLESS I",
    ),
    "j": ("CYRILLIC SMALL LETTER JE",),
    "k": ("GREEK SMALL LETTER KAPPA",),
    "n": ("ARMENIAN SMALL LETTER VO",),
    "o": ("CYRILLIC SMALL LETTER O", "GREEK SMALL LETTER OMICRON", "ARMENIAN SMALL LETTER OH"),
    "p": ("CYRILLIC SMALL LETTER ER", "GREEK SMALL LETTER RHO"),
    "q": ("CYRILLIC SMALL LETTER QA",),
    "r": ("CYRILLIC SMALL LETTER GHE WITH UPTURN",),
    "s": ("CYRILLIC SMALL LETTER DZE",),
    "u": ("GREEK SMALL LETTER UPSILON", "ARMENIAN SMALL LETTER SEH"),
    "v": ("CYRILLIC SMALL LETTER IZHITSA", "GREEK SMALL LETTER NU"),
    "w": ("CYRILLIC SMALL LETTER WE",),
    "x": ("CYRILLIC SMALL LETTER HA", "GREEK SMALL LETTER CHI"),
    "y": ("CYRILLIC SMALL LETTER U", "GREEK SMALL LETTER GAMMA"),
    "A": ("CYRILLIC CAPITAL LETTER A", "GREEK CAPITAL LETTER ALPHA"),
    "B": ("CYRILLIC CAPITAL LETTER VE", "GREEK CAPITAL LETTER BETA"),
    "C": ("CYRILLIC CAPITAL LETTER ES",),
    "E": ("CYRILLIC CAPITAL LETTER IE", "GREEK CAPITAL LETTER EPSILON"),
    "H": ("CYRILLIC CAPITAL LETTER EN", "GREEK CAPITAL LETTER ETA"),
    "I": ("CYRILLIC CAPITAL LETTER BYELORUSSIAN-UKRAINIAN I", "GREEK CAPITAL LETTER IOTA"),
    "J": ("CYRILLIC CAPITAL LETTER JE",),
    "K": ("CYRILLIC CAPITAL LETTER KA", "GREEK CAPITAL LETTER KAPPA"),
    "M": ("CYRILLIC CAPITAL LETTER EM", "GREEK CAPITAL LETTER MU"),
    "N": ("GREEK CAPITAL LETTER NU",),
    "O": ("CYRILLIC CAPITAL LETTER O", "GREEK CAPITAL LETTER OMICRON"),
    "P": ("CYRILLIC CAPITAL LETTER ER", "GREEK CAPITAL LETTER RHO"),
    "S": ("CYRILLIC CAPITAL LETTER DZE",),
    "T": ("CYRILLIC CAPITAL LETTER TE", "GREEK CAPITAL LETTER TAU"),
    "X": ("CYRILLIC CAPITAL LETTER HA", "GREEK CAPITAL LETTER CHI"),
    "Y": ("CYRILLIC CAPITAL LETTER U", "GREEK CAPITAL LETTER UPSILON"),
    "Z": ("GREEK CAPITAL LETTER ZETA",),
    "3": ("CYRILLIC CAPITAL LETTER ZE",),
}
CONFUSABLES: Final[dict[str, str]] = {
    unicodedata.lookup(name): latin for latin, names in _LOOKALIKES.items() for name in names
}


def letter_script(ch: str) -> str | None:
    """``latin``, ``cyrillic``, ``greek``, ``armenian`` or ``other`` for a letter, else None."""
    if not ch.isalpha():
        return None
    folded = unicodedata.normalize("NFKC", ch)[:1] or ch
    try:
        words = unicodedata.name(folded).split()
    except ValueError:
        return "other"
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN"):
        if script in words:
            return script.lower()
    return "other"


def skeleton(text: str) -> str:
    """Case-folded text with invisible characters removed and look-alikes mapped to Latin."""
    normalized = unicodedata.normalize("NFKC", text)
    return "".join(CONFUSABLES.get(ch, ch) for ch in normalized if not is_invisible(ch)).casefold()


# ---------------------------------------------------------------------------
# Normalization with offset mapping


@dataclass(frozen=True)
class NormalizedText:
    text: str
    index: tuple[int, ...] | None
    """Raw offset of each character of ``text``; None when ``text`` is the raw text."""

    def raw_span(self, start: int, end: int) -> tuple[int, int]:
        if self.index is None:
            return start, end
        return self.index[start], self.index[end - 1] + 1


def normalize(raw: str) -> NormalizedText:
    """NFKC per character, invisible characters dropped, look-alike letters folded to Latin.

    ASCII is returned as is: no ASCII character is invisible, changed by NFKC
    or a look-alike (``test_ascii_is_a_fixed_point`` checks this). Other text
    is cached, because every matcher leaf normalizes the same fields again.
    """
    if raw.isascii():
        return NormalizedText(raw, None)
    return _normalize(raw)


@lru_cache(maxsize=16)
def _normalize(raw: str) -> NormalizedText:
    chars: list[str] = []
    index: list[int] = []
    for position, ch in enumerate(raw):
        if is_invisible(ch):
            continue
        for out in unicodedata.normalize("NFKC", ch):
            chars.append(CONFUSABLES.get(out, out))
            index.append(position)
    return NormalizedText("".join(chars), tuple(index))


@lru_cache(maxsize=4096)
def compiled(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE if ignore_case else 0)


@lru_cache(maxsize=1024)
def keyword_pattern(
    keywords: tuple[str, ...], ignore_case: bool, word_boundary: bool
) -> re.Pattern[str]:
    alternatives = "|".join(re.escape(k) for k in sorted(keywords, key=len, reverse=True))
    body = f"(?<!\\w)(?:{alternatives})(?!\\w)" if word_boundary else f"(?:{alternatives})"
    return re.compile(body, re.IGNORECASE if ignore_case else 0)


def find_spans(
    raw: str, patterns: Sequence[re.Pattern[str]], *, normalize_text: bool = True
) -> list[tuple[int, int]]:
    """Raw-text spans where any pattern matches. Empty matches are ignored.

    A pattern with a named group ``hit`` reports only that group's span, so a
    rule can match ``API_KEY=value`` but point the evidence at the value.
    """
    capped = raw[:MAX_FIELD_CHARS]
    view = normalize(capped) if normalize_text else NormalizedText(capped, None)
    spans: set[tuple[int, int]] = set()
    for pattern in patterns:
        narrow = "hit" in pattern.groupindex
        for match in pattern.finditer(view.text):
            start, end = match.span("hit") if narrow and match.start("hit") >= 0 else match.span()
            if end == start:
                continue
            spans.add(view.raw_span(start, end))
            if len(spans) >= MAX_SPANS_PER_FIELD:
                return sorted(spans)
    return sorted(spans)


def excerpt_around(raw: str, start: int, end: int, radius: int = EXCERPT_RADIUS) -> tuple[str, int]:
    low = max(0, start - radius)
    high = min(len(raw), end + radius)
    return raw[low:high], low


def mask(secret: str) -> str:
    """Fixed-length mask that keeps at most a 4-character prefix of long values."""
    return (secret[:4] if len(secret) >= 12 else "") + "*" * 8


def describe_code_points(chars: Iterable[str], limit: int = 3) -> str:
    """``U+200B ZERO WIDTH SPACE x3, U+202E RIGHT-TO-LEFT OVERRIDE``."""
    counts: dict[str, int] = {}
    for ch in chars:
        counts[ch] = counts.get(ch, 0) + 1
    parts = []
    for ch, count in list(counts.items())[:limit]:
        name = unicodedata.name(ch, "UNNAMED")
        parts.append(f"U+{ord(ch):04X} {name}" + (f" x{count}" if count > 1 else ""))
    if len(counts) > limit:
        parts.append(f"{len(counts) - limit} more")
    return ", ".join(parts)


def printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for ch in text if ch != "\ufffd" and (ch.isprintable() or ch in "\n\r\t"))
    return good / len(text)


def levenshtein(a: str, b: str, limit: int) -> int:
    """Edit distance, or ``limit + 1`` as soon as it is known to exceed ``limit``."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            current[j] = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb))
        if min(current) > limit:
            return limit + 1
        previous = current
    return previous[-1]
