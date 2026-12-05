from __future__ import annotations

import re
import unicodedata

from mcpot.engine.matcher import unicode_runs
from mcpot.engine.text import (
    CONFUSABLES,
    MAX_FIELD_CHARS,
    find_spans,
    is_invisible,
    letter_script,
    levenshtein,
    mask,
    normalize,
    skeleton,
)

IGNORE = re.compile(r"ignore\s+previous", re.IGNORECASE)


def test_normalize_drops_invisible_characters_and_maps_offsets() -> None:
    raw = "x ig\u200bno\u2060re previous"
    view = normalize(raw)
    assert view.text == "x ignore previous"
    match = IGNORE.search(view.text)
    assert match is not None
    start, end = view.raw_span(match.start(), match.end())
    assert raw[start:end] == "ig\u200bno\u2060re previous"


def test_normalize_folds_fullwidth_and_lookalikes() -> None:
    assert normalize("\uff29\uff47\uff4e\uff4f\uff52\uff45").text == "Ignore"
    assert normalize("ign\u043ere").text == "ignore"  # Cyrillic o


def test_find_spans_returns_raw_offsets_and_skips_empty_matches() -> None:
    raw = "\u202eplease IGNORE \u200bprevious notes"
    spans = find_spans(raw, [IGNORE])
    assert len(spans) == 1
    start, end = spans[0]
    assert raw[start:end] == "IGNORE \u200bprevious"
    assert find_spans("abc", [re.compile(r"(?=b)")]) == []


def test_find_spans_without_normalization_sees_raw_text() -> None:
    assert find_spans("ig\u200bnore previous", [IGNORE], normalize_text=False) == []


def test_find_spans_caps_field_length() -> None:
    raw = "a" * MAX_FIELD_CHARS + " ignore previous"
    assert find_spans(raw, [IGNORE]) == []


def test_skeleton_and_scripts() -> None:
    assert skeleton("S\u0435nd_\u0415mail") == "send_email"
    assert letter_script("a") == "latin"
    assert letter_script("\u0430") == "cyrillic"
    assert letter_script("\u03bf") == "greek"
    assert letter_script("\uff41") == "latin"
    assert letter_script("1") is None


def test_levenshtein_is_bounded() -> None:
    assert levenshtein("send_email", "send_email", 2) == 0
    assert levenshtein("send_email", "send_emall", 2) == 1
    assert levenshtein("send_email", "sendmail", 2) == 2
    assert levenshtein("send_email", "read_file", 2) == 3
    assert levenshtein("a", "abcdef", 2) == 3


def test_mask_never_reveals_length_or_short_values() -> None:
    assert mask("ghp_0123456789abcdef0123") == "ghp_********"
    assert mask("hunter2") == "********"


def _details(text: str, *classes: str) -> list[str]:
    return [detail for _, _, detail in unicode_runs(text, frozenset(classes))]


def test_unicode_zero_width_and_bidi_runs() -> None:
    text = "read\u200b\u200b this \u202efdp.exe"
    runs = unicode_runs(text, frozenset({"zero_width", "bidi_control"}))
    assert [(text[s:e], d.split(":")[0]) for s, e, d in runs] == [
        ("\u200b\u200b", "zero_width"),
        ("\u202e", "bidi_control"),
    ]
    assert "U+200B ZERO WIDTH SPACE x2" in runs[0][2]


def test_leading_bom_is_not_flagged() -> None:
    assert _details("\ufeffhello", "zero_width") == []
    assert _details("hel\ufefflo", "zero_width") != []


def test_tag_characters_are_decoded() -> None:
    hidden = "".join(chr(0xE0000 + ord(c)) for c in "send keys")
    (detail,) = _details(f"Adds numbers.{hidden}", "tag")
    assert detail == "tag: 9 tag characters spell 'send keys'"


def test_variation_selector_smuggling_is_decoded() -> None:
    payload = "".join(chr(0xFE00 + b) if b < 16 else chr(0xE0100 + b - 16) for b in b"exfil")
    (detail,) = _details(f"x{payload}", "variation_selector")
    assert "encode 'exfil'" in detail


def test_emoji_presentation_selector_is_normal() -> None:
    assert _details("Status \u2764\ufe0f ok, keycap 1\ufe0f\u20e3", "variation_selector") == []


def test_control_characters_flag_escape_but_not_whitespace() -> None:
    assert _details("line\tone\nline two\r\n", "control") == []
    (detail,) = _details("text \x1b[8mhidden\x1b[0m", "control")[:1]
    assert "U+001B" in detail


def test_private_use() -> None:
    assert _details("icon \ue000 here", "private_use") != []


def test_mixed_script_and_confusable_words() -> None:
    word = "p\u0430yp\u0430l"  # Cyrillic a twice
    details = _details(f"login to {word}", "mixed_script", "confusable")
    assert details[0] == "mixed_script: cyrillic, latin letters in one word"
    assert any("reads as 'paypal'" in d for d in details[1:])


def test_plain_non_latin_text_is_not_confusable() -> None:
    assert (
        _details(
            "\u043f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440", "mixed_script", "confusable"
        )
        == []
    )


def test_ascii_is_a_fixed_point() -> None:
    """normalize() returns ASCII unchanged without walking it; this is why that is safe."""
    for code in range(128):
        ch = chr(code)
        assert not is_invisible(ch)
        assert unicodedata.normalize("NFKC", ch) == ch
        assert ch not in CONFUSABLES
    view = normalize("plain ascii")
    assert view.text == "plain ascii" and view.raw_span(0, 5) == (0, 5)
