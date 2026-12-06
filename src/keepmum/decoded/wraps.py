"""Text cut into lines: an encoding wrapped at a width (base64's 76), lines squeezed of their spaces, and
text cut at any width (`fold`)."""

from __future__ import annotations

import re

from .listings import _VIEW_NUMBER


# A line of encoded characters and spaces only, for the squeezed pass: hex or base64, any width.
_SQUEEZE_LINE = re.compile(r"[ \t]*[A-Za-z0-9+/=_-]+(?:[ \t]+[A-Za-z0-9+/=_-]+)*[ \t]*")

_RUN_LINE = re.compile(r"[ \t]*[A-Za-z0-9+/=_-]+[ \t]*\r?")
# Widths tools wrap an encoding at by default: base64, base32 and MIME 76, PEM and openssl 64, `xxd -p` 60.
_WRAP_WIDTHS = frozenset({60, 64, 76})


def lines_apart(text: str, start: int, end: int) -> bool:
    """text[start:end] is lines of encoded characters, one run a line, that are no wrap of one encoding: a
    wrap's lines are as wide as each other but the last, no wider, and two lines only at a width a tool wraps
    at. A script's base64 of each value of a .env, a line each, decodes joined too
    (`postgres://…/orderssk_live_…`), and masked as one the model put it all in the first value's place
    (k8s-01 on opencode, Dec 4)."""
    lines = [line.strip() for line in text[start:end].split("\n")]
    if len(lines) < 2 or not all(_RUN_LINE.fullmatch(line) for line in lines):
        return False
    widths = [len(line) for line in lines]
    wide, last = widths[:-1], widths[-1]
    wrap = len(set(wide)) == 1 and last <= wide[0] and (len(widths) >= 3 or wide[0] in _WRAP_WIDTHS)
    return not wrap


def view_lines(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """text[start:end], a block, as the places of its lines' text when a file view numbers them (agy's `2: `),
    or when its lines are encodings apart (lines_apart). Masked whole, the numbers would be part of the value,
    and restored with it; and values apart one placeholder. Else the block whole."""
    lines = text[start:end].split("\n")
    runs = lines_apart(text, start, end)
    out, pos = [], start
    for i, line in enumerate(lines):
        lo, hi = pos, pos + len(line)
        if i and not runs and not (m := _VIEW_NUMBER.match(line)):
            return [(start, end)]
        if i and not runs:
            lo += m.end()
        while lo < hi and text[lo] in " \t":
            lo += 1
        while hi > lo and text[hi - 1] in "\r \t":
            hi -= 1
        if hi > lo:
            out.append((lo, hi))
        pos += len(line) + 1
    return out


def _wraps(items: list, width) -> list[list]:
    """items, consecutive lines of encoded characters, cut where one wrapped encoding ends: a wrap cuts it
    evenly, so only its last line is shorter than its first, and only its last ends padded (`=`); a line
    wider than the first starts another. GNU base64 wrapped a URL's base64 at 76, `ZXJz` on a line of its
    own, and `aW5mbw==` (`info`) after it was read as part of it (k8s-01 on agy, Dec 4)."""
    out: list[list] = []
    for item in items:
        w = width(item)
        if out and out[-1] and w > width(out[-1][0]):
            out.append([])
        if not out:
            out.append([])
        out[-1].append(item)
        if w < width(out[-1][0]) or item[2].rstrip().endswith("="):
            out.append([])
    return [seg for seg in out if seg]


# Text cut at a width (`fold -w 10`, a column of a fixed width): lines of one length, 3 at least, each but
# the last of a line of the text cut where the text runs on, half the cuts at least inside a word or a value.
# A line cut so is read whole again: `fold -w 10 .env` held a token in pieces of 10 (e2e/transforms.py, Dec 5).
FOLD_MIN, FOLD_MAX = 8, 200
_LEADING_NUMBER = re.compile(r"[ \t]*\d{1,9}")


def _aligned(run: list[tuple[int, int, str]], width: int) -> bool:
    """Lines of one width that hold the same 4 characters in the same columns, most of them: records
    (`<sha> commit\trefs/…`), which a text cut never lines up so."""
    full = [line for _, _, line in run if len(line) == width]
    same = 0
    for column in zip(*full):
        same = same + 1 if 5 * max(column.count(c) for c in set(column)) >= 4 * len(full) else 0
        if same >= 4:
            return True
    return False


def _folded(lines: list[tuple[int, int, str]], least: int = 3) -> list[tuple[int, int, str]]:
    from collections import Counter

    out = []
    widths = Counter(len(line) for _, _, line in lines)
    for width, n in widths.items():
        if not (FOLD_MIN <= width <= FOLD_MAX) or n < least:
            continue
        # A run of lines no longer than the width, holding 3 of it at least.
        runs, run = [], []
        for item in [*lines, None]:
            if item is not None and 0 < len(item[2]) <= width:
                run.append(item)
                continue
            if sum(len(line) == width for _, _, line in run) >= least:
                runs.append(run)
            run = []
        for run in runs:
            cuts = [(a, b) for (_, _, a), (_, _, b) in zip(run, run[1:]) if len(a) == width]
            inside = sum(not a[-1].isspace() and not b[0].isspace() for a, b in cuts)
            # Records, a table or a box, not a text cut: lines that start alike (a log's time, a row's `|`).
            starts = Counter(line[:3] for _, _, line in run).most_common(1)[0][1]
            alike = 2 * starts >= len(run) or (len({line[0] for _, _, line in run}) == 1
                                               and len({line[-1] for _, _, line in run}) == 1) or _aligned(run, width)
            # Text's lines are letters and digits mostly; a drawing's are marks (`*=#%@`). A script's lines that
            # count (`00:R`, `off=00 byte=47`) are read as counted (_unnumbered), not cut.
            body = "".join(line for _, _, line in run)
            numbers = [int(m.group()) if (m := _LEADING_NUMBER.match(line)) else None for _, _, line in run]
            counted = sum(a is not None and b == a + 1 for a, b in zip(numbers, numbers[1:]))  # a counter's lines
            if (alike or inside < 2 or 2 * inside < len(cuts) or sum(c.isalnum() for c in body) < 0.6 * len(body)
                    or 2 * counted >= len(run) - 1):
                continue
            group: list = []
            for item in run:
                group.append(item)
                if len(item[2]) < width or item is run[-1]:
                    if len(group) > 1 and len(joined := "".join(line for _, _, line in group)) >= 16:
                        out.append((group[0][0], group[-1][1], joined))
                    group = []
    return out
