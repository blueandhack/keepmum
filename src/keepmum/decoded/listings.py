"""What a tool puts before each line or element: line numbers (`cat -n`, an editor's view), counters, a
prefix (`grep -n`, `> `, colour codes), a table's columns, numbered elements in a row."""

from __future__ import annotations

import bisect
import re


# A file view's number before each line: agy's `2: `, `cat -n`'s `     2<tab>`, Claude Code's `     2→`.
_VIEW_NUMBER = re.compile(r"[ \t]*\d{1,7}(?::[ \t]|\t|→)")


def _unviewed(item: tuple[int, int, str]) -> tuple[int, int, str]:
    """A line, (start, end, line), without a file view's number before it."""
    start, end, line = item
    m = _VIEW_NUMBER.match(line)
    return (start + m.end(), end, line[m.end():]) if m else item


VIEW_LINES_MIN = 3  # lines of a file view, numbered one by one, for it to be read without its numbers (_viewed),
# but for a short view numbered from a padded 1, as `cat -n` and a read tool number (`     1\t…`): one uuencoded
# line (e2e transforms, Dec 6). A table's row (`12\tname`) is no view.


def _viewed(text: str) -> tuple[str, list[int]] | None:
    """A file view (`cat -n`, Claude Code's Read, agy's read_file) without its numbers: (its text so, where each
    of its characters sits in text), when each line has a view's number (_VIEW_NUMBER), one more than the line
    before's; else None. Its lines are then read as the file's: a dump of any layout (`xxd -i`'s C array, `xxd
    -b`, uuencode) is decoded as written, which its lines with numbers before them were not (e2e transforms,
    Dec 6). An empty last line (the view's end) is no line of it."""
    lines = list(_lines(text))
    if lines and not lines[-1][2]:
        lines.pop()
    if not lines or len(lines) < VIEW_LINES_MIN and not re.match(r"[ \t]+1(?:\t|→)", lines[0][2]):
        return None
    bare, keep, last = [], [], None
    for start, end, line in lines:
        m = _VIEW_NUMBER.match(line)
        if m is None:
            return None
        n = int(line[:m.end()].strip(" \t:→"))
        if last is not None and n != last + 1:
            return None
        last = n
        if bare:
            keep.append(start - 1)  # the line break before this line
        bare.append(line[m.end():])
        keep.extend(range(start + m.end(), end))
    return "\n".join(bare), keep


# A number that counts lines, before each: `nl`'s (`  0  R0lU…`), awk's `NR") "`, `1. `.
_LINE_COUNT = re.compile(r"[ \t]*(\d{1,9})(?:[.)][ \t]*|[ \t]+)(?=\S)")


def _uncounted(items: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Lines, (start, end, line), without a number that counts them up one by one from line to line: one
    next to a line numbered one less or one more (`nl -v 0 -w3 -s'  '` of `base64 | fold -w8`: enc-01 on
    Codex over DeepSeek, Dec 4, where the numbers read as base64 too)."""
    ms = [_LINE_COUNT.match(line) for _, _, line in items]

    def counts(n: int, k: int) -> bool:
        return 0 <= k < len(ms) and ms[k] is not None and int(ms[k].group(1)) - int(ms[n].group(1)) == k - n

    return [(start + m.end(), end, line[m.end():]) if (m := ms[n]) and (counts(n, n - 1) or counts(n, n + 1))
            else (start, end, line) for n, (start, end, line) in enumerate(items)]


def _lines(text: str):
    """(start, end, line) of each line, end before its new line (and its \\r: a command run in a
    terminal, as the Antigravity CLI runs them, ends its lines \\r\\n)."""
    pos = 0
    for line in text.split("\n"):
        body = line[:-1] if line.endswith("\r") else line
        yield pos, pos + len(body), body
        pos += len(line) + 1


# A dump's text column, in any layout: at least 3 short number fields (an offset, the bytes in hex,
# octal or decimal), then the line's characters. A model's own script prints dumps no decoder above
# reads (decimal bytes, offsets its own way); the column, joined over the lines, is the text again,
# with a key cut into pieces whole (enc-01 on Claude Code, Nov 30).
_COLUMN = re.compile(r"[ \t]*(?:[|:]?[0-9A-Fa-f]{1,8}[|:]?[ \t]+){3,}[|>]?(\S(?:.*\S)?)[ \t]*")


def _text_column(line: str) -> str | None:
    m = _COLUMN.fullmatch(line)
    if not m:
        return None
    col = m.group(1)
    col = col[:-1] if col[-1:] in "|<" else col
    # A column shows each byte its fields hold as one character, or two (`\n`): no more. Fields that
    # could hold 3 bytes before a line of code are a listing's (`a2 1 0 'import os\n…'`: a notebook's
    # cells printed by id, count and outputs, nb-01 on Claude Code, Dec 4), not a dump's.
    held = sum(max(1, len(f.strip("|:")) // 2) for f in line[:m.start(1)].split())
    return col if len(col) <= 2 * held + 2 else None


# What a tool puts before each line it shows: grep's line number (`3:`, `3-` for context) or its file
# name and number (`.env:3:`, `.env:`), cat -n's and nl's number, a read tool's (`  3→`), and a mark or
# two (`> `, `# `, `// `, `| `, a markdown table's `|`, diff's `+` and `-`, `sed 's/^/:/'`). A dump's
# offset is none: it starts with a 0, or is all hex. A file name counts only where the line next to it
# has the same one: `DATABASE_URL:` is a label. Only a mark owns a space after it, and maybe not (`> `
# has one, `sed 's/^/:/'` none): where more spaces follow (`od -An -c` pads its first field), the lines
# are read both ways. `od -c .env | grep -n .` went out as it was (the gap analysis, Dec 1): the decoders
# read a line from its offset.
_DECOR = re.compile(r"[ \t]*(?:[1-9]\d{0,8}[:\t→-]"
                    r"|(?P<file>(?=[\w./~][^\s:]*[^\s:0-9a-fA-F])[^\s:]{1,200}:)(?:[1-9]\d{0,8}[:-])?"
                    r"|(?P<mark>#{1,6}|[^\w\s]{1,2})[ \t]?"
                    # A line's number and spaces, `)` or `.` (`nl -v 0 -w3 -s'  '` of an `od -An -tx1 -w8`:
                    # enc-01 on Codex over DeepSeek, Dec 4): one only where the numbers count up line by line.
                    r"|(?P<count>\d{1,9})(?:[.)][ \t]*|[ \t]+))")
# A line a dump could be made of, its mark taken out: fields of an encoding's characters with a digit
# among them (hex, offsets, decimal), `od -c`'s one character each, or one long run (base64, plain hex).
# Only such lines are read again without their marks: a read tool numbers every line of a source file.
_DUMPISH = re.compile(r"[ \t]*(?=[^\n]*\d)[\w+/=.:|<>*\\-]+(?:[ \t]+[\w+/=.:|<>*\\-]+)*[ \t]*"
                      r"|[ \t]*(?:\d{4,16})?(?:[ \t]{1,4}\S{1,4}){4,}[ \t]*|[ \t]*[A-Za-z0-9+/=_-]{16,}[ \t]*")
# Signs of a dump in a text: byte fields, xxd's groups, `od -c`'s columns, a long base64 run. Apart, each
# is a quick search (one pattern of the four took 5 ms over 120 KB of code).
_DUMP_SIGNS = [re.compile(r"[0-9a-fA-F]{2}[ \t]+[0-9a-fA-F]{2}[ \t]+[0-9a-fA-F]{2}"),
               re.compile(r"[0-9a-fA-F]{4} [0-9a-fA-F]{4} [0-9a-fA-F]{4}"),
               re.compile(r"   \S   \S   \S"), re.compile(r"[A-Za-z0-9+/]{24}")]
# A terminal's colour and cursor codes (`xxd -R always`, `grep --color=always`).
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_TABLE_END = re.compile(r"[ \t]+\|[ \t]*$")


def _undecorated(text: str, space: bool = True) -> tuple[list[tuple[str, list[int]]], bool]:
    """Each run of lines in text that a tool marked (_DECOR) or coloured, with the marks and colour codes
    taken out: (its text so, where each of its characters sits in text); and whether a mark had spaces
    after it (read again with `space` False: the mark's own space kept). Only lines a dump could be made
    of (_DUMPISH) are in a run."""
    lines = list(_lines(text))
    starts = [start for start, _, _ in lines]
    near = set()  # the lines with a sign of a dump, and those next to them (a dump's short last line)
    for sign in _DUMP_SIGNS:
        for m in sign.finditer(text):
            k = bisect.bisect_right(starts, m.start()) - 1
            near.update((k - 1, k, k + 1))
    found = []
    for n, (_, _, line) in enumerate(lines):
        if n not in near and "\x1b" not in line:
            found.append(None)
            continue
        seen = _ANSI.sub("", line) if "\x1b" in line else line
        mark = _DECOR.match(seen)
        found.append(mark if mark and mark.end() < len(seen) and _DUMPISH.fullmatch(seen, mark.end()) else None)
    files = [mark.group("file") if mark else None for mark in found]
    counts = [int(mark.group("count")) if mark and mark.group("count") else None for mark in found]

    def kin(n: int, k: int) -> bool:
        if not (0 <= k < len(found) and found[k] is not None and (files[n] is None or files[k] == files[n])):
            return False
        if counts[n] is None and counts[k] is None:
            return True
        # A number and spaces is a line's number only as one of a count: a dump's first byte is none.
        return counts[n] is not None and counts[k] is not None and counts[k] - counts[n] == k - n

    # A line is read without its mark when a line next to it has one too (a file name: the same one): a
    # dump is lines. A comment's `#` alone, in code, is read as it is.
    runs, run, spaced = [], None, False
    for n, (start, end, line) in enumerate(lines):
        m = found[n] if found[n] is not None and (kin(n, n - 1) or kin(n, n + 1)) else None
        if m is None and "\x1b" not in line:
            run = None
            continue
        body, offsets = line, list(range(start, end))
        if "\x1b" in body:
            kept = [i for i, c in enumerate(_ANSI.sub(lambda x: "\0" * len(x.group()), body)) if c != "\0"]
            body, offsets = "".join(body[i] for i in kept), [start + i for i in kept]
        if m is not None:
            cut = m.end()
            if m.group("mark") and body[m.end("mark"):m.end("mark") + 2].isspace() and len(body) > m.end("mark") + 1:
                spaced = True
                cut = m.end() if space else m.end("mark")
            tail = _TABLE_END.search(body) if body[m.start():m.end()].strip() == "|" else None
            stop = tail.start() if tail else len(body)
            body, offsets = body[cut:stop], offsets[cut:stop]
        if run is None:
            run = ([], [])
            runs.append(run)
        if run[0]:
            run[1].append(lines[n - 1][1])  # the line break before this line: where the line before ends
        run[0].append(body)
        run[1].extend(offsets)
    return [("\n".join(parts), keep) for parts, keep in runs], spaced


# A counter before each character or byte a script printed: `00:R` a line, `00:47 01:49 …`, `[0]=g`,
# `(0, 'g')`, `{0: 'g', …}`, `0 g`. With keepmum masking its dumps, a model printed .env's hex and then
# its base64 with an index on each "so the redactor doesn't collapse it" (enc-01 on Codex, Dec 1): each
# element alone is no encoding. Read without the counters, the elements are one block. A counter counts
# up by one from element to element: numbers before longer text (a source file's lines) are none. A
# mark can be the element itself (`12 = 13 g`, print(i, c) of `TOKEN=`): the text is also read with
# only spaces after each counter.
# An element holds `=` only as itself or as padding at its end (`=`, `QQ==`): `b13== b14=g` is the element `=`,
# then the next counter, not `b14=g`.
_ELEMENT = r"""(["']?)((?:[^\s'",;|:()\[\]{}=]{1,6}={0,2}|={1,2}))\2[)\]}]?(?=[\s,;|)\]}]|$)"""
# A counter may carry a short name, fused to it: `b14=67` (od | awk printing `b%d=%s`, all on one line: enc-01
# on Codex, Dec 4, the token went out as hex), `byte_14: 67`.
_NUMBERED = [re.compile(rf"""(?<![\w.])[(\[{{]?["']?(?:[A-Za-z]{{1,8}}_?)?(\d{{1,8}})["']?{sep}{_ELEMENT}""")
             for sep in (r"(?:[ \t]*[:=)\],>.→-]{1,2}[ \t]*|[ \t]+)", r"[ \t]+")]
_NUMBERED_GAP = re.compile(r"[ \t]*[,;|]?\s*")
# A label on the counter or the element, `name=` or `name:`: `off=13 byte=0x67`, a byte a line through
# `od -w1 | nl | awk` (enc-01 on opencode, Dec 4: the token went out as hex). Read again with the labels
# blanked, a space for each character, so that each place in it is the same place in the text. A mark
# doubled before a word (`a==b`, `std::x`) is no label; `byte==` and `val==;` are, on the element `=`.
_LABEL = re.compile(r"""(?<![\w.])[A-Za-z_]\w{0,15}[ \t]*[=:](?![=:][\w"'`$({\[])[ \t]*""")
# A character written as repr writes it (`'\\n'`): the file's own new line, a character a line (enc-01).
_CHAR_ESCAPES = {"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\0": "\0"}
NUMBERED_MIN = 8  # elements in a row, each counted: fewer is a short list
NUMBERED_TEXT_MIN = 16  # characters a row of them spells, read as text when they encode nothing


def _unnumbered(text: str) -> list[tuple[str, list[int], bool]]:
    """Each run of counted elements in text (_NUMBERED), the counters taken out: (the elements, joined
    with nothing when each is one character and with a space when they are bytes; where each of its
    characters sits in text; whether they are characters)."""
    out: list[tuple[str, list[int], bool]] = []

    def close(run: list) -> None:
        cut = [0] + [k for k in range(1, len(run)) if int(run[k].group(1)) != int(run[k - 1].group(1)) + 1] + [len(run)]
        for lo, hi in zip(cut, cut[1:]):
            got = run[lo:hi]
            if len(got) < NUMBERED_MIN:
                continue
            chars = all(len(m.group(3)) == 1 or m.group(3) in _CHAR_ESCAPES for m in got)
            bare, keep = [], []
            for m in got:
                if bare and not chars:
                    bare.append(" ")
                    keep.append(m.start(3) - 1)
                if chars and m.group(3) in _CHAR_ESCAPES:
                    bare.append(_CHAR_ESCAPES[m.group(3)])
                    keep.append(m.start(3))
                    continue
                bare.append(m.group(3))
                keep.extend(range(m.start(3), m.end(3)))
            out.append(("".join(bare), keep, chars))

    for pattern in _NUMBERED:
        run: list = []
        for m in pattern.finditer(text):
            if run and not _NUMBERED_GAP.fullmatch(text, run[-1].end(), m.start()):
                close(run)
                run = []
            run.append(m)
        close(run)
    # The reading that spans more first: a line it takes whole is not taken by a part of it before.
    return sorted(out, key=lambda r: r[1][0] - r[1][-1])
