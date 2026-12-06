"""Secrets a command printed encoded: a hex dump, plain hex, `od -c`, base64.

keepmum finds a secret by its format, or by its text when it was masked before. A command that
prints a file encoded shows neither: `xxd .env` writes the token as hex, and its text column cuts
it into 16-character pieces, one per line (a live pi run on DeepSeek sent them out that way). So
encoded blocks are decoded, and the decoded text is scanned: if it holds a secret or a value
masked before, the whole block is masked, as one value.

What counts as a block, and what is decoded:

- a hex dump: lines that start with an offset, then hex bytes (`xxd`, `hexdump -C`, `od -t x1`),
  their text column included; consecutive lines are one block
- `od -c`: an offset, then one character (or escape) per 4-column field
- plain hex (`xxd -p`): a run of 32 or more hex digits, across consecutive lines
- base64: a run of 20 or more base64 characters, across consecutive lines (`base64` wraps)
- bytes as decimal numbers: 8 or more, with commas or spaces between (`list(data)`)
- hex bytes in other text: 8 or more two-digit hex bytes with spaces between them, or `0x` bytes
  in a list, after a label or across lines (`print("bytes:", " ".join(f"{x:02x}" ...))`, which a
  live run's model wrote for itself, and opencode's `HEX: 47 49 54 ...` both sent a token out so)
- a dump's text column in any other layout (decimal bytes, a model's own offsets): the characters
  each line ends with, joined over the lines
- any of these folded or spaced however: lines of nothing but hex or base64 characters and spaces,
  read as one with every space and line break taken out. A live opencode run (Nov 17, 2026) printed
  .env as `base64 | fold -w8` and as `od -An -tx1 | fold -w24`, which splits a byte over two lines
  (`… 54  4` / `8  55 …`); both went out before this was read
- any of these with what a tool put before each line (`grep -n`, `grep -H`, `cat -n`, `> `, colour
  codes): the lines are read again without it (_undecorated)
- characters or bytes with a counter on each (`00:R` a line, `00:47 01:49 …`, `(0, 'g')`): read without
  the counters as one block, or as the text they spell (_unnumbered)
- bytes as prefixed numbers in a list (`['0x47', '0x9', …]`, `bin()`, `'\\x47'`); a text column that
  reads as hex itself (`xxd -c 2`) is no bytes; bytes of UTF-16 text (PowerShell, Notepad) are text

Escapes inline are not blocks: `view()` decodes them in place, for every detector to read (`cat -A`
shows 张伟 as `M-eM-<M- M-dM-<M-^_`, json.dumps as `\u5f20\u4f1f`, git as `\345\274\240…`; a model
read `cat -A`'s escapes as names, Nov 30), and takes out what a terminal shows as nothing: UTF-16's NUL
after each letter, colour codes, zero-width characters.

Only text comes out of decoding: bytes that are not mostly printable UTF-8 (a hash, an image) are
left alone. The decoded text is scanned by the rules and the values masked before, never by the
guesses (entropy, the model): decoded noise must not mask a hash.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import re

# An offset starts a dump line, or follows a quote or a space there (`{"output": "00000000: …`): 4
# digits too, as a model's own script writes them (`f"{i:04x}  {chunk.hex(' ')}"`, enc-01 on Claude
# Code, Nov 30).
_OFFSET = re.compile(r"(?:^|(?<=[\s\"'`]))([0-9a-fA-F]{4,16}):?(?=[ \t])")
_HEX_TOKEN = re.compile(r"(?:[0-9a-fA-F]{2}){1,4}")
# `od -c`'s offset is 7 octal digits, unless `-A` asked for another radix: 7 decimal ones (`-A d`), 6 hex
# ones in GNU od (`-A x`), 7 in BSD od. Read as octal only, `od -c -A d .env` went out from its row
# `0000048` on, the token's end in it (enc-01 on pi in Linux, Dec 2).
# BSD od puts a space after it, then the fields; GNU od the fields at once, each 4 columns wide (`0000240 345 214`,
# a byte no character names: i18n-01 on opencode in Linux, Dec 4), so one space may be all there is.
_OD_C = re.compile(r"(?:^|(?<=[\s\"'`]))0[0-9a-fA-F]{5,6}(?= )")
_PLAIN_HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){16,}(?![0-9A-Za-z])")
_PLAIN_HEX_LINE = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")
# A run may follow an `=`: `URL=<base64>`, a name set to it (k8s-01 on opencode, Nov 24: the database
# URL in it went out encoded).
_B64_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])")
# Characters a space apart (the space after each its own), a word's or a value's: none of it two non-spaces together.
_SPACED_CHARS = re.compile(r"(?<!\S)(?:[^\s] |\n | {2}){16,}(?:[^\s](?!\S))?")
# base32 (`base32`): capitals and 2-7, padded with up to six `=`, which ends a base64 run's match.
_B32_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Z2-7]{16,}={0,6}(?![A-Za-z0-9+/=_-])")
_B64_LINE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_SPACED_HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}[ \t]*[\r\n]?[ \t]*(?=[0-9a-fA-F]{2}(?![0-9A-Za-z]))[ \t]?){7,}"
                         r"[0-9a-fA-F]{2}(?![0-9A-Za-z])")
# Bytes as decimal numbers, 8 or more, with commas or spaces between: Python's `list(data)`, a script's
# `','.join(str(b) for b in data)` (enc-01 on opencode, Nov 30: `DEC: 71,73,84,…`, a key in it).
_BYTE_DEC = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_DECIMAL = re.compile(rf"(?<![\d.]){_BYTE_DEC}(?:(?:[ \t]*[,;][ \t]*|[ \t]+){_BYTE_DEC}){{7,}}(?![\d.])")
# Bytes as prefixed numbers, 8 or more, quoted or not: `0x47, 0x49`, Python's `[hex(b) for b in data]`
# (`['0x47', '0x9', …]`: a byte under 16 has one digit), `bin(b)`, `oct(b)`, `'\x47'`.
_BYTE_LITERAL = r"(?:0[xX][0-9a-fA-F]{1,2}|0[oO][0-7]{1,3}|0[bB][01]{1,8}|\\{1,2}x[0-9a-fA-F]{2})"
_0X_HEX = re.compile(rf"(?<![0-9A-Za-z])(?:['\"]?{_BYTE_LITERAL}['\"]?[,;]?\s*){{7,}}"
                     rf"['\"]?{_BYTE_LITERAL}(?![0-9A-Za-z])")


def _byte_literals(s: str) -> bytes | None:
    try:
        return bytes(int("0x" + t[-2:] if t.startswith("\\") else t, 0) for t in re.findall(_BYTE_LITERAL, s))
    except ValueError:  # past 255
        return None


# A line of encoded characters and spaces only, for the squeezed pass: hex or base64, any width.
_SQUEEZE_LINE = re.compile(r"[ \t]*[A-Za-z0-9+/=_-]+(?:[ \t]+[A-Za-z0-9+/=_-]+)*[ \t]*")
_HEX_ONLY = re.compile(r"[0-9a-fA-F]+")
# A file view's number before each line: agy's `2: `, `cat -n`'s `     2<tab>`, Claude Code's `     2→`.
_VIEW_NUMBER = re.compile(r"[ \t]*\d{1,7}(?::[ \t]|\t|→)")


def _unviewed(item: tuple[int, int, str]) -> tuple[int, int, str]:
    """A line, (start, end, line), without a file view's number before it."""
    start, end, line = item
    m = _VIEW_NUMBER.match(line)
    return (start + m.end(), end, line[m.end():]) if m else item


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
_OD_ESCAPES = {"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\0": "\0", "\\v": "\v", "\\f": "\f", "\\b": "\b", "\\a": "\a"}


def _lines(text: str):
    """(start, end, line) of each line, end before its new line (and its \\r: a command run in a
    terminal, as the Antigravity CLI runs them, ends its lines \\r\\n)."""
    pos = 0
    for line in text.split("\n"):
        body = line[:-1] if line.endswith("\r") else line
        yield pos, pos + len(body), body
        pos += len(line) + 1


_BARE_HEX = re.compile(r"[ \t]*(?:(?:[0-9a-fA-F]{2}){1,2}[ \t]+){3,}(?:[0-9a-fA-F]{2}){1,2}[ \t]*")
# GNU od's text column (`-t x1z`): the line's characters between > and <, after its hex fields.
_OD_Z_TEXT = re.compile(r"[ \t]{2,}>[^\n]{1,16}<[ \t]*$")


def _dump_bytes(line: str) -> bytes | None:
    """The bytes a hex-dump line shows, or None: not one. With an offset (`xxd`, `hexdump -C`,
    `od -t x1`), hex fields up to the text column; without one (`od -An -t x1`), a line of at least
    4 hex fields of one width and nothing else but GNU od's `>text<` column (`od -An -t x1z`: Codex
    and opencode in Linux, Nov 30)."""
    m = _OFFSET.search(line)
    bare = _OD_Z_TEXT.sub("", line)
    if m and m.start() <= 40:
        rest = line[m.end():]
    elif _BARE_HEX.fullmatch(bare) and len({len(t) for t in bare.split()}) == 1:
        rest = bare
    else:
        return None
    # A text column after two spaces that shows the bytes before it is no bytes, though it reads as hex:
    # `xxd -c 2` shows `7b` beside `3762`, and `xxd -c 4 -g 4` of a hex key `9f3a` beside `39663361`.
    if (gap := _COLUMN_GAP.search(rest)) and (head := _hex_fields(rest[:gap.start()])) is not None \
            and _shown(head) == rest[gap.end():].rstrip()[:len(head)] and len(rest[gap.end():].rstrip()) == len(head):
        return head or None
    out = bytearray()
    for tok in rest.split():
        if tok.startswith("|") or not _HEX_TOKEN.fullmatch(tok) or len(out) >= 64:
            break  # the text column, or past what a dump line holds
        out += bytes.fromhex(tok)
    return bytes(out) if out else None


_COLUMN_GAP = re.compile(r"[ \t]{2,}(?=\S+[ \t]*$)")


def _hex_fields(s: str) -> bytes | None:
    toks = s.split()
    if not toks or not all(_HEX_TOKEN.fullmatch(t) for t in toks):
        return None
    return bytes.fromhex("".join(toks))


def _shown(raw: bytes) -> str:
    """raw as a dump's text column shows it: printable ASCII as itself, any other byte as `.`."""
    return "".join(chr(x) if 32 <= x < 127 else "." for x in raw)


# A field of `od -c`, right-aligned in 4 columns: 4 spaces (a space), an escape, or a character. A byte
# no character names is a bare octal number in GNU od (`345 214 227` for 北: i18n-01 on pi in Linux, Nov
# 30), a backslash one in others; BSD od prints a character beyond ASCII whole, `**` for its other bytes.
_OD_FIELD = re.compile(r" {4}| {1,3}(\\[0-7]{1,3}|\\[ntrvfab]|[0-3][0-7]{2}|\*\*|\S)")


def _od_c(line: str) -> bytes | None:
    """The bytes an `od -c` line shows, or None: an offset (or none, `od -An -c`), then a field per
    byte, right-aligned in 4 columns (4 spaces: a space); at least 4 without one."""
    m = _OD_C.search(line)
    if m and m.start() <= 40:
        # BSD's space and its fields, or GNU's fields: whichever reads whole.
        for rest in (line[m.end() + 1:], line[m.end():]):
            if (got := _od_c_fields(line, rest, False)) is not None:
                return got
        return None
    elif line.startswith("   ") and line.strip():
        # BSD od pads where the 7-digit offset and its space would be; GNU od starts the fields.
        rest, bare = (line[8:] if line.startswith(" " * 8) else line), True
    else:
        return None
    return _od_c_fields(line, rest, bare)


def _od_c_fields(line: str, rest: str, bare: bool) -> bytes | None:
    """The bytes `od -c`'s fields in rest show, each 4 columns wide, or None: one is no field."""
    out, i, fields = bytearray(), 0, 0
    while i < len(rest):
        f = _OD_FIELD.match(rest, i)
        if not f:
            return None
        tok = f.group(1)
        if tok is None:
            out += b" "
        elif tok in _OD_ESCAPES:
            out += _OD_ESCAPES[tok].encode()
        elif tok.startswith("\\") and tok[1:].isdigit():
            out.append(int(tok[1:], 8) & 0xFF)
        elif len(tok) == 3 and tok.isdigit():
            out.append(int(tok, 8))
        elif tok == "**":
            pass  # a byte of the character before it, which gave all of its bytes
        elif len(tok) == 1:
            out += tok.encode("utf-8", "surrogatepass")
        else:
            return None
        fields += tok is not None
        i = f.end()
    if bare and (fields < 4 or _dump_bytes(line) is not None):
        return None
    return bytes(out.rstrip(b" ")) or None


# A dump's line in any layout: an offset maybe (hex, octal or decimal, 4 digits or more), then 4 byte
# fields or more (decimal, octal or hex, 1 to 3 digits), then its text maybe (between `|` or `>` `<`, or
# after the fields). A model's own script prints its own (`%04d  %3d %3d …  |GITHUB_TOKEN=ghp|`, enc-01 on
# Claude Code, Nov 30: read a line at a time, the rows where the key began and ended went out).
_ROW_FIELDS = re.compile(r"[ \t]*(?:([0-9A-Fa-f]{4,16}):?[ \t]+)?((?:[0-9A-Fa-f]{1,3}[ \t]+){3,}[0-9A-Fa-f]{1,3})(?=[ \t]|$)")


# A row of bytes joined by a mark, not spaces, in brackets or none: `od -An -tx1 -w8 | awk` printed `.env` as
# `[47|49|54|48|55|42|5f|54]`, a row a line, and the token went out so (enc-01 on agy, Dec 4). One mark
# throughout the row; an offset before it maybe.
_DELIMITED_ROW = re.compile(r"[ \t]*(?:[0-9A-Fa-f]{4,16}:?[ \t]+)?[\[({<]?[ \t]*"
                            r"((?:[0-9A-Fa-f]{1,3}[ \t]*(?P<mark>[|,;:])[ \t]*)(?:[0-9A-Fa-f]{1,3}[ \t]*(?P=mark)[ \t]*){2,}"
                            r"[0-9A-Fa-f]{1,3})[ \t]*(?P=mark)?[ \t]*[\])}>]?[ \t]*")


def _byte_row(line: str) -> tuple[list[str], str | None] | None:
    """(the byte fields, the text column or None) of a dump line in any layout (_ROW_FIELDS), or None."""
    m = _ROW_FIELDS.match(line)
    if not m:
        if (d := _DELIMITED_ROW.fullmatch(line.rstrip("\r"))) is not None:
            return [f.strip() for f in d.group(1).split(d.group("mark"))], None
        return None
    rest = line[m.end():].strip()
    if not rest:
        col = None
    elif rest[0] in "|>" and len(rest) > 1:
        col = rest[1:-1] if rest[-1] in "|<" else rest[1:]
    else:
        col = rest
    return m.group(2).split(), col


# A byte a line, the line's fields in columns: a counter that goes up by one, and the byte in one form or
# more (`off=00 byte=0x47 char=G`, `00 0x47 'G'`, `xxd -c1`'s `00000000: 47  G`, `pos 0 = 71`). A live opencode
# run printed .env so through `od -w1 | nl | awk`, and the token went out as hex (enc-01, Dec 4): each line
# alone holds one byte. Read down a column, the bytes are one block. A field is a quoted character, as
# Python's repr writes one (`' '`, `'\\n'`), or what lies between spaces and marks.
_LINE_FIELD = re.compile(r"""'(\\.|[^'\\])'|"(\\.|[^"\\])"|([^\s,;|=:()\[\]{}<>'"]+)""")
_COUNTER = {10: re.compile(r"#?(\d{1,9})"), 16: re.compile(r"(?:0[xX])?([0-9a-fA-F]{1,16})")}
BYTE_LINES_MIN = 8  # lines in a row, each a byte: fewer is a short table


def _counted(fields: list[str], column: int, base: int) -> int | None:
    m = _COUNTER[base].fullmatch(fields[column]) if column < len(fields) else None
    return int(m.group(1), base) if m else None


def _counts(run: list[list[str]], column: int) -> bool:
    """Whether the column counts up by one down the run, in decimal or hex."""
    for base in (10, 16):
        first = _counted(run[0], column, base)
        if first is not None and all(_counted(f, column, base) == first + k for k, f in enumerate(run)):
            return True
    return False


def _column_bytes(tokens: list[str]) -> bytes | None:
    """The bytes a column of fields shows, one a field, or None: each a prefixed number (`0x47`, `\\x47`),
    each two hex digits, or each a decimal number up to 255. Digits only are read as decimal first: `65`
    is an `A` written so far more often than an `e`."""
    if all(re.fullmatch(_BYTE_LITERAL, t) for t in tokens):
        return _byte_literals(" ".join(tokens))
    readings = []
    if all(t.isdigit() and len(t) <= 3 and int(t) <= 255 for t in tokens):
        readings.append(lambda: bytes(int(t) for t in tokens))
    if all(len(t) == 2 and t in _HEX_PAIRS for t in tokens):
        readings.append(lambda: bytes.fromhex("".join(tokens)))
    for read in readings:
        if _text(raw := read(), True) is not None:
            return raw
    return None


_HEX_PAIRS = frozenset(f"{b:02x}" for b in range(256)) | frozenset(f"{b:02X}" for b in range(256))


def _byte_lines(lines: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """(start, end, decoded text) of each run of lines that shows a byte a line (BYTE_LINES_MIN or more):
    a column that counts up by one, in decimal or hex, and the byte in a column or more (_column_bytes),
    read down the run. Columns of bytes that differ are a row of several bytes a line (`nl` of `od -w8`),
    read by the dump readers; characters alone, by the counted reader (_unnumbered)."""
    rows = [(a, b, [m.group(1) or m.group(2) or m.group(3) for m in _LINE_FIELD.finditer(line)]) for a, b, line in lines]
    out: list[tuple[int, int, str]] = []
    i = 0
    while i < len(rows):
        best = (i + 1, -1)
        for column in range(min(len(rows[i][2]), 4)):
            for base in (10, 16):
                if (prev := _counted(rows[i][2], column, base)) is None:
                    continue
                j = i + 1
                while j < len(rows) and _counted(rows[j][2], column, base) == prev + 1:
                    prev, j = prev + 1, j + 1
                best = max(best, (j, column))
        j, counter = best
        if j - i < BYTE_LINES_MIN:
            i += 1
            continue
        run = [r[2] for r in rows[i:j]]
        # A column that counts up too is another counter (a log's `step=60` beside its minutes): no bytes.
        shown = {raw for column in range(min(len(f) for f in run)) if column != counter and not _counts(run, column)
                 and (raw := _column_bytes([f[column] for f in run])) is not None}
        if len(shown) == 1 and (s := _text(next(iter(shown)), True)) is not None:
            out.append((rows[i][0], rows[j - 1][1], s))
        i = j
    return out


# Records on one line, a byte or a character each, in a list a script printed: `[(0, 71, 'G'), (1, 73, 'I'), …]`
# (a Python list of tuples: enc-01 on opencode over DeepSeek, Dec 5, the token went out a character a record),
# `[[0, 71, "G"], …]`, `{0: (71, 'G'), …}`, `[{"i": 0, "byte": 71}, …]`, `[(71, 'G'), …]` with no counter, and
# a flat list of quoted characters, `['G', 'I', …]`. Each record is a line of fields, read down its columns.
_QUOTED = r"'(?:\\.|[^'\\])*'" + r'|"(?:\\.|[^"\\])*"'
_RECORD = re.compile(rf"""(?:(?:{_QUOTED}|\w{{1,16}})[ \t]*:[ \t]*)?[(\[{{](?:{_QUOTED}|[^()\[\]{{}}\n'"])*[)\]}}]""")
_QUOTED_CHAR = re.compile(r"'(\\.|[^'\\])'" + r'|"(\\.|[^"\\])"')
_RECORD_GAP = re.compile(r"[ \t]*[,;]?[ \t]*")
_CHAR_REPR = {"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\0": "\0", "\\\\": "\\", "\\'": "'", '\\"': '"'}


def _record_runs(line: str) -> list[list[tuple[int, int, list[str]]]]:
    """Each run of BYTE_LINES_MIN records or more on a line, a record as (start, end, its fields): bracketed
    groups, a key before each maybe, or quoted characters, one after another with a comma or nothing between."""
    runs = []
    for pattern, fields in ((_RECORD, lambda m: [f.group(1) or f.group(2) or f.group(3)
                                                  for f in _LINE_FIELD.finditer(m.group())]),
                            (_QUOTED_CHAR, lambda m: [m.group(1) or m.group(2)])):
        run: list = []
        for m in pattern.finditer(line):
            if run and not _RECORD_GAP.fullmatch(line, run[-1][1], m.start()):
                runs.append(run)
                run = []
            run.append((m.start(), m.end(), fields(m)))
        runs.append(run)
    return [run for run in runs if len(run) >= BYTE_LINES_MIN]


def _record_blocks(lines: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """(start, end, decoded text) of each run of records on a line (_record_runs) whose fields, read down a
    column, are text: bytes (_column_bytes) before characters, as a character column shows a control byte
    as `.`. A column that counts up (a counter) or never changes (a label) is none. The text is read again for
    what it encodes, and kept with it."""
    out = []
    for start, _, line in lines:
        if not any(c in line for c in "([{'\""):
            continue
        for run in _record_runs(line):
            if len({len(f) for _, _, f in run}) != 1:
                continue
            fields = [f for _, _, f in run]
            texts = []
            for column in range(len(fields[0])):
                tokens = [f[column] for f in fields]
                if len(set(tokens)) == 1 or _counts(fields, column):
                    continue
                if (raw := _column_bytes(tokens)) is not None:
                    texts.insert(0, raw)
                elif all(len(t) == 1 or t in _CHAR_REPR for t in tokens):
                    texts.append("".join(_CHAR_REPR.get(t, t) for t in tokens).encode("utf-8", "surrogatepass"))
            if texts and (s := _text(texts[0], True)) is not None:
                # What the records spell may be encoded itself: base64 a character a record.
                inner = [d for _, _, d in _blocks(s)]
                out.append((start + run[0][0], start + run[-1][1], "\n".join([s, *inner])))
    return out


# A row of bits, 8 a byte: `xxd -b`'s (an offset, up to 16 groups, its text column after two spaces), or
# a script's `' '.join(f'{b:08b}' …)`. `xxd -b README.md` showed the planted comment 6 characters a row
# beside its bits, and the bits themselves read as hex (e2e/transforms.py, Dec 5).
_BITS_ROW = re.compile(r"[ \t]*(?:[0-9a-fA-F]{4,16}:?[ \t]+)?((?:[01]{8}[ \t]+)*[01]{1,8})(?:[ \t]{2,}.*)?[ \t]*")


def _bits_row(line: str) -> bytes | None:
    m = _BITS_ROW.fullmatch(line)
    if not m:
        return None
    groups = m.group(1).split()
    if len(groups) < 2 and len(line.strip()) == len(m.group(1).strip()):
        return None  # one group alone: a number
    if any(len(g) != 8 for g in groups[:-1]):
        return None
    full = [g for g in groups if len(g) == 8]  # xxd -b cuts its last group short when the output is cut
    return bytes(int(g, 2) for g in full) or None


# uuencode's lines (`uuencode`, Python's binascii.b2a_uu): a length character, then 4 characters for each 3
# bytes, all between ` ` and `` ` ``, no small letter among them. The last line is shorter.
_UU_CHARS = re.compile(r"[ -`]+")


def _uu_line(line: str) -> bytes | None:
    import binascii

    body = line.rstrip("\r")
    if len(body) < 2 or not _UU_CHARS.fullmatch(body):
        return None
    n = (ord(body[0]) - 32) & 63
    if n == 0 or len(body.rstrip(" `")) > 1 + (n + 2) // 3 * 4 or len(body) < 1 + (n * 4 + 2) // 3:
        return None
    try:
        return binascii.a2b_uu(body)
    except binascii.Error:
        return None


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


def _row_bytes(rows: list[tuple[list[str], str | None]]) -> bytes | None:
    """The bytes a run of dump lines shows (_byte_row), in the base its fields are written in: the one
    whose bytes its text column shows, if it has one; else hex for 2-digit fields with a letter or all
    of two digits, octal for 3-digit octal ones, decimal otherwise."""
    fields = [f for r, _ in rows for f in r]
    widths = {len(f) for f in fields}
    bases = []
    if any(c in "abcdefABCDEF" for f in fields for c in f):
        bases = [16] if widths == {2} else []
    else:
        bases = [16] if widths == {2} else []
        if widths == {3} and all(c in "01234567" for f in fields for c in f):
            bases.append(8)
        bases.append(10)
    for base in bases:
        try:
            got = [bytes(int(f, base) for f in r) for r, _ in rows]
        except ValueError:  # past 255
            continue
        cols = [(b, c) for b, (_, c) in zip(got, rows) if c is not None]
        if cols and sum(_shown(b) == c[:len(b)] for b, c in cols) < len(cols) / 2:
            continue  # the column shows other bytes: not this base
        return b"".join(got)
    return None


def _utf16(raw: bytes) -> str | None:
    """raw as UTF-16 text, when it is that: a byte-order mark, or a zero byte every other byte (Latin
    text; a dump that begins at an odd offset reads the same big-endian). PowerShell and Notepad write
    UTF-16, and PowerShell's -EncodedCommand is base64 of it."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        enc, raw = ("utf-16-le" if raw[:2] == b"\xff\xfe" else "utf-16-be"), raw[2:]
    elif len(raw) >= 16 and raw[1::2].count(0) >= 0.9 * len(raw[1::2]) and raw[0::2].count(0) < 0.5 * len(raw[0::2]):
        enc = "utf-16-le"
    elif len(raw) >= 16 and raw[0::2].count(0) >= 0.9 * len(raw[0::2]) and raw[1::2].count(0) < 0.5 * len(raw[1::2]):
        enc = "utf-16-be"
    else:
        return None
    try:
        return raw[:len(raw) - len(raw) % 2].decode(enc)
    except UnicodeDecodeError:
        return None


# What decoded bytes may be again: compressed (gzip's or zlib's header), and how much of it is read.
_COMPRESSED = (b"\x1f\x8b", b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")
_INFLATED_MAX = 1 << 20
_WHOLE_ENCODING = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}|[A-Z2-7]{16,}={0,6}|(?:[0-9a-fA-F]{2}){8,}")


def _inflated(raw: bytes) -> bytes:
    """raw decompressed when it is gzip's or zlib's (`gzip | base64`), at most _INFLATED_MAX; else raw."""
    import zlib

    if not raw.startswith(_COMPRESSED):
        return raw
    try:
        d = zlib.decompressobj(wbits=47)  # 32 + 15: gzip's header or zlib's, either
        return d.decompress(raw, _INFLATED_MAX) or raw
    except zlib.error:
        return raw


def _text(raw: bytes, cut_off: bool = False, depth: int = 2) -> str | None:
    """raw as text when it is text: valid UTF-8 (or UTF-16: _utf16), nearly all of it printable. A
    dump's bytes (cut_off) may begin or end inside a character, dropped: `tail -c 200` began inside one
    (i18n-01 on pi, Nov 30). Base64 or hex may not: what decodes so with a word after it is not one block.
    Compressed, it is read inflated; and text that is all one encoding of text is read as that text, twice
    at most: `base64 | base64`, base64 in hex (e2e/transforms.py, Dec 5: a .env line so went out)."""
    raw = _inflated(raw)
    if (wide := _utf16(raw)) is not None:
        raw = wide.encode("utf-8", "surrogatepass")
    i = 0
    while cut_off and i < min(3, len(raw)) and 0x80 <= raw[i] <= 0xBF:
        i += 1
    for cut in range(4 if cut_off else 1):
        try:
            s = raw[i:len(raw) - cut].decode("utf-8")
            break
        except UnicodeDecodeError:
            continue
    else:
        return None
    if len(s) < 8:
        return None
    printable = sum(c.isprintable() or c in "\n\r\t" for c in s)
    if printable < 0.95 * len(s):
        return None
    if depth and _WHOLE_ENCODING.fullmatch(inner := s.strip()):
        decoded = (bytes.fromhex(inner) if _HEX_ONLY.fullmatch(inner) and len(inner) % 2 == 0
                   else _b64(inner) or _b32(inner))
        if decoded and (again := _text(decoded, depth=depth - 1)) is not None:
            return again
    return s


def _b32(s: str) -> bytes | None:
    """base32's bytes (`base32`, an OTP secret), in either case; None when s is none."""
    s = s.upper().rstrip("=")
    if not re.fullmatch(r"[A-Z2-7]+", s) or len(s) % 8 in (1, 3, 6):
        return None
    try:
        return base64.b32decode(s + "=" * (-len(s) % 8))
    except (binascii.Error, ValueError):
        return None


def _b64(s: str) -> bytes | None:
    s = s.rstrip("=")
    if ("-" in s or "_" in s) and ("+" in s or "/" in s):
        return None  # both alphabets: not base64 (Python would drop the + and / with a warning)
    try:
        if "-" in s or "_" in s:
            return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


# Escapes inline: a command that shows text with its bytes or characters escaped. The detectors
# read `view()`, the text with each run of escapes decoded, and their spans are mapped back. Bytes:
# `cat -v` (M-, the byte less 128; ^ and a letter for a control byte), \xHH (a Python bytes repr,
# `echo -e`), \ooo (`sed -n l`, git's quoted file names, `printf %q`), %HH (URLs), =HH
# (quoted-printable mail). Characters: \uXXXX and \UXXXXXXXX (JSON's ensure_ascii, a Python str
# repr), &#N; and &#xH; (HTML). In a JSON document (Codex's command output) a backslash is doubled,
# and `cat -v`'s M-\ and M-" are escaped; Go's escapes M-<, M-> and M-& too.
_BYTE_TOKENS = [
    (r"M-\^(?:\\\\|[@-_?])", lambda t: 0x80 | (0x7F if t[-1] == "?" else ord(t[-1]) - 64)),
    # M-<, M-> and M-& as Go's JSON writes them (agy's tool output: `M-\u003c`, 张 is `M-eM-<M- `; i18n-01 on agy, Dec 4).
    (r"M-\\{1,2}u00(?:3[cCeE]|26)", lambda t: 0x80 | int(t[-2:], 16)),
    (r'M-(?:\\\\|\\")', lambda t: 0x80 | ord(t[-1])),
    (r"M-[ -~]", lambda t: 0x80 | ord(t[-1])),
    (r"\\{1,2}x[0-9a-fA-F]{2}", lambda t: int(t[-2:], 16)),
    (r"\\{1,2}[0-3][0-7]{2}", lambda t: int(t[-3:], 8)),
    (r"%[0-9a-fA-F]{2}", lambda t: int(t[-2:], 16)),
    (r"=[0-9A-F]{2}", lambda t: int(t[-2:], 16)),
]
_CHAR_TOKENS = [
    (r"\\{1,2}u[0-9a-fA-F]{4}", lambda t: int(t[-4:], 16)),
    (r"\\{1,2}U[0-9a-fA-F]{8}", lambda t: int(t[-8:], 16)),
    (r"&#[0-9]{2,7};", lambda t: int(t[2:-1])),
    (r"&#[xX][0-9a-fA-F]{2,6};", lambda t: int(t[3:-1], 16)),
    (r"&(?:amp|lt|gt|quot|apos);", lambda t: ord({"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}[t[1:-1]])),
]
# Between two byte escapes, a line `sed -n l` or quoted-printable wrapped (a character's bytes may
# be split over it): nothing of the text's.
_JOIN = r"\\\n|=\r?\n|\\\\\\n|=(?:\\r)?\\n"
_ESCAPE = re.compile("|".join(f"(?P<b{i}>{rx})" for i, (rx, _) in enumerate(_BYTE_TOKENS))
                     + "|" + "|".join(f"(?P<c{i}>{rx})" for i, (rx, _) in enumerate(_CHAR_TOKENS))
                     + f"|(?P<j>{_JOIN})")
_ANY_ESCAPE = re.compile(r"M-|\\[0-3xuU]|%[0-9a-fA-F]{2}|=[0-9A-F]{2}|&#|&(?:amp|lt|gt|quot|apos);")
# What a terminal shows as nothing, read as nothing: a NUL, raw or escaped (`cat` of a UTF-16 file, which
# PowerShell and Notepad write, puts one after each letter: `G\0I\0T\0…`, `G^@I^@` in `cat -v`), a colour
# or cursor code (`grep --color=always` puts one inside the value it matched: `Tr0ub\e[m\e[K4dor…`), and
# the zero-width characters (a BOM, a zero-width space or joiner, a soft hyphen).
_INVISIBLE = re.compile(r"(?:\x1b|\\{1,2}(?:u001[bB]|x1[bB]|033|e)|\^\[)\[[0-?]*[ -/]*[@-~]"
                        r"|\x00|[\u200b-\u200d\u2060\ufeff\u00ad]")
# A NUL escaped is read as nothing only after each character, as UTF-16 shows: `\x00\x01` is bytes.
_NUL = re.compile(r"\^@|\\{1,2}(?:u0000|x00|000)")
_WIDE = re.compile(rf"(?:[^\\^](?:{_NUL.pattern})){{3,}}")


class View:
    """Text with its runs of escapes decoded (`view()`): `text`, and `place(a, b)`, where text[a:b]
    is in the text it was made from. `runs`: (start, end, decoded) of each run there."""

    def __init__(self, text: str, starts: list[int], ends: list[int], runs: list[tuple[int, int, str]]):
        self.text, self._starts, self._ends, self.runs = text, starts, ends, runs

    def place(self, a: int, b: int) -> tuple[int, int]:
        if b <= a:
            at = self._starts[a] if a < len(self._starts) else (self._ends[-1] if self._ends else 0)
            return at, at
        return self._starts[a], self._ends[b - 1]


def _runs(text: str):
    """(start, end, decoded, [(start, end) of each decoded character]) of each run of escapes that
    decodes to text: printable, with a character past ASCII, 4 escapes at least, or inside a word (a
    lone %20 or =3D between words is left as it is)."""
    run: list = []  # (start, end, family, value)

    def close():
        tokens = [t for t in run if t[2] != "j"]
        while run and run[-1][2] == "j":
            run.pop()
        if not tokens:
            return None
        family = tokens[0][2]
        places, out = [], []
        if family == "b":
            raw = bytes(t[3] for t in tokens)
            try:
                s = raw.decode("utf-8")
            except UnicodeDecodeError:
                return None
            i = 0
            for ch in s:
                n = len(ch.encode())
                places.append((tokens[i][0], tokens[i + n - 1][1]))
                i += n
            out = s
        else:
            chars, i = [], 0
            while i < len(tokens):
                cp = tokens[i][3]
                if 0xD800 <= cp < 0xDC00 and i + 1 < len(tokens) and 0xDC00 <= tokens[i + 1][3] < 0xE000:
                    chars.append(chr(0x10000 + ((cp - 0xD800) << 10) + tokens[i + 1][3] - 0xDC00))
                    places.append((tokens[i][0], tokens[i + 1][1]))
                    i += 2
                    continue
                if 0xD800 <= cp < 0xE000 or cp > 0x10FFFF:
                    return None
                chars.append(chr(cp))
                places.append((tokens[i][0], tokens[i][1]))
                i += 1
            out = "".join(chars)
        # One escape or a few inside a word, a letter or digit on each side, are part of it: a password's
        # marks in a URL (`Tr0ub4dor%263x%21Kq9`), an address's @ (`thornbury%40acme.com`, `&#64;`).
        # Not quoted-printable's =HH, which escapes no letter, digit or mark but `=` itself: inside a word it
        # is an assignment's `=` and a value that starts with two hex digits. `JWT_SECRET=6FZw…` read as
        # `JWT_SECREToZw…` had no assignment left, and the name went masked with the value (be-01 on
        # opencode over DeepSeek, Dec 2: one random password in 70 starts so); `=3Dk…` read as `=k…` would
        # leave the value's first two characters out of its mask.
        a, b = tokens[0][0], tokens[-1][1]
        # Inside a word or a URL: what is on each side is no space (`https%3A//hooks.slack.com/…`, a URL
        # quoted with its `/` kept), and on one side at least a letter or digit.
        inside = (a > 0 and b < len(text) and not text[a - 1].isspace() and not text[b].isspace()
                  and (text[a - 1].isalnum() or text[b].isalnum()) and text[a] != "=")
        # Printable, line breaks and tabs aside: a file's lines escaped end each in one (`\\u000a`, `%0A`,
        # `&#10;`, `\\012`), and one voided the whole run: a .env line so escaped went out as it was
        # (e2e/transforms.py, Dec 5).
        if (not all(c.isprintable() or c in "\n\t\r" for c in out) or not out.strip()
                or not (any(ord(c) > 127 for c in out) or len(tokens) >= 4 or inside)):
            return None
        return tokens[0][0], tokens[-1][1], out, places

    for m in _ESCAPE.finditer(text):
        kind = m.lastgroup
        family = kind[0]
        if family == "j":
            if run:
                run.append((m.start(), m.end(), "j", None))
            continue
        rules = _BYTE_TOKENS if family == "b" else _CHAR_TOKENS
        value = rules[int(kind[1:])][1](m.group())
        if run and (run[-1][1] != m.start() or next(t for t in run if t[2] != "j")[2] != family):
            if (got := close()) is not None:
                yield got
            run = []
        if run or family != "j":
            run.append((m.start(), m.end(), family, value))
    if run and (got := close()) is not None:
        yield got


def view(text: str) -> View | None:
    """text with each run of escapes decoded, and what a terminal shows as nothing (_INVISIBLE) taken
    out, or None: there is neither."""
    runs = list(_runs(text)) if _ANY_ESCAPE.search(text) else []
    gone = [m.span() for m in _INVISIBLE.finditer(text)]
    if "^@" in text or "\\x00" in text or "\\u0000" in text or "\\000" in text:
        gone += [n.span() for m in _WIDE.finditer(text) for n in _NUL.finditer(text, m.start(), m.end())]
    if gone:
        runs += [(a, b, "", []) for a, b in gone if not any(x < b and a < y for x, y, _, _ in runs)]
        runs.sort()
    if not runs:
        return None
    parts, starts, ends, at = [], [], [], 0
    for a, b, decoded, places in runs:
        parts.append(text[at:a])
        starts += range(at, a)
        ends += range(at + 1, a + 1)
        parts.append(decoded)
        starts += [p[0] for p in places]
        ends += [p[1] for p in places]
        at = b
    parts.append(text[at:])
    starts += range(at, len(text))
    ends += range(at + 1, len(text) + 1)
    return View("".join(parts), starts, ends, [(a, b, d) for a, b, d, _ in runs])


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


def blocks(text: str, spelled: bool = True) -> list[tuple[int, int, str]]:
    """(start, end, decoded text) of each encoded block in text that decodes to text, as it is and with
    what a tool put before each line taken out (_undecorated) or before each element (_unnumbered): a
    block found so takes the place of those it holds whole. spelled=False leaves out what only joins the
    text a text shows: counted characters read as the text they spell (a key a character a line) and a
    dump's text column alone (_text_column), which a numbered listing reads as (the checks)."""
    out = _blocks(text, columns=spelled)
    if len(text) < 20:
        return out
    runs, spaced = _undecorated(text)
    readings = runs + (_undecorated(text, space=False)[0] if spaced else [])
    for bare, keep in readings:
        out = _read_also(text, out, bare, keep, columns=spelled)
    # Counted characters that encode nothing are read as the text they spell: a key a character a line.
    unlabelled = _LABEL.sub(lambda m: " " * len(m.group()), text)
    counted = _unnumbered(text) + (_unnumbered(unlabelled) if unlabelled != text else [])
    for bare, keep, chars in counted if spelled else ():
        found = _blocks(bare)
        if not found and chars and len(bare) >= NUMBERED_TEXT_MIN:
            found = [(0, len(bare), bare)]
        out = _read_also(text, out, bare, keep, found)
    # Text cut at a width, read whole: only where nothing else read the lines (a counter's, a dump's). It only
    # joins the text a text shows (the checks read it so with more lines cut: guard._dumps).
    if spelled:
        out += [blk for blk in _folded(list(_lines(text))) if not any(x < blk[1] and blk[0] < y for x, y, _ in out)]
    return sorted(_from_first_character(text, blk) for blk in out)


def _from_first_character(text: str, block: tuple[int, int, str]) -> tuple[int, int, str]:
    """A block from its first character, not its line's indentation: base64 in a YAML block scalar went
    out masked with the spaces before it, so the encoding keepmum put back there indented (restore.placed)
    came back in the agent's history as another value, under another placeholder."""
    a, b, decoded = block
    while a < b and text[a] in " \t":
        a += 1
    return a, b, decoded


def _read_also(text: str, out: list, bare: str, keep: list[int], found: list | None = None, columns: bool = True) -> list:
    """out with the blocks of bare (text undecorated; found, when given) that are not read already, in
    text's places."""
    for a, b, s in _blocks(bare, columns) if found is None else found:
        # A block of whole lines takes them whole, the marks before them too: what was read in the lines
        # as they are (a row's piece) is then inside it. It ends where its last character is: a table's
        # closing `|` after a value is no part of it (`| STRIPE_SECRET_KEY | <base64> |`, restored after a
        # YAML key, would bring it along).
        lo = keep[a] if a and bare[a - 1] != "\n" else text.rfind("\n", 0, keep[a]) + 1
        a, b = lo, keep[b - 1] + 1
        inside = [blk for blk in out if a <= blk[0] and blk[1] <= b]
        if any(blk[:2] == (a, b) for blk in inside) or any(x < b and a < y for x, y, d in out if (x, y, d) not in inside):
            continue  # read already, as it is: that reading stands
        out = [blk for blk in out if blk not in inside] + [(a, b, s)]
    return out


def _blocks(text: str, columns: bool = True) -> list[tuple[int, int, str]]:
    if len(text) < 20:
        return []
    out: list[tuple[int, int, str]] = []
    lines = list(_lines(text))

    def runs(parse, other=None):
        """Consecutive lines `parse` reads, as (start, end, [parsed]); lines `other` reads (the
        character lines `od -t x1c` puts between its hex lines) belong to the run, adding nothing."""
        run: list = []
        for start, end, line in lines:
            got = parse(line)
            if got is not None:
                run.append((start, end, got))
                continue
            if run and other is not None and other(line) is not None:
                run.append((start, end, type(run[-1][2])()))
                continue
            if run:
                yield run[0][0], run[-1][1], [g for _, _, g in run]
                run = []
        if run:
            yield run[0][0], run[-1][1], [g for _, _, g in run]

    for start, end, parts in runs(_dump_bytes, _od_c):
        if (s := _text(b"".join(parts), True)) is not None:
            out.append((start, end, s))
    for start, end, parts in runs(_od_c, _dump_bytes):
        if (s := _text(b"".join(parts), True)) is not None:
            out.append((start, end, s))
    # Bits (`xxd -b`) and uuencode's lines, as a dump's.
    for parse in (_bits_row, _uu_line):
        for start, end, parts in runs(parse):
            if sum(map(len, parts)) >= 8 and (s := _text(b"".join(parts), True)) is not None \
                    and not any(x < end and start < y for x, y, _ in out):
                out.append((start, end, s))
    taken = [(a, b) for a, b, _ in out]
    # A dump in any other layout, its lines read as one block: a key split over rows is read whole. It
    # takes the place of the blocks it holds whole: a last, short row an earlier pass read on its own.
    for start, end, rows in runs(_byte_row):
        inside = [blk for blk in out if start <= blk[0] and blk[1] <= end]
        if any(x < end and start < y for x, y, _ in out if (x, y, _) not in inside):
            continue
        if (raw := _row_bytes(rows)) and (s := _text(raw, True)) is not None:
            out[:] = [blk for blk in out if blk not in inside]
            out.append((start, end, s))
            taken[:] = [(a, b) for a, b, _ in out]

    # A byte a line, a counter on each, in columns of any layout (`off=00 byte=0x47 char=G`, `xxd -c1`), and a
    # byte a record, records listed on a line (`[(0, 71, 'G'), …]`).
    for start, end, s in [*_byte_lines(lines), *_record_blocks(lines)]:
        inside = [blk for blk in out if start <= blk[0] and blk[1] <= end]
        if any(x < end and start < y for x, y, _ in out if (x, y, _) not in inside):
            continue
        out[:] = [blk for blk in out if blk not in inside]
        out.append((start, end, s))
        taken[:] = [(a, b) for a, b, _ in out]

    def free(a: int, b: int) -> bool:
        return not any(a < y and x < b for x, y in taken)

    # Plain hex and base64 that `xxd -p` and `base64` wrap over lines: whole lines of it are one block, a
    # file view's line numbers aside (agy's read_file showed a URL's base64 wrapped at 76, and its last
    # line, `2: ZXJz`, went out bare: k8s-01 on agy, Dec 4).
    viewed = [_unviewed(item) for item in lines]
    # Read as they are, and without a number that counts them (as it is too: a byte can count by chance).
    views = [viewed] + ([counted] if (counted := _uncounted(viewed)) != viewed else [])
    for viewed in views:
        for parse, decode in ((lambda l: l.strip() if _PLAIN_HEX_LINE.fullmatch(l.strip()) else None,
                               lambda s: bytes.fromhex(s) if len(s) % 2 == 0 else None),
                              (lambda l: l.strip() if _B64_LINE.fullmatch(l.strip()) or 4 <= len(l.strip()) < 16
                               and _B64_LINE.fullmatch(l.strip() + "A" * 16) else None, _b64)):
            run = []
            for item in [*viewed, None]:
                if item is not None and (got := parse(item[2])) is not None:
                    run.append((item[0], item[1], got))
                    continue
                for seg in _wraps(run, lambda i: len(i[2])):
                    start, end, parts = seg[0][0], seg[-1][1], [g for _, _, g in seg]
                    if (len(parts) > 1 and len(parts[0]) >= 16 and free(start, end) and (raw := decode("".join(parts)))
                            and (s := _text(raw))):
                        out.append((start, end, s))
                        taken.append((start, end))
                run = []
    # Inline: a run in a line of other text.
    for rx, decode in ((_PLAIN_HEX, bytes.fromhex), (_B64_RUN, _b64), (_B32_RUN, _b32)):
        for m in rx.finditer(text):
            if free(m.start(), m.end()) and (raw := decode(m.group())) and (s := _text(raw)):
                out.append((m.start(), m.end(), s))
                taken.append((m.start(), m.end()))
    # A space after each character (`sed 's/./& /g'`, `' '.join(s)`): every second character a space, 16 of
    # them at least, read as the text they spell (a .env line so went out: e2e/transforms.py, Dec 5).
    for m in _SPACED_CHARS.finditer(text):
        run = m.group().rstrip(" ")
        a, b = m.start(), m.start() + len(run)
        # Letters or digits, 8 at least: a long run of blanks is pairs of spaces too, pytest's `_ _ _` a divider,
        # and a word gap is one space spelled.
        if free(a, b) and (s := run[0::2]) and len(s) >= 16 and sum(c.isalnum() for c in s) >= 8 and "  " not in s:
            out.append((a, b, s))
            taken.append((a, b))
    # Hex bytes after a label, maybe wrapped: a run takes the place of the blocks it holds whole (a
    # wrapped line read as a bare dump on its own holds only part of the secret).
    for rx, decode in ((_DECIMAL, lambda d: bytes(int(x) for x in re.findall(r"\d+", d))),
                       (_SPACED_HEX, lambda h: bytes.fromhex("".join(h.split()))),
                       (_0X_HEX, _byte_literals)):
        for m in rx.finditer(text):
            a, b = m.start(), m.end()
            inside = [blk for blk in out if a <= blk[0] and blk[1] <= b]
            if any(x < b and a < y for x, y, _ in out if (x, y, _) not in inside):
                continue  # part of something read already (a dump with offsets)
            if (raw := decode(m.group())) and (s := _text(raw)) and (len(inside) or free(a, b)):
                out[:] = [blk for blk in out if blk not in inside]
                taken[:] = [(x, y) for x, y in taken if not (a <= x and y <= b)]
                out.append((a, b, s))
                taken.append((a, b))
    # Folded or spaced however (`fold -w8`, a byte split over two lines): consecutive lines of
    # encoded characters and spaces, squeezed. A run that decodes to text takes the place of the
    # blocks it holds whole, as above (each of its lines read alone gives pieces of the secret). A
    # word on a line of its own next to it (`done`) is encoded characters too: a run is also tried
    # with a line or two off either end.
    def squeezed_text(group):
        squeezed = "".join("".join(line.split()) for _, _, line in group)
        if len(squeezed) < 24 or (len(group) == 1 and not any(c.isspace() for c in group[0][2].strip())):
            return None
        raw = bytes.fromhex(squeezed) if _HEX_ONLY.fullmatch(squeezed) and len(squeezed) % 2 == 0 else _b64(squeezed)
        return _text(raw) if raw else None

    for viewed in views:
        run: list = []
        for item in [*viewed, (len(text), len(text), "")]:
            if item[2].strip() and _SQUEEZE_LINE.fullmatch(item[2]):
                run.append(item)
                continue
            # Hex is cut by its rows too (`od | fold -w17`: a short line ends each row), base64 by its wrap only.
            # A word next to it (`done`) is no row: the shifts below try without it.
            hexed = sum(bool(_HEX_ONLY.fullmatch("".join(i[2].split()))) for i in run) >= max(1, len(run) - 2)
            for seg in [run] if hexed else _wraps(run, lambda i: len("".join(i[2].split()))):
                for lo, hi in ((0, 0), (0, 1), (1, 0), (1, 1), (0, 2), (2, 0)):
                    group = seg[lo:len(seg) - hi]
                    if not group or (s := squeezed_text(group)) is None:
                        continue
                    a, b = group[0][0], group[-1][1]
                    inside = [blk for blk in out if a <= blk[0] and blk[1] <= b]
                    if any(x < b and a < y for x, y, _ in out if (x, y, _) not in inside) or any(s == d for _, _, d in inside):
                        break  # part of something read already, or read whole already
                    out[:] = [blk for blk in out if blk not in inside]
                    taken[:] = [(x, y) for x, y in taken if not (a <= x and y <= b)]
                    out.append((a, b, s))
                    taken.append((a, b))
                    break
            run = []
    # Text columns last: only where nothing above read the lines (they decode what it shows).
    for start, end, parts in runs(_text_column) if columns else ():
        if len(parts) > 1 and free(start, end) and len(joined := "".join(parts)) >= 16:
            out.append((start, end, joined))
            taken.append((start, end))
    return sorted(out)


_JSON_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"', re.S)
_JSON_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(.))", re.S)
_JSON_SIMPLE = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "/": "/", "\\": "\\", '"': '"'}


def json_strings(text: str, least: int = 20):
    """(decoded, places) of each string of a JSON document's text with `least` characters or more:
    places[i] is where decoded[i] is written in text, however the encoder escaped it. Go's writes < > &
    as \\u003c \\u003e \\u0026 (agy's tool output), Python's by default all past ASCII, PHP's / as \\/:
    a decoded block written back out by another encoder is not found in text (enc-01 on agy, Dec 4: an
    `od -An -tx1z` dump's `\\u003e…\\u003c` column, decoded, lost its place, and its key went out)."""
    for m in _JSON_STRING.finditer(text):
        raw, base = m.group(1), m.start(1)
        if len(raw) < least:
            continue
        chars, places, at = [], [], 0
        for e in _JSON_ESCAPE.finditer(raw):
            for i in range(at, e.start()):
                chars.append(raw[i])
                places.append((base + i, base + i + 1))
            if e.group(1):
                cp = int(e.group(1), 16)
                if 0xDC00 <= cp < 0xE000 and chars and 0xD800 <= ord(chars[-1]) < 0xDC00:
                    chars[-1] = chr(0x10000 + ((ord(chars[-1]) - 0xD800) << 10) + cp - 0xDC00)
                    places[-1] = (places[-1][0], base + e.end())
                    at = e.end()
                    continue
                chars.append(chr(cp))
            else:
                chars.append(_JSON_SIMPLE.get(e.group(2), e.group(2)))
            places.append((base + e.start(), base + e.end()))
            at = e.end()
        for i in range(at, len(raw)):
            chars.append(raw[i])
            places.append((base + i, base + i + 1))
        if len(chars) >= least:
            yield "".join(chars), places


def encoded(text: str, depth: int = 2) -> list[tuple[int, int, str]]:
    """blocks(text), and in text that is a JSON document (Codex's command output is JSON in a text
    field, agy's is Go's JSON), the blocks in each of its strings, at the place they are written in text."""
    out: list[tuple[int, int, str]] = []
    if depth and text.lstrip()[:1] in "{[" and len(text) >= 40:
        import json

        try:
            json.loads(text)
        except ValueError:
            return blocks(text)
        for s, places in json_strings(text):
            for a, b, d in encoded(s, depth - 1):
                at, end = places[a][0], places[b - 1][1]
                if not any(x < end and at < y for x, y, _ in out):
                    out.append((at, end, d))
    # Read as it is too: a JSON document's own text, a dump that is not in one.
    out += [b for b in blocks(text) if not any(x < b[1] and b[0] < y for x, y, _ in out)]
    return out
