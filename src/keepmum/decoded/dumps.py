"""Lines of bytes: hex dumps and their text column, `od -c`, rows of byte fields, a byte a line, records of
characters, bytes as numbers in a list, `xxd -b` bits, uuencode."""

from __future__ import annotations

import re

from .text import _shown, _text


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


_OD_ESCAPES = {"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\0": "\0", "\\v": "\v", "\\f": "\f", "\\b": "\b", "\\a": "\a"}

_BARE_HEX = re.compile(r"[ \t]*(?:(?:[0-9a-fA-F]{2}){1,2}[ \t]+){3,}(?:[0-9a-fA-F]{2}){1,2}[ \t]*")
# GNU od's text column (`-t x1z`): the line's characters between > and <, after its hex fields.
_OD_Z_TEXT = re.compile(r"(?<![ \t])[ \t]{2,}>[^\n]{1,16}<[ \t]*$")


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
        if (d := _DELIMITED_ROW.fullmatch(line.strip(" \t\r"))) is not None:  # 20,000 spaces took 2 s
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


# A dump's row by its offset, whatever is around it: `  0| 071 073 …`, `[16] 5f 31 …`, `0x10: …`, `off=16 …`,
# `16-31: …`. The decoders above take an offset of 4 digits or more, and a token went out in decimal bytes after
# a short one (enc-01 on Codex, Dec 30: 900 of 1,512 such layouts sent some of it). What makes a number an offset
# is that it counts: each row's is the last one's and the bytes in that row, or one more (rows numbered).
_OFFSET_ROW = re.compile(r"[ \t]{0,40}(?:[A-Za-z_]\w{0,15}[ \t]{0,2}[=:@#\[(]?[ \t]{0,2}(?<=[ \t=:@#\[(]))?[\[(<@#+|]?[ \t]{0,8}"
                         r"(?:0[xX])?([0-9a-fA-F]{1,16})h?(?:[ \t]?(?:-|\.\.)[ \t]?(?:0[xX])?[0-9a-fA-F]{1,16}h?)?"
                         r"(?:[ \t]{0,8}(?:[\])>:|=.,\u2192-]{1,3}[ \t]{0,8})?(?<=[ \t\])>:|=.,\u2192-]))(?=[0-9a-fA-F\[({<|])[\[({<|]?[ \t]{0,8}")
_OFFSET_FIELD = re.compile(r"(?:0[xX])?([0-9a-fA-F]{1,64})(?:[ \t]{0,8}[,;|:][ \t]{0,8}|[ \t]{1,8}|(?=[\])}>])|$)")


def _offset_row(line: str) -> tuple[str, list[str], list[str], bool] | None:
    """(the offset's digits, the fields after it, what is left of the line after each field, whether nothing marks
    the offset as one) of a row, or None."""
    m = _OFFSET_ROW.match(line)
    if not m:
        return None
    fields, rests, i = [], [], m.end()
    while (f := _OFFSET_FIELD.match(line, i)) is not None and len(fields) < 256:
        fields.append(f.group(1))
        i = f.end()
        rests.append(line[i:].strip(" \t\r"))
        if i == len(line):
            break
    # A bare number (`16  5f 31 …`, `0x5f, 0x31, …`) may as well be the row's first byte.
    bare = not m.group().strip(" \t,").removeprefix("0x").removeprefix("0X").strip("0123456789abcdefABCDEF")
    return (m.group(1), fields, rests, bare) if fields else None


def _offset_rows(lines: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """(start, end, decoded text) of each run of lines whose offsets count the bytes they show, or the rows."""
    out, run = [], []
    for item in [*lines, None]:
        row = _offset_row(item[2]) if item is not None else None
        if row is not None:
            run.append((item[0], item[1], row))
            continue
        if len(run) > 1:
            out += _counted_rows(run)
        run = []
    return out


def _counted_rows(run: list[tuple[int, int, tuple[str, list[str], list[str], bool]]]) -> list[tuple[int, int, str]]:
    out, i = [], 0
    while i < len(run) - 1:
        best = None
        for base in (10, 16, 8):
            for numbered in (False, True):
                for grouped in (False, True):  # a field a byte, or a field some bytes in hex (`4749 5448`)
                    got = _rows_from(run, i, base, numbered, grouped)
                    if got is not None and (best is None or got[:2] > best[:2]):
                        best = got
        if best is None:
            i += 1
            continue
        out.append((run[i][0], run[best[0] - 1][1], best[2]))
        i = best[0]
    return out


def _rows_from(run: list, i: int, base: int, numbered: bool, grouped: bool) -> tuple[int, int, str] | None:
    """(the row after the last, how many bytes, the text) of the rows from run[i] on whose offsets, in this base, count. Each has
    as many bytes as the first but the last: `08`, `10`, `18` are 8 apart in hex, and not in decimal."""
    def offset(k: int) -> int | None:
        try:
            return int(run[k][2][0], base)
        except ValueError:
            return None

    def taken(k: int, size: int | None) -> int | None:
        """How many of row k's fields hold `size` bytes (None: all that can be read so)."""
        fields = run[k][2][1]
        if not grouped:
            n = next((j for j, f in enumerate(fields) if len(f) > 3), len(fields))
            return n if size is None else size if size <= n else None
        held = 0
        for j, f in enumerate(fields):
            if len(f) % 2:
                return j if size is None else None
            held += len(f) // 2
            if size is not None and held >= size:
                return j + 1 if held == size else None
        return len(fields) if size is None else None

    counts, k, at, step = [], i, offset(i), 0
    while at is not None and k + 1 < len(run) and (after := offset(k + 1)) is not None:
        n = taken(k, None if numbered else after - at) if (after - at == 1 if numbered else after > at) else None
        if not n or (step and after - at != step):
            break
        # The offset counts the whole row: what else could be read as bytes is its text column's (`47 49 … 30 bytes`,
        # then `52 …`, is no row of 5). n characters make n / 2 fields at most.
        if (taken(k, None) or 0) - n > n // 2 + 1:
            break
        step = after - at
        counts.append(n)
        k, at = k + 1, after
    if not counts:
        return None
    if numbered:  # the bytes a row has: what every row has, as a text column can start with one more
        counts = [min(counts)] * len(counts)
    # The last row shows as many as the others at most.
    counts.append(min(taken(k, None) or 0, max(counts)))
    if not counts[-1]:
        counts.pop()
    # Two rows of bytes begin with numbers that count by chance (`6f …`, `70 …`): bare ones are offsets from 0 or 1.
    if len(counts) < 2 or (len(counts) == 2 and run[i][2][3] and offset(i) not in (0, 1)):
        return None
    rows = []
    for (_, _, (_, fields, rests, _)), n in zip(run[i:], counts):
        col = rests[n - 1]
        if col[:1] and col[0] in "|>])}":
            col = col[1:].strip(" \t")
        col = col[1:] if len(col) > 1 and col[0] in "|>" else col
        rows.append((fields[:n], (col[:-1] if col[-1:] in ("|", "<") else col) or None))
    if grouped:
        raw = bytes.fromhex("".join(f for r, _ in rows for f in r))
        return (i + len(rows), len(raw), s) if (s := _text(raw, True)) is not None else None
    # Without the text column where it says the bytes otherwise than keepmum would (`\\n`, spaces dropped).
    for shown in (rows, [(r, None) for r, _ in rows]):
        if (raw := _row_bytes(shown)) and (s := _text(raw, True)) is not None:
            return i + len(rows), len(raw), s
    return None
