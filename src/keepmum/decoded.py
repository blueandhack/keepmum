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

Escapes inline are not blocks: `view()` decodes them in place, for every detector to read (`cat -A`
shows 张伟 as `M-eM-<M- M-dM-<M-^_`, json.dumps as `\u5f20\u4f1f`, git as `\345\274\240…`; a model
read `cat -A`'s escapes as names, Nov 30).

Only text comes out of decoding: bytes that are not mostly printable UTF-8 (a hash, an image) are
left alone. The decoded text is scanned by the rules and the values masked before, never by the
guesses (entropy, the model): decoded noise must not mask a hash.
"""

from __future__ import annotations

import base64
import binascii
import re

# An offset starts a dump line, or follows a quote or a space there (`{"output": "00000000: …`): 4
# digits too, as a model's own script writes them (`f"{i:04x}  {chunk.hex(' ')}"`, enc-01 on Claude
# Code, Nov 30).
_OFFSET = re.compile(r"(?:^|(?<=[\s\"'`]))([0-9a-fA-F]{4,16}):?(?=[ \t])")
_HEX_TOKEN = re.compile(r"(?:[0-9a-fA-F]{2}){1,4}")
_OD_C = re.compile(r"(?:^|(?<=[\s\"'`]))[0-7]{7}(?=  )")
_PLAIN_HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){16,}(?![0-9A-Za-z])")
_PLAIN_HEX_LINE = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")
# A run may follow an `=`: `URL=<base64>`, a name set to it (k8s-01 on opencode, Nov 24: the database
# URL in it went out encoded).
_B64_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])")
_B64_LINE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_SPACED_HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}[ \t]*[\r\n]?[ \t]*(?=[0-9a-fA-F]{2}(?![0-9A-Za-z]))[ \t]?){7,}"
                         r"[0-9a-fA-F]{2}(?![0-9A-Za-z])")
# Bytes as decimal numbers, 8 or more, with commas or spaces between: Python's `list(data)`, a script's
# `','.join(str(b) for b in data)` (enc-01 on opencode, Nov 30: `DEC: 71,73,84,…`, a key in it).
_BYTE_DEC = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_DECIMAL = re.compile(rf"(?<![\d.]){_BYTE_DEC}(?:(?:[ \t]*[,;][ \t]*|[ \t]+){_BYTE_DEC}){{7,}}(?![\d.])")
_0X_HEX = re.compile(r"(?<![0-9A-Za-z])(?:0[xX][0-9a-fA-F]{2}[,;]?\s*){7,}0[xX][0-9a-fA-F]{2}(?![0-9A-Za-z])")
# A line of encoded characters and spaces only, for the squeezed pass: hex or base64, any width.
_SQUEEZE_LINE = re.compile(r"[ \t]*[A-Za-z0-9+/=_-]+(?:[ \t]+[A-Za-z0-9+/=_-]+)*[ \t]*")
_HEX_ONLY = re.compile(r"[0-9a-fA-F]+")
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
    out = bytearray()
    for tok in rest.split():
        if tok.startswith("|") or not _HEX_TOKEN.fullmatch(tok) or len(out) >= 64:
            break  # the text column, or past what a dump line holds
        out += bytes.fromhex(tok)
    return bytes(out) if out else None


# A field of `od -c`, right-aligned in 4 columns: 4 spaces (a space), an escape, or a character. A byte
# no character names is a bare octal number in GNU od (`345 214 227` for 北: i18n-01 on pi in Linux, Nov
# 30), a backslash one in others; BSD od prints a character beyond ASCII whole, `**` for its other bytes.
_OD_FIELD = re.compile(r" {4}| {1,3}(\\[0-7]{1,3}|\\[ntrvfab]|[0-3][0-7]{2}|\*\*|\S)")


def _od_c(line: str) -> bytes | None:
    """The bytes an `od -c` line shows, or None: an offset (or none, `od -An -c`), then a field per
    byte, right-aligned in 4 columns (4 spaces: a space); at least 4 without one."""
    m = _OD_C.search(line)
    if m and m.start() <= 40:
        rest, bare = line[m.end() + 1:], False
    elif line.startswith("   ") and line.strip():
        # BSD od pads where the 7-digit offset and its space would be; GNU od starts the fields.
        rest, bare = (line[8:] if line.startswith(" " * 8) else line), True
    else:
        return None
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


def _byte_row(line: str) -> tuple[list[str], str | None] | None:
    """(the byte fields, the text column or None) of a dump line in any layout (_ROW_FIELDS), or None."""
    m = _ROW_FIELDS.match(line)
    if not m:
        return None
    rest = line[m.end():].strip()
    if not rest:
        col = None
    elif rest[0] in "|>" and len(rest) > 1:
        col = rest[1:-1] if rest[-1] in "|<" else rest[1:]
    else:
        col = rest
    return m.group(2).split(), col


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
        shown = lambda b: "".join(chr(x) if 32 <= x < 127 else "." for x in b)
        if cols and sum(shown(b) == c[:len(b)] for b, c in cols) < len(cols) / 2:
            continue  # the column shows other bytes: not this base
        return b"".join(got)
    return None


def _text(raw: bytes, cut_off: bool = False) -> str | None:
    """raw as text when it is text: valid UTF-8, nearly all of it printable. A dump's bytes (cut_off)
    may begin or end inside a character, dropped: `tail -c 200` began inside one (i18n-01 on pi, Nov 30).
    Base64 or hex may not: what decodes so with a word after it is not one block."""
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
    return s if printable >= 0.95 * len(s) else None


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
# and `cat -v`'s M-\ and M-" are escaped.
_BYTE_TOKENS = [
    (r"M-\^(?:\\\\|[@-_?])", lambda t: 0x80 | (0x7F if t[-1] == "?" else ord(t[-1]) - 64)),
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
]
# Between two byte escapes, a line `sed -n l` or quoted-printable wrapped (a character's bytes may
# be split over it): nothing of the text's.
_JOIN = r"\\\n|=\r?\n|\\\\\\n|=(?:\\r)?\\n"
_ESCAPE = re.compile("|".join(f"(?P<b{i}>{rx})" for i, (rx, _) in enumerate(_BYTE_TOKENS))
                     + "|" + "|".join(f"(?P<c{i}>{rx})" for i, (rx, _) in enumerate(_CHAR_TOKENS))
                     + f"|(?P<j>{_JOIN})")
_ANY_ESCAPE = re.compile(r"M-|\\[0-3xuU]|%[0-9a-fA-F]{2}|=[0-9A-F]{2}|&#")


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
    decodes to text: printable, with a character past ASCII or 4 escapes at least (a lone %20 or
    =3D is left as it is)."""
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
        if not out.isprintable() or not (any(ord(c) > 127 for c in out) or len(tokens) >= 4):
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
    """text with each run of escapes decoded, or None: there are none."""
    if not _ANY_ESCAPE.search(text):
        return None
    runs = list(_runs(text))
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
    return col[:-1] if col[-1:] in "|<" else col


def blocks(text: str) -> list[tuple[int, int, str]]:
    """(start, end, decoded text) of each encoded block in text that decodes to text."""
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

    def free(a: int, b: int) -> bool:
        return not any(a < y and x < b for x, y in taken)

    # Plain hex and base64 that `xxd -p` and `base64` wrap over lines: whole lines of it are one block.
    for parse, decode in ((lambda l: l.strip() if _PLAIN_HEX_LINE.fullmatch(l.strip()) else None,
                           lambda s: bytes.fromhex(s) if len(s) % 2 == 0 else None),
                          (lambda l: l.strip() if _B64_LINE.fullmatch(l.strip()) else None, _b64)):
        for start, end, parts in runs(parse):
            if len(parts) > 1 and free(start, end) and (raw := decode("".join(parts))) and (s := _text(raw)):
                out.append((start, end, s))
                taken.append((start, end))
    # Inline: a run in a line of other text.
    for rx, decode in ((_PLAIN_HEX, bytes.fromhex), (_B64_RUN, _b64)):
        for m in rx.finditer(text):
            if free(m.start(), m.end()) and (raw := decode(m.group())) and (s := _text(raw)):
                out.append((m.start(), m.end(), s))
                taken.append((m.start(), m.end()))
    # Hex bytes after a label, maybe wrapped: a run takes the place of the blocks it holds whole (a
    # wrapped line read as a bare dump on its own holds only part of the secret).
    for rx, decode in ((_DECIMAL, lambda d: bytes(int(x) for x in re.findall(r"\d+", d))),
                       (_SPACED_HEX, lambda h: bytes.fromhex("".join(h.split()))),
                       (_0X_HEX, lambda h: bytes(int(x, 16) for x in re.findall(r"0[xX]([0-9a-fA-F]{2})", h)))):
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

    run: list = []
    for item in [*lines, (len(text), len(text), "")]:
        if item[2].strip() and _SQUEEZE_LINE.fullmatch(item[2]):
            run.append(item)
            continue
        for lo, hi in ((0, 0), (0, 1), (1, 0), (1, 1), (0, 2), (2, 0)):
            group = run[lo:len(run) - hi]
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
    for start, end, parts in runs(_text_column):
        if len(parts) > 1 and free(start, end) and len(joined := "".join(parts)) >= 16:
            out.append((start, end, joined))
            taken.append((start, end))
    return sorted(out)


def encoded(text: str, depth: int = 2) -> list[tuple[int, int, str]]:
    """blocks(text), and in text that is a JSON document (Codex's command output is JSON in a text
    field), the blocks in each of its strings, at the place their JSON-escaped form sits in text."""
    out: list[tuple[int, int, str]] = []
    if depth and text.lstrip()[:1] in "{[" and len(text) >= 40:
        import json

        try:
            doc = json.loads(text)
        except ValueError:
            return blocks(text)
        todo, strings = [doc], []
        while todo:
            x = todo.pop()
            if isinstance(x, dict):
                todo += x.values()
            elif isinstance(x, list):
                todo += x
            elif isinstance(x, str) and len(x) >= 20:
                strings.append(x)
        for s in strings:
            for a, b, d in encoded(s, depth - 1):
                form = json.dumps(s[a:b], ensure_ascii=False)[1:-1]
                at = text.find(form)
                if at >= 0 and not any(x <= at < y for x, y, _ in out):
                    out.append((at, at + len(form), d))
    # Read as it is too: a JSON document's own text, a dump that is not in one.
    out += [b for b in blocks(text) if not any(x < b[1] and b[0] < y for x, y, _ in out)]
    return out
