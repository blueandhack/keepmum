"""Where text holds encoded blocks, and what each decodes to (blocks, encoded)."""

from __future__ import annotations

import re

from .dumps import (
    _0X_HEX, _CHAR_REPR, _DECIMAL, _bits_row, _byte_lines, _byte_literals, _byte_row, _column_bytes, _counts,
    _dump_bytes, _od_c, _offset_rows, _record_runs, _row_bytes, _uu_line,
)
from .jsondoc import json_strings
from .listings import NUMBERED_TEXT_MIN, _LABEL, _lines, _text_column, _uncounted, _undecorated, _unnumbered, _unviewed, _viewed
from .text import _HEX_ONLY, _b32, _b64, _text
from .wraps import _SQUEEZE_LINE, _folded, _wraps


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
    # A file view, read as the file is: every line without its number (_viewed), not only a dump's. Its
    # numbers are no part of the file: what the lines with them were read as gives way (`xxd -i` numbered read
    # as bytes with the numbers among them, `xxd -b` as its text column alone).
    if (view := _viewed(text)) is not None:
        out = _read_also(text, out, *view, columns=spelled, prefer=True)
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


def _read_also(text: str, out: list, bare: str, keep: list[int], found: list | None = None, columns: bool = True,
               prefer: bool = False) -> list:
    """out with the blocks of bare (text undecorated; found, when given) that are not read already, in
    text's places; with prefer, a block of bare takes the place of those it holds whole, of its lines too."""
    for a, b, s in _blocks(bare, columns) if found is None else found:
        # A block of whole lines takes them whole, the marks before them too: what was read in the lines
        # as they are (a row's piece) is then inside it. It ends where its last character is: a table's
        # closing `|` after a value is no part of it (`| STRIPE_SECRET_KEY | <base64> |`, restored after a
        # YAML key, would bring it along).
        lo = keep[a] if a and bare[a - 1] != "\n" else text.rfind("\n", 0, keep[a]) + 1
        a, b = lo, keep[b - 1] + 1
        # With prefer, what was read of its lines is inside it: from the first line's start to the last's end.
        la, lb = (text.rfind("\n", 0, a) + 1, (text.find("\n", b) + 1 or len(text) + 1) - 1) if prefer else (a, b)
        inside = [blk for blk in out if la <= blk[0] and blk[1] <= lb]
        if (not prefer and any(blk[:2] == (a, b) for blk in inside)) or any(blk[2] == s for blk in inside) \
                or any(x < b and a < y for x, y, d in out if (x, y, d) not in inside):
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

    # Rows whose offsets count their bytes, however the offset is written (`  0| 071 …`): a row read above with its
    # offset among its bytes gives way.
    # And a byte a line, a counter on each, in columns of any layout (`off=00 byte=0x47 char=G`, `xxd -c1`), and a
    # byte a record, records listed on a line (`[(0, 71, 'G'), …]`).
    for start, end, s in [*_offset_rows(lines), *_byte_lines(lines), *_record_blocks(lines)]:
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


def encoded(text: str, depth: int = 2) -> list[tuple[int, int, str]]:
    """blocks(text), and in text that is a JSON document (Codex's command output is JSON in a text
    field, agy's is Go's JSON), the blocks in each of its strings, at the place they are written in text."""
    out: list[tuple[int, int, str]] = []
    if depth and text.lstrip()[:1] in "{[" and len(text) >= 40:
        import json

        try:
            json.loads(text)
        except (ValueError, RecursionError):
            return blocks(text)
        for s, places in json_strings(text):
            for a, b, d in encoded(s, depth - 1):
                at, end = places[a][0], places[b - 1][1]
                if not any(x < end and at < y for x, y, _ in out):
                    out.append((at, end, d))
    # Read as it is too: a JSON document's own text, a dump that is not in one.
    out += [b for b in blocks(text) if not any(x < b[1] and b[0] < y for x, y, _ in out)]
    return out
