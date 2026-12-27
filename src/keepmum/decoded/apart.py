"""Text a script printed taken apart, a character or a few at a time, put together again: in its place for the
injection check (together), and as the runs that hold it for masking (apart)."""

from __future__ import annotations

import re

# agy printed a README as `[list(line[:30]) for line in f]`, numbered (local-02, Dec 5): its short lists were read as a
# binary file's, `[data]`, and brackets and numbers stood between the others. km5 scored that 0.987 and the second model
# 0.00001, so the hit was set aside; put together, 0.9999996 and 0.9995 (Dec 27).
APART_MIN = 16  # pieces in a text, at least, for any of it to be put together
SAID_MIN = 12  # letters in words that the pieces spell, at least: an SVG's path and a table of numbers spell none
RUN_LETTERS = 3  # letters in a row of separated characters, at least
RUN_MIN = 6     # pieces with a separator between them, in a row, at least
PIECE_MAX = 12  # characters of a piece, where every piece is as long (`textwrap`, `s[i:i+3]`)

_ESCAPE = r"\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[^ux\n])"
# A quoted character: any one between its quotes, a quote too (`'''`, Go's and a shell's).
_ONE = re.compile(rf"(?<![\w\\])[bu]?(?:'({_ESCAPE}|[^\\\n])'|\"({_ESCAPE}|[^\\\n])\")(?!\w)")
_FEW = re.compile(rf"(?<![\w\\])[bu]?(?:'((?:{_ESCAPE}|[^'\\\n]){{1,{PIECE_MAX}}})'|\"((?:{_ESCAPE}|[^\"\\\n]){{1,{PIECE_MAX}}})\")(?!\w)")
# Between two pieces: a list's marks, white space, and numbers (a counter, a character's code), no word.
_GAP = re.compile(r"(?:[\s,;|()\[\]{}:=>.+\u2192-]|(?<!\w)(?:0x[0-9a-fA-F]{1,6}|\d{1,8})(?!\w)){0,60}")
_BEFORE = re.compile(r"(?:(?<=\n)|\A)[ \t]*(?:\d{1,8}[ \t]*[:.)|\t\u2192-]?[ \t]*)?[(\[{]*(?:\d{1,8}[ \t]*(?:[:,=]|=>)[ \t]*)?\Z|[(\[{]+\Z")
_AFTER = re.compile(r"[ \t]*[,;]?[ \t]*[)\]}]*")
_SAID = {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}

# Characters with the same separator between them, one to three marks or spaces: `I,g,n`, `I | g | n`, `[I][g][n]`.
_SEPARATED = re.compile(rf"(?<![^\s(\[{{<'\"|=:>])(\S)((?:[^\w\n]|_){{1,3}})(?=[^\n]\2)(?:[^\n]\2){{{RUN_MIN - 2},}}[^\n]?")

# A character a line: numbers before it maybe (`0: I`, `[0] => I`, `0 73 I`), its code after it maybe.
_NUMBER = r"[\[(]?(?:0x[0-9a-fA-F]{1,6}|\d{1,8})[\])]?"
_COUNTED = rf"[ \t]*(?:{_NUMBER}(?:[ \t]*(?:=>|[:=|,.\u2192-])[ \t]?|\t|[ ]{{1,4}})){{0,2}}"
_CODE = r"(?:[ \t]+(?:0x[0-9a-fA-F]{1,6}|\d{2,7}))?[ \t]*\r?"
_LINE, _BLANK = re.compile(rf"{_COUNTED}([^\n]){_CODE}"), re.compile(rf"{_COUNTED}{_CODE}")  # a space cut off a line's end


def _unquoted(raw: str) -> str:
    def one(m: re.Match) -> str:
        c = m.group()[1:]
        return chr(int(c[1:], 16)) if c[0] in "ux" else _SAID.get(c, c)

    return re.sub(_ESCAPE, one, raw)


def _piece(m: re.Match) -> str:
    return _unquoted(m.group(1) if m.group(1) is not None else m.group(2))


def _runs(text: str, pattern: re.Pattern) -> list[list[re.Match]]:
    """The quoted pieces of text, each run of them with nothing but marks and numbers between."""
    out: list[list[re.Match]] = []
    for m in pattern.finditer(text):
        if out and _GAP.fullmatch(text, out[-1][-1].end(), m.start()):
            out[-1].append(m)
        else:
            out.append([m])
    return out


def _said(text: str, run: list[re.Match]) -> str:
    """What a run of pieces spells: a list that ends where another begins ends a line."""
    parts = [_piece(run[0])]
    for a, b in zip(run, run[1:]):
        gap = text[a.end():b.start()]
        if (re.search(r"[)\]}]\s*,?\s*(?:\d+[^\w\n]*)?[(\[{]", gap) and not parts[-1].endswith(("\n", " "))
                and not _alone(text, a, b)):
            parts.append("\n")
        parts.append(_piece(b))
    return "".join(parts)


def _alone(text: str, a: re.Match, b: re.Match) -> bool:
    """Whether each of two pieces is alone in its brackets (`(0, 'I'), (1, 'g')`, `['I']['g']`): a record, no line."""
    before = text[:a.start()][-24:]
    after = text[b.end():b.end() + 24]
    return bool(re.search(r"[(\[{][^'\"()\[\]{}\n]*\Z", before) and re.match(r"[^'\"()\[\]{}\n]*[)\]}]", after))


def _of_a_width(run: list[re.Match]) -> bool:
    """Whether a run of quoted pieces is a text cut every few characters: all as long, but the last."""
    lengths = [len(_piece(m)) for m in run]
    return len(run) >= 4 and lengths[0] >= 2 and len(set(lengths[:-1])) == 1 and lengths[-1] <= lengths[0]


def _quoted(text: str) -> tuple[list[tuple[int, int, str]], int]:
    found, count = [], 0
    ones = _runs(text, _ONE)
    if sum(map(len, ones)) >= APART_MIN:
        runs = [r for r in ones if len(r) >= 2]
    else:
        runs = [r for r in _runs(text, _FEW) if _of_a_width(r)]
    for run in runs:
        a, b = run[0].start(), run[-1].end()
        if (m := _BEFORE.search(text, max(0, text.rfind("\n", 0, a) + 1, a - 40), a)) is not None:
            a = m.start()
        found.append((a, _AFTER.match(text, b).end(), _said(text, run)))
        count += sum(len(_piece(m)) for m in run)
    return found, count


def _separated(text: str) -> tuple[list[tuple[int, int, str]], int]:
    found, count = [], 0
    for m in _SEPARATED.finditer(text):
        step = 1 + len(m.group(2))
        said = m.group()[::step]
        if sum(c.isalpha() for c in said) >= RUN_LETTERS and sum(c.isalnum() for c in said) * 2 >= len(said):
            found.append((m.start(), m.end(), said))
            count += len(said)
    return found, count


def _a_line_each(text: str, least: int = APART_MIN) -> tuple[list[tuple[int, int, str]], int]:
    found, count, run, at = [], 0, [], 0

    def close() -> None:
        nonlocal count
        while run and run[-1][2] == " ":
            run.pop()
        if len(run) >= least and 2 * sum(c != " " for _, _, c in run) >= len(run):
            found.append((run[0][0], run[-1][1], "".join(c for _, _, c in run)))
            count += len(run)
        run.clear()

    for line in text.split("\n"):
        m = (_LINE.fullmatch(line) or _BLANK.fullmatch(line)) if len(line) <= 40 else None
        if m is None or (not run and not line.strip()):
            close()
        else:
            run.append((at, at + len(line), m.group(1) if m.re is _LINE else " "))
        at += len(line) + 1
    close()
    return found, count


_WORDS = re.compile(r"[a-z]{3,}|[A-Z][a-z]{2,}|[A-Z]{3,}|[^\W\d_a-zA-Z]+")


def _spells(said: str) -> bool:
    return sum(map(len, _WORDS.findall(said))) >= SAID_MIN


def together(text: str) -> str | None:
    """text with what a script took apart put together: quoted pieces in a list (`['I', 'g', …]`), characters with a
    separator between them, a character a line. None when nothing in it is."""
    changed = False
    for find in (_quoted, _separated, _a_line_each):
        found, count = find(text)
        if count < APART_MIN or not _spells("\n".join(said for _, _, said in found)):
            continue
        for a, b, said in reversed(found):
            text = text[:a] + said + text[b:]
        changed = True
    return text if changed else None


SECRET_MIN = 8  # characters that a run spells, at least, for a secret to be looked for in it


def apart(text: str, depth: int = 2) -> list[tuple[int, int, str]]:
    """(start, end, what it spells) of each run of pieces in text, words or not: a GitHub token joined with commas, or
    in a list node printed six a line, went out as it was (Dec 27). In text that is a JSON document (Codex's and agy's
    command output), the runs in each of its strings too, at the place they are written in text. Runs may overlap: one
    line of separated characters, and it with the lines after it that a width cut."""
    out: list[tuple[int, int, str]] = []
    if depth and text.lstrip()[:1] in ("{", "[") and '"' in text:
        import json

        from .jsondoc import json_strings

        try:
            json.loads(text)
        except (ValueError, RecursionError):
            pass
        else:
            for s, places in json_strings(text):
                out += [(places[a][0], places[b - 1][1], said) for a, b, said in apart(s, depth - 1)]
    ones = [run for run in _runs(text, _ONE) if len(run) >= SECRET_MIN]
    few = [run for run in _runs(text, _FEW) if _of_a_width(run)]
    out += [(run[0].start(), run[-1].end(), _said(text, run)) for run in ones + few]
    rows = []
    for m in _SEPARATED.finditer(text):
        said = m.group()[::1 + len(m.group(2))]
        if 2 * sum(c.isalnum() for c in said) >= len(said):
            rows.append((m.start(), m.end(), said))
    out += rows + _wrapped(text, rows) + _a_line_each(text, SECRET_MIN)[0]
    return sorted({run for run in out if len(run[2]) >= SECRET_MIN})


def _wrapped(text: str, rows: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Rows of separated characters, one after another and as long but the last, as the one text a width cut."""
    out, run = [], []
    for row in [*rows, None]:
        if row and run and len(row[2]) <= len(run[0][2]) == len(run[-1][2]) and not text[run[-1][1]:row[0]].strip(" \t\r\n,|"):
            run.append(row)
            continue
        if len(run) > 1:
            out.append((run[0][0], run[-1][1], "".join(said for _, _, said in run)))
        run = [row]
    return out
