"""Escapes inline, read in place (view): `\\u5f20`, `%69`, `&#105;`, `\\345`, `cat -A`'s `M-e`, and what a
terminal shows as nothing (UTF-16's NULs, colour codes, zero-width characters)."""

from __future__ import annotations

import re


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
        # A quote, escaped, against a value on one side: awk's and printf's `\047` around what they print
        # (`\047postgres://orders:…@db\047`). Read as written, its digits ran into the value: a rule found no
        # word's start, and the password went out (k8s-01 on Codex, deepseek-v4-flash, Dec 5), and a key went
        # masked with the `047` before it.
        quote = (len(out) == 1 and out in "'\"`" and text[a] != "="
                 and ((a > 0 and text[a - 1].isalnum()) or (b < len(text) and text[b].isalnum())))
        # Printable, line breaks and tabs aside: a file's lines escaped end each in one (`\\u000a`, `%0A`,
        # `&#10;`, `\\012`), and one voided the whole run: a .env line so escaped went out as it was
        # (e2e/transforms.py, Dec 5).
        if (not all(c.isprintable() or c in "\n\t\r" for c in out) or not out.strip()
                or not (any(ord(c) > 127 for c in out) or len(tokens) >= 4 or inside or quote)):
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
