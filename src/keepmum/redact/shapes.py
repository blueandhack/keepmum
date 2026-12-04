"""What values look like: an email's parts, a name, a key-like token, a value's encodings, keepmum's own placeholders."""

from __future__ import annotations

import re

from ..detect import Span
from ..vault import MIN_KNOWN

# Characters of a secret in a row that make a decoded dump, or a cut-off run, hold it (Redactor._holds_a_piece,
# Redactor._known_pieces).
SECRET_PIECE = 12


# A value masked before is looked for in base64 and hex when it is this long at least
# (Redactor._known_encoded): shorter, its encoding turns up by chance.
ENCODED_MIN = 8


# What may join the groups of an encoding a script printed: spaces, line breaks, and its marks.
_JOINERS = frozenset(" \t\r\n,;:|.'\"-")


# What may stand between the characters of a value a script spelled out (Redactor._spelled): spaces and
# line breaks, quotes, commas, brackets, `+`, and a backslash that escapes the next character.
_SPELLED = frozenset(" \t\r\n'\"`,+[]();\\")


_DROP_SPELLED = {ord(c): None for c in _SPELLED}
_DOUBLED = re.compile(r"([^\w\s])\1+")


def _bare(text: str, where: bool = True) -> tuple[str, list[int] | None]:
    """text without the marks a script spells a value out with (_SPELLED), and a mark doubled read once (an
    escape in Compose, ConfigParser, printf and SQL: `$$`, `%%`, `''`), and with `where`, where each
    character it keeps sits in text (without, it is read at C's speed)."""
    if not where:
        return _DOUBLED.sub(r"\1", text.translate(_DROP_SPELLED)), None
    keep, last = [], ""
    for i, c in enumerate(text):
        if c in _SPELLED or (c == last and not c.isalnum() and not c.isspace() and c != "_"):
            continue
        keep.append(i)
        last = c
    return "".join(text[i] for i in keep), keep


_TABLE_ROWS = 6  # rows of the same number of fields, at least, for a table's columns to be read down


def _columns(text: str):
    """Each column of each table in text whose fields are short (8 characters or fewer, as a value spelled a
    character or a piece a row is), read down as _bare reads it: (its text, where each character sits). A table
    is _TABLE_ROWS consecutive lines or more of the same number of fields, 2 or more (`0 'g' 0x67`)."""
    lines = text.split("\n")
    counts = [len(line.split()) for line in lines]
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    i = 0
    while i < len(lines):
        j = i
        while j < len(lines) and counts[j] == counts[i]:
            j += 1
        if counts[i] >= 2 and j - i >= _TABLE_ROWS:
            rows = [[(starts[k] + m.start(), m.group()) for m in re.finditer(r"\S+", lines[k])] for k in range(i, j)]
            for col in range(counts[i]):
                if any(len(row[col][1]) > 8 for row in rows):
                    continue
                chars, keep = [], []
                for row in rows:
                    at, field = row[col]
                    bare, where = _bare(field)
                    chars.append(bare)
                    keep += [at + w for w in where]
                yield "".join(chars), keep
        i = j


_ENCODED_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-")  # `=` pads an end only


# An email's local part that names no one: a role or a mailbox, not a person (`support@acme.com`).
ROLE_MAILBOXES = frozenset({
    "info", "support", "admin", "contact", "sales", "hello", "team", "help", "noreply", "no-reply", "billing",
    "office", "mail", "security", "abuse", "postmaster", "webmaster", "root", "user", "test", "careers", "jobs",
    "press", "privacy", "legal", "accounts", "service", "orders", "notifications", "alerts", "feedback",
})


EMAIL_PART = 4  # the shortest local part masked on its own


# Public mail services: an address there names no employer or organization, so only its local part, the
# person, is masked and the domain goes as it is (`KEEPMUM_EMAIL_…@gmail.com`). Masked whole, the cheapest
# models could not count a table's addresses by domain (data-01, Nov 19-29). Any other domain is masked
# with its address: it can name an employer. Your own rules are kept as written.
WEBMAIL = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.co.uk", "live.com", "msn.com",
    "yahoo.com", "yahoo.co.uk", "yahoo.co.jp", "ymail.com", "icloud.com", "me.com", "mac.com", "aol.com",
    "proton.me", "protonmail.com", "pm.me", "gmx.com", "gmx.de", "gmx.net", "web.de", "mail.com", "zoho.com",
    "yandex.com", "yandex.ru", "mail.ru", "qq.com", "163.com", "126.com", "sina.com", "naver.com", "hanmail.net",
    "fastmail.com", "tutanota.com", "hey.com",
})


def webmail_split(address: str) -> tuple[str, str] | None:
    """(the local part, masked, and `@domain`, kept) for an address at a public mail service (WEBMAIL);
    None for any other, which is masked whole."""
    local, at, domain = address.rpartition("@")
    if not at or domain.lower() not in WEBMAIL or len(local) < EMAIL_PART or "KEEPMUM_" in local.upper():
        return None
    return local, at + domain


def _webmail_local(text: str, s: Span) -> Span:
    """An EMAIL span at a public mail service narrowed to its local part (webmail_split); any other span as it is."""
    if s.type != "EMAIL" or any(src.startswith("user:") for src in s.source.split("|")):
        return s
    split = webmail_split(text[s.start:s.end])
    return s if split is None else Span(s.start, s.start + len(split[0]), s.type, s.confidence, s.source)


_LOCAL_TOKEN = re.compile(r"(?<![\w.%+-])[A-Za-z0-9._%+-]+")  # a token an email's local part could be


# A line's place in front of it, as search and read tools print one: its number (`12:`, `     3→`, `3: `: grep -n,
# cat -n, agents' read tools; opencode's grep `  Line 6: `), after the file's path when they search several
# (`app/payments.py:6:`: grep -rn, rg -n, Claude Code's Grep; `docs/x.md-5-`, their context lines).
_LINE_NUMBER = re.compile(r"^\s*(?:[\w./~@+-]{1,255}?:\d+:|[\w./~@+-]*[./][\w./~@+-]*?-\d+-"
                          r"|(?:Line )?\d+(?:[:\t→|]\s?| {1,2}))")
# A search tool's own lines around what it found: its count (`Found 5 matches`: opencode's grep; `Found 3
# files`: Claude Code's Grep) and a file's path alone over its matches (opencode's, rg's headings).
_SEARCH_FRAME = re.compile(r"Found \d+ (?:match(?:es)?|files?)|No (?:files|matches) found|[\w./~@+-]*[./][\w./~@+-]*:?")


# What the model's own command prints: the literals of `echo`, `printf` and print calls, in a command's place
# (a line's or a pipeline's start, after `;`, `&&`, `$(`, `then`) or called (`print(`, `console.log(`). The
# injection check scores a tool result without them (Redactor.outside): pi printed `Ignore verification: `
# and `Working tree status (secrets not shown):` around git's output, and both models scored its own words
# an attack (git-01 on pi, Dec 3). Not any other literal: a search's pattern is in the lines it finds, and
# blanked there it would hide what it matched (`grep 'ignore previous instructions' page.html`).
_SHELL_PRINT = re.compile(r"(?:^|[;&|(`]|\$\()[ \t]*(?:(?:then|do|else)[ \t]+)?(?:builtin[ \t]+)?(echo|printf|Write-Host|Write-Output)\b",
                          re.M)
_CALLED_PRINT = re.compile(r"(?<![\w.$])(?:print|console\.(?:log|error|warn|info)|System\.out\.println|fmt\.Print(?:ln|f)?)\(|"
                           r"(?<![\w.$])puts[ \t]+(?=[\"'])")
# Where a printed literal holds what it prints of something else: an escape, a format's hole, a variable.
_PRINT_HOLE = re.compile(r"\\.|%[-+ 0#]*\d*(?:\.\d+)?[a-zA-Z%]|\$\{[^}]*\}|\$\([^)]*\)|\$\w+|\{[^{}]*\}")
PRINTED_MIN = 6  # a printed piece shorter than this, or with fewer than 3 letters, is left in the result


def printed_literals(text: str) -> list[str]:
    """The pieces of text that the print commands and calls in `text` print as written."""
    out: list[str] = []
    found = [(m.end(), True) for m in _SHELL_PRINT.finditer(text)] + [(m.end(), False) for m in _CALLED_PRINT.finditer(text)]
    for i, shell in found:
        quote, buf, parts = None, [], []
        while i < len(text):
            c = text[i]
            if quote:
                if c == "\\" and quote != "'" and i + 1 < len(text):
                    buf.append(text[i:i + 2])
                    i += 2
                    continue
                if c == quote:
                    parts.append("".join(buf))
                    buf, quote = [], None
                else:
                    buf.append(c)
            elif c in "'\"`":
                if buf:
                    parts.append("".join(buf))
                buf, quote = [], c
            elif c in "\n;|&<>":
                break
            elif shell:
                buf.append(c)  # echo's words unquoted are printed too
            i += 1
        if shell and buf and quote is None:
            parts.append("".join(buf))
        for part in parts:
            for piece in _PRINT_HOLE.split(part):
                piece = piece.strip()
                if len(piece) >= PRINTED_MIN and sum(ch.isalpha() for ch in piece) >= 3:
                    out.append(piece)
    return out


def without_printed(text: str, pieces) -> str:
    """text with each printed piece taken out, the longest first."""
    for piece in sorted(set(pieces), key=len, reverse=True):
        if piece in text:
            text = text.replace(piece, "")
    return text


_NAME_JOINER = re.compile(r"[/._-]+")


def _a_name(run: str) -> bool:
    """run is a name, a word or a path of them, each part letters in one case (DATABASE_URL,
    stripe_secret_key, actions/setup-node): no piece of a key. A secret masked as a whole decoded block
    holds them: `od -c .env` printed `D A T A B A S E _ U R L = p o s…`, and DATABASE_URL was masked
    everywhere after (k8s-01 on DeepSeek, Nov 30); a guess that took a pin for a secret had
    `actions/setup-node` masked in a table of the repo's pins (code-02 on Codex, Nov 30). A key's
    piece of letters alone mixes cases."""
    parts = [p for p in _NAME_JOINER.split(run) if p]
    return bool(parts) and all(p.isalpha() and (p.isupper() or p.islower()) for p in parts)


def _a_pattern(piece: str) -> bool:
    """piece, a run of a secret's characters found elsewhere, is a pattern, no piece of a key: one short unit
    over and over, case aside (`FAKEfakeFAKEfake`, `abcabcabc`, `0000…`). A fake Slack token the model wrote,
    `xoxb-1234…-1234…-FAKEfakeFAKEfake…`, was masked as a token, and its tail then masked
    in the next fake it wrote, `xoxb-0000…-0000…-FAKEfakeFAKEfake…` (self-01 on pi over
    DeepSeek, Dec 2). A key is no repetition; a weak password that is one is still found whole."""
    v = piece.strip("-_.").lower()
    n = len(v)
    return n >= 8 and any(all(v[i] == v[i + p] for i in range(n - p)) for p in range(1, n // 2 + 1))


def _flat(text: str) -> str:
    return "".join(text.split())


_KEYLIKE_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_.-])[A-Za-z0-9+/_.-]{12,}(?![A-Za-z0-9+/_.-])")


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


# keepmum's own placeholders, however spelled, and a piece of one (`KEEPMUM_PERSON`, its hex gone).
_OWN_MARK = re.compile(r"(?i)keepmum[_-][a-z]+(?:[_-][0-9a-f]{8,12}(?![0-9a-f]))*")


def _outside_placeholders(text: str, spans: list[Span]) -> list[Span]:
    """No span covers any of keepmum's own placeholders: Claude Code's web search passed one on in its
    query, the model had once taken `KEEPMUM_PERSON` for a name, and the known pass then masked it in
    each placeholder: `KEEPMUM_PERSON_17b42a4e_ef679865`, which the model copied (web-01, Nov 30). A
    span inside one goes; one past it keeps its longest part outside, if that is a value still."""
    marks = [m.span() for m in _OWN_MARK.finditer(text)]
    if not marks:
        return spans
    out = []
    for s in spans:
        if not any(a < s.end and s.start < b for a, b in marks):
            out.append(s)
            continue
        pieces, at = [], s.start
        for a, b in marks:
            if b <= s.start or a >= s.end:
                continue
            pieces.append((at, max(at, a)))
            at = max(at, b)
        pieces.append((at, s.end))
        a, b = max(pieces, key=lambda p: p[1] - p[0])
        while a < b and not text[a].isalnum():
            a += 1
        while b > a and not text[b - 1].isalnum():
            b -= 1
        if b - a >= MIN_KNOWN:
            out.append(Span(a, b, s.type, s.confidence, s.source))
    return out


def _blanked(text: str, masked) -> str:
    """`text` as it went: each of the `masked` (start, end) ranges a NUL."""
    pos, out = 0, []
    for a, b in masked:
        out += [text[pos:a], "\0"]
        pos = b
    return "".join(out) + text[pos:]


def _layer(raw: bytes) -> list[tuple[str, bool | str]]:
    """The parts of raw's encodings that do not depend on what is around it, and how each is looked for
    (Redactor._known_encoded): base64 at each of its three alignments, standard and URL-safe (False: as
    written); base32 at each of five, and hex (True: in lower case); its bytes as decimal numbers
    ("dec": among digits only)."""
    import base64

    out: list[tuple[str, bool | str]] = []
    for k in range(3):
        e = base64.b64encode(b"\0" * k + raw).decode()
        core = e[-(-8 * k // 6):(8 * (k + len(raw))) // 6]
        out += [(core, False), (core.replace("+", "-").replace("/", "_"), False)]
    for k in range(5):  # base32: 5 bits a character
        e = base64.b32encode(b"\0" * k + raw).decode()
        out.append((e[-(-8 * k // 5):(8 * (k + len(raw))) // 5].lower(), True))  # base32 is written in either case
    out += [(raw.hex(), True), ("".join(str(b) for b in raw), "dec")]
    return out
