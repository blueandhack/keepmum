"""Union spans from all layers. When in doubt, redact: overlaps merge into the widest span."""

from __future__ import annotations

import re

from . import PRIORITY, Span

# The detectors that guess: the model, entropy, a generic `name = value` or `--name value` for any
# name that sounds secret, and prose that names a key or password before a value ("the old key is
# revoked/disabled", in a runbook the model wrote: rotate-01 on opencode, Nov 23). A format rule (`ghp_…`, `sk_live_…`, `AKIA…`) knows, and so do a block
# whose decoded text a format rule matched (`decoded`) and a value masked before (`known`). Guesses are
# right most of the time and wrong on ids, hashes, images and patterns: each of the 13 false masks the
# live runs of Nov 22-23 found. A guess never hides an exact find, or stands in for it: where both
# found a value, the exact find's span is the one masked.
GUESSING = frozenset({"pf-serve", "rules:entropy", "rules:secret-assignment", "rules:secret-flag",
                      "rules:key-in-prose", "rules:password-in-prose"})


def guessed(span: Span) -> bool:
    """Only guessers found it: no format rule, and not a value masked before (`known`)."""
    return set(span.source.split("|")) <= GUESSING


def merge(spans: list[Span]) -> list[Span]:
    """Merge overlapping spans; the result keeps the highest-priority type and confidence."""
    out: list[Span] = []
    for s in sorted(spans, key=lambda s: (s.start, -s.end)):
        if out and s.start < out[-1].end:
            cur = out[-1]
            sources = cur.source if s.source in cur.source.split("|") else f"{cur.source}|{s.source}"
            out[-1] = Span(
                cur.start,
                max(cur.end, s.end),
                min(cur.type, s.type, key=PRIORITY.__getitem__),
                max(cur.confidence, s.confidence),
                sources,
            )
        else:
            out.append(s)
    return out


def narrow(spans: list[Span], text: str) -> list[Span]:
    """Before merging, the overlaps that should not merge into the widest span: a generic match that
    only adds a line's `$` to a token a format rule found, and a URL flagged for the value in it."""
    spans = _line_end_marks(spans, text)
    return _narrow_urls(_guess_around_rule(_trailing_dollar(_guessed_addresses(spans, text), text), text))


# `cat -A`'s (and `cat -e`'s, `sed -n l`'s) mark at a line's end: `$`, after `^M` where the line ended \r\n.
# Its line ends as text does, or as JSON writes it (`\\r\\n`, at any depth).
_MARKED_END = re.compile(r"\$(?=\r?\n|(?:\\+r)?\\+n|$)")
# A CR as `cat -A` shows it (`^M`), or `sed -n l` (`\r`, in JSON text `\\r`), just before a line's mark.
_CR_SHOWN = re.compile(r"(?:\^M|(?<!\\)\\{1,2}r)$")
# Where `sed -n l` (or a shell's continuation) wrapped a line: `\` at its end, as text writes it or JSON does
# (`\\` and `\n`). Nothing of the value's: the value reads joined across it.
WRAP = re.compile("|".join(re.escape(w) for w in ("\\\r\n", "\\\n", "\\\\\\r\\n", "\\\\\\n")))


def unwrapped(value: str) -> str:
    """value as it reads, the lines `sed -n l` wrapped inside it joined again."""
    return WRAP.sub("", value) if "\\" in value else value


def _line_end_marks(spans: list[Span], text: str) -> list[Span]:
    """Each span without the mark `cat -A` ends a line with, where the text's lines end so (two at least): a
    rule took `ADMIN_PASSWORD=<value>$` (val-03 on opencode, Dec 4), and the model ran its span over a key's
    `^M$` (crypto-01 on agy, Dec 4): masked with the mark, the value restored wrong and the line's end was
    hidden. A value's own `$` before the mark stays (`pa$$$`: only the last is the line's)."""
    ends = {m.start() for m in _MARKED_END.finditer(text)}
    if not ends:
        return spans
    # One mark is enough after a line `sed -n l` wrapped inside the span: it ends every line it prints with `$`,
    # or `\` where it wraps one (a key printed so, its first line a `wc -c`'s: nb-01 on Codex, Dec 4).
    wrapped = len(ends) < 2
    out = []
    for s in spans:
        b = s.end
        if b - 1 in ends and (not wrapped or WRAP.search(text, s.start, b - 1)):
            b -= 1
            if m := _CR_SHOWN.search(text, s.start, b):  # the line's CR before it, as cat -A or sed -n l shows one
                b = m.start()
        out.append(Span(s.start, b, s.type, s.confidence, s.source) if s.start < b < s.end else s)
    return out


# Where an address can start: after the last separator before its @ (a sed's `s/`, `to:`, `val=`), or
# an escape's or short flag's letter (`\Q`).
_BEFORE_ADDRESS = re.compile(r".*(?:[/:=\s\"'<>(\[{|,;]|\\[A-Za-z])", re.S)


def _guessed_addresses(spans: list[Span], text: str) -> list[Span]:
    """An email the model found starts where an address can: the email rule will not start after
    `/` or `:` (a URL's user, `user:password@host`), so in `s/<email>/` or `to:<email>` only the model's
    span stands, and it took the `s/` with the address (a placeholder for both)."""
    out = []
    for s in spans:
        value = text[s.start:s.end]
        if s.type == "EMAIL" and guessed(s) and (at := value.find("@")) > 0 and (m := _BEFORE_ADDRESS.match(value, 0, at)):
            if m.end() < at:
                s = Span(s.start + m.end(), s.end, s.type, s.confidence, s.source)
        out.append(s)
    return out


# What a guess may add around a value a format rule found exactly, and still be about that value:
# the user and colon before a password, the host, port and database after it.
# Also `s/` of a sed expression (rotate-01), and a string literal's prefix: `b'sk_live_…'` in a Python
# script (rotate-01 on opencode, Nov 23).
# And a name and `=` or `: ` before it, a flag's too (`val=<email>`, `--to=<email>`, `email: <email>`: the
# model's span took the name with the address, data-01 on Codex, Dec 1), and the letter of an escape
# or short flag joined on (`\Q<key>`, `-p<password>`: rotate-01 on Codex, Dec 1). And a URL's scheme with
# the user, whole or cut short (`tgres://orders:`: an `od -c` row began inside `postgres`, k8s-01 on Claude
# Code, Dec 2): the model's span took them with the password, learned so, and the `.env` sent before changed.
_BEFORE = re.compile(r"(?:(?:[\w.+-]*://)?-{0,2}[\w.+%-]*[:=][ \t]*|s?[/|#]|[bBrRuUfF]{0,2}['\"])?(?:\\[A-Za-z]|(?<=[\\-])[A-Za-z])?")
# A line's `$` after it too, a grep anchor's or `cat -A`'s (`^WEBHOOK_SECRET=whsec_…$`: the model ran its span one
# past the key, long-01 and nb-01 on DeepSeek, Nov 30).
# `cat -A` of a connection string puts both after its password: `…@db.internal:5432/orders$` (k8s-01 on DeepSeek, Nov 30).
_AFTER = re.compile(r"(?:\\[A-Za-z])?(?:@(?:[\w.-]+(?::\d+)?(?:/[\w./-]*)?)?|[/|#]\w*/?|['\"])?(?:\$['\"]?)?")  # the @ alone too (git-01), a sed's /…/


# Line breaks as JSON text writes them: 1, 2, 4 or 8 backslashes, by how often it was escaped. Any other count has
# a backslash of the text's own before the break: a key `sed -n l` wrapped goes on after it (WRAP).
_ESCAPED_BREAK = re.compile(r"(?:(?:\\{8}|\\{4}|\\{1,2})[rn])+")


def _guess_around_rule(spans: list[Span], text: str) -> list[Span]:
    """A guess (the model, entropy) over a value a format rule found exactly, or over part of it,
    plus only the user and host around it, gives way to the rule's span. The model masked `<password>@db.internal:5432/orders`
    from a connection string whose password the connection-string rule had found (k8s-01, Nov 18):
    the placeholder stood for the host too, and the model could no longer say where the database is.

    So does one that runs out of a string literal the exact find fills (`'<key>','info'`): the quotes end
    the value, and what is past them is other text. Merged, the model's span hid `,'info'` with a Stripe key
    in pi's own script, under one placeholder (k8s-01 on pi, Dec 2). What the guess took past the quotes
    stays a guess of its own unless it has a public shape (rules.public_shape: `info`, a word).

    So does one that runs past an escaped line break right after the exact find (`npm_…\\n@acme:registry=…`, an
    `.npmrc` in JSON text: git-01 on agy over DeepSeek, Dec 26): the rule knows where the token ends, so the break is
    the text's. A password may hold a `\\n` of its own, and no format rule finds its end. What the model took past
    the break stays a guess of its own; what `name = value` took is only the next line.

    So does a value masked before (`known`) that crosses an exact find's edge: it was a guess once, and
    learned with its label (`token:ghp_`, the model's, from a `cut -c1-12`), it took the label with the
    whole token where both met, under one placeholder the agent then wrote back as `token: token:ghp_…`
    (multi-01 on Claude Code, Dec 3). One that holds the exact find whole stays: texts sent before had it."""
    exact = [s for s in spans if not guessed(s)]
    if not exact:
        return spans
    found = [e for e in exact if e.source != "known"]  # by a format rule, now
    out = []
    for s in spans:
        crosses = s.source == "known" and any(s.start < e.start < s.end < e.end or e.start < s.start < e.end < s.end
                                              for e in found)
        if not guessed(s) and not crosses:
            out.append(s)
            continue
        if crosses:
            # The rule knows where the key ends: what the old value has past that edge is other text
            # (`token:`, `Bearer `, `<token>`), its own span only if it is no word or label.
            from .rules import public_shape

            e = next(e for e in found if s.start < e.start < s.end < e.end or e.start < s.start < e.end < s.end)
            a, b = _trimmed(text, *((s.start, e.start) if s.start < e.start else (e.end, s.end)))
            if b - a >= 4 and not text[a:b].isalpha() and not _BEFORE.fullmatch(text, a, b) \
                    and not _AFTER.fullmatch(text, a, b) and not public_shape(text, a, b):
                out.append(Span(a, b, s.type, s.confidence, s.source))
            continue
        for e in exact:
            if not (s.start < e.end and e.start < s.end and (e.start, e.end) != (s.start, s.end)):
                continue
            lo, hi = min(s.start, e.start), max(s.end, e.end)
            left = _BEFORE.fullmatch(text, lo, e.start) is not None
            right = _AFTER.fullmatch(text, e.end, hi) is not None
            rest = []
            if not right and e in found and (br := _ESCAPED_BREAK.match(text, e.end, hi)):
                right = True
                if s.source != "rules:secret-assignment":
                    rest.append(_trimmed(text, br.end(), hi))
            q = text[e.end:e.end + 1]
            if q in ("'", '"') and text[e.start - 1:e.start] == q:  # the exact find fills a string literal
                if not left and text[e.start - 1] == q and s.start < e.start - 1:
                    left = True
                    rest.append(_trimmed(text, s.start, e.start - 1))
                if not right and hi > e.end:
                    right = True
                    rest.append(_trimmed(text, e.end + 1, hi))
            if left and right:
                from .rules import public_shape

                out += [Span(a, b, s.type, s.confidence, s.source) for a, b in rest
                        if b - a >= 4 and not public_shape(text, a, b)]
                break
        else:
            out.append(s)
    return sorted(out, key=lambda s: (s.start, -s.end))


_LITERAL_EDGE = " \t\r\n,;:)]}([{'\""


def _trimmed(text: str, a: int, b: int) -> tuple[int, int]:
    """text[a:b] without the marks a literal list puts between its items (`','`, `", "`)."""
    while a < b and text[a] in _LITERAL_EDGE:
        a += 1
    while b > a and text[b - 1] in _LITERAL_EDGE:
        b -= 1
    return a, b


def _trailing_dollar(spans: list[Span], text: str) -> list[Span]:
    """A generic `KEY=value` match that runs one `$` past a token a format rule found whole gives
    way to that token. `sed -n l` and `cat -A` end each line with `$`, and so does a grep anchor
    (`^GITHUB_TOKEN=ghp_…$`): masked with it, the model got one placeholder for the token and the
    `$`, and a copy of it restored both (a live pi run on DeepSeek, base-01)."""
    # A format rule's, or a value keepmum masked before (a key pasted in the prompt: crypto-01, Nov 18).
    exact = [s for s in spans if (s.source.startswith("rules:") or s.source == "known") and "secret-assignment" not in s.source]
    if not exact:
        return spans
    # The line's `$`, at its end: a value's own (`pa$$` once its line's mark is off, _line_end_marks) stays.
    return [s for s in spans if not ("secret-assignment" in s.source and _MARKED_END.match(text, s.end - 1) and any(
        e.start == s.start and e.end == s.end - 1 for e in exact))]


def _narrow_urls(spans: list[Span]) -> list[Span]:
    """A URL the model flags for the value inside it gives way to that value's own span.

    `curl "https://html.duckduckgo.com/html/?q=Margaret Thornbury"` was masked whole, as one
    placeholder (a live pi run, web-01): the model could no longer read the command it ran, and the
    placeholder stood for a URL, not the name. The value inside is masked as it always is; the host
    and path around it were never what made the URL private.
    """
    inner = [s for s in spans if s.type != "URL"]
    if not inner or not any(s.type == "URL" for s in spans):
        return spans
    return [s for s in spans if not (s.type == "URL" and any(
        s.start <= i.start and i.end <= s.end and (i.end - i.start) < (s.end - s.start) for i in inner))]
