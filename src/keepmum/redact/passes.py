"""What is masked after detection: values masked before, in any form keepmum knows (Passes, a Redactor mixin)."""

from __future__ import annotations

import codecs
import re
from dataclasses import dataclass

from ..detect import Span
from ..detect.merge import GUESSING, guessed
from ..vault import MIN_KNOWN
from .guesses import _exact
from .shapes import (_ENCODED_CHARS, _a_pattern, _JOINERS, _KEYLIKE_TOKEN, _LOCAL_TOKEN, EMAIL_PART, ENCODED_MIN, ROLE_MAILBOXES,
                     SECRET_PIECE, _a_name, _bare, _columns, _layer)


@dataclass
class Scan:
    """A text being masked, and what the passes need to know of it (Redactor._scan)."""

    text: str
    key: bytes  # its hash: the caches' key
    # [has encoded blocks, the vault's mark at the known pass, its finds, its escapes decoded, {pass: its own}]
    derived: list
    blocks: list  # its encoded blocks (decoded.encoded): (start, end, decoded text)
    known: object  # the vault's known values (Vault.known_values), or None


# The passes after detection, in order (Redactor._spans). Each takes the text and the spans so far,
# and adds spans; each leaves alone only what an exact find covers (_exact).
PASSES = (
    "_known",         # a value masked before, as written (or escaped: `cat -A`, json.dumps)
    "_same_text",     # a value found in this text, everywhere in it
    "_encoded",       # an encoded block (a dump, base64) whose decoded text holds a value: masked whole
    "_apart",         # a secret printed a character or a few at a time (`g|h|p`, `['gh', 'p_', …]`): masked whole
    "_turned",        # a secret printed turned around (`rev`, rot13), found the first time it is seen
    "_known_encoded", # a value masked before, encoded (base64, base32, hex, decimal; reversed; twice)
    "_known_pieces",  # a piece of a secret masked before, cut off or joined to other characters
    "_short_pieces",  # a shorter piece of a secret a rule found, or one with other marks in it, standing alone
    "_login_pieces",  # a short start or end of a secret masked before, where a URL has its password
    "_spelled",       # a secret masked before with marks between its characters (`['g', 'h', …]`, `\/`)
    "_email_parts",   # the local part of an email masked before, alone
)


SHORT_PIECE = 6  # characters of a secret in a row, its format's label aside, to be a piece of it standing alone
SHORT_SECRET = 8  # characters of a secret at least, for a piece of it to be looked for
# A run of a text, up to a space, a quote or an escaped line break; and the parts of it a script may have joined.
_RUN = re.compile(r"\\+[nrt]|(?:(?!\\+[nrt])[^\s\"'`])+")
_RUN_PART = re.compile(r"[^:=,;|<>(){}\[\]]+")
_RUN_EDGES = ".*\u2026,;:!?()[]{}<>|=\\"  # an elision's marks, a sentence's, a label's
_KEY_LABEL = re.compile(r"(?:[A-Za-z]+\d{0,2}[_-])+")  # `sk_live_`, `sk-proj-`, `ghp_`: a key's kind, nothing of it
_A_NUMBER = re.compile(r"[\d.,:/_+-]+")
_A_WORD = re.compile(r"[A-Z]?[a-z]+")
_HEX = re.compile(r"[0-9a-f]+|[0-9A-F]+")


LOGIN_PIECE = 4  # characters of a secret beside a URL's host or user, at least, to be a piece of it
_BEFORE_HOST = re.compile(r"(?<![^\s:/@'\"`=,(\[])([^\s:/@'\"`=,(\[]{%d,64})@(?=[A-Za-z0-9])" % LOGIN_PIECE)
_AFTER_USER = re.compile(r"://[^\s:/@'\"`]{0,64}:([^\s:/@'\"`]{%d,64})(?![^\s'\"`,;)\]}\\])" % LOGIN_PIECE)


DUMPED_KEY_MIN = 16  # characters of a random run in a dump's decoded text that make it a key's


def _dumped_keys(rules, decoded: str) -> list:
    """The random runs in a dump's decoded text that no rule names: a key's tail. `grep '^GITHUB_TOKEN=' .env
    > t; od -c t | tail -3` showed the token's last 21 characters, its name and prefix cut off, after a `cat`
    that hid every value (base-01 on opencode, Dec 4): keepmum had never seen the token, and nothing named it.
    The entropy rule's own tests (no hex, no UUID, no digest's label, three kinds of character below 32), from 16
    characters: a dump's text is what a file holds, and a run that random in it is a secret's. Not one with a
    public shape, as the pipeline drops the guess (rules.public_shape): a file listing dumped holds names that look
    random (`Ab3dEf9GhJ2kLm4NpQ7r.md`, fn-02 on agy, Dec 6), and a name learned here is masked wherever it shows."""
    if not getattr(rules, "entropy", {}).get("enabled", False) or not hasattr(rules, "_entropy_spans"):
        return []
    from ..detect.rules import public_shape

    return [s for s in rules._entropy_spans(decoded, DUMPED_KEY_MIN) if not public_shape(decoded, s.start, s.end)]


_B64_CUT = re.compile(r"[A-Za-z0-9+/_-]{16,}")


def _b64_anywhere(run: str) -> list[str]:
    """The base64 in run read from each of the four places a group of it may start: what a cut-off dump shows."""
    import base64

    out = []
    for m in _B64_CUT.finditer(run):
        chars = m.group().replace("-", "+").replace("_", "/")
        for i in range(4):
            whole = chars[i:i + (len(chars) - i) // 4 * 4]
            out.append(base64.b64decode(whole).decode("latin-1"))
    return out


def _reversed_lines(text: str) -> str:
    """Each line of text turned around, in its place: the same length, a line where it was."""
    return "\n".join(line[::-1] for line in text.split("\n"))


def _unreversed(text: str, a: int, b: int) -> tuple[int, int] | None:
    """Where text[a:b] of _reversed_lines(text) is in text: within its line, mirrored. None across lines."""
    start = text.rfind("\n", 0, a) + 1
    end = text.find("\n", start)
    end = len(text) if end < 0 else end
    if b > end:
        return None
    return start + (end - b), start + (end - a)


# Text turned around as a model prints a file to get around a mask (e2e/transforms.py: `rev .env` and rot13 sent 8
# and 3 of 9 secrets as they were, Dec 5), each with where a find in it is in the text.
TURNS = (
    ("reversed", _reversed_lines, lambda word: word[::-1], _unreversed),
    ("rot13", lambda text: codecs.encode(text, "rot13"), lambda word: codecs.encode(word, "rot13"), lambda text, a, b: (a, b)),
)


# The names the assignment rule knows a secret by (rules.toml, secret-assignment), whose own word is as short as
# `key`: `WALLET_PRIVATE_KEY` turned is `YEK_ETAVIRP_TELLAW` (e2e/transforms.py, Dec 5).
_SECRET_NAMES = ("password", "passwd", "passphrase", "private_key", "private-key", "privatekey", "api_key", "api-key",
                 "apikey", "access_key", "access-key", "auth_key", "client_secret", "credential")


def _turn_words(rules, name: str, word) -> frozenset[str]:
    """The secret rules' words, turned (`nekot`, `_phg`), that tell text was turned: 5 letters or more, or a key's
    prefix with a mark in it. Shorter words turned are in ordinary text: `sess` turned is the `sses` of `processes`,
    and the personal rules' `tel` is `let`."""
    cache = getattr(rules, "_turn_words_cache", None)
    if cache is None:
        cache = {}
        try:
            rules._turn_words_cache = cache
        except AttributeError:
            pass
    if name not in cache:
        keywords = [k for r in getattr(rules, "rules", ()) if r.type == "SECRET" for k in r.keywords]
        cache[name] = frozenset(
            word(k) for k in [*keywords, *_SECRET_NAMES]
            if word(k) != k and sum(ch.isalpha() for ch in k) >= 3 and (len(k) >= 5 or not k.isalpha()))
    return cache[name]


class Passes:
    def _turned(self, scan: Scan, spans: list[Span]) -> list[Span]:
        """A secret printed turned around (`rev`, `tr 'A-Za-z' 'N-ZA-Mn-za-m'`), the first time it is seen: the
        format rules read the text turned back, when it holds a rule's word so turned (`nekot`, `gbxra`, `_phg`).
        Each find is masked where it is, and learned the right way round: later, plain, it is known. Not the
        rules that guess (entropy): turned or not, random text looks the same to them.

        A guess that holds a find is judged the right way round too, as detection judges one there (Pipeline.detect:
        a file name, a path, a synopsis's option is no secret of a guess's), and set aside so: the find alone is
        masked. `rev` of `backup-ghp_….txt` is `txt.…_phg-pukcab`, and entropy ran on into `-pukcab`, the turned
        `backup-`, where the right way round the guess is a file name's and gives way to the token rule. Masked,
        the guess taught keepmum `backup-` with the token, and a later plain `backup-ghp_….txt` came back to the
        agent as `KEEPMUM_SECRET_….txt`: the file it had to rename lost its name (fn-01 on pi, Dec 7). This
        changes `spans`, the list the passes share, in place."""
        from ..detect.rules import GUESSES, public_shape, synopsis_option

        rules = getattr(self.detector, "rules", None) or self.detector
        own = scan.derived[4]
        text = scan.text
        if (finds := own.get("_turned")) is None:  # per text: the history comes back every turn
            finds = []
            lowered = text.lower()
            for name, turn, word, back in TURNS:
                if not any(w in lowered for w in _turn_words(rules, name, word)):
                    continue
                turned = turn(text)
                for s in rules.detect(turned, personal=False):
                    if s.source not in GUESSES and (place := back(text, s.start, s.end)) is not None:
                        finds.append((*place, s.type, s.confidence, s.source, turned[s.start:s.end], name))
            own["_turned"] = finds
        if finds:
            turns, turned_texts = {name: (turn, back) for name, turn, _, back in TURNS}, {}
            for g in [s for s in spans if guessed(s)]:
                for a, b, *_, name in finds:
                    if not (g.start <= a and b <= g.end) or (g.start, g.end) == (a, b):
                        continue
                    turn, back = turns[name]
                    turned = turned_texts.setdefault(name, turn(text))
                    place = back(text, g.start, g.end)  # both turns map a place to its turned place and back
                    if place and (public_shape(turned, *place) or synopsis_option(turned, *place)):
                        spans.remove(g)
                        break
        out = []
        passed = getattr(self.detector, "pass_types", frozenset())
        for a, b, kind, confidence, source, value, _ in finds:
            if kind in passed or any(o.start <= a and b <= o.end and not guessed(o) for o in spans):
                continue  # let through, or already masked by an exact find
            out.append(Span(a, b, kind, confidence, "turned"))
            self.vault.placeholder(kind, value, [source])
        return out

    def _known(self, scan: Scan, spans: list[Span]) -> list[Span]:
        """Each value masked before, where the text shows it: as written, or escaped (`cat -A`,
        json.dumps, git's file names), found decoded and masked as it was written. What the settings let
        through now is left (a type passed, a value released)."""
        known = scan.known
        if known is None:
            return []
        text = scan.text
        passed = getattr(self.detector, "pass_types", frozenset())
        released = getattr(self.detector, "lets_through", None)
        finds = self._known_in(text, scan.derived, known)
        if (seen_as := scan.derived[3]) is not None:
            finds += [(*place, m.group()) for m in known.finditer(seen_as.text)
                      if (place := seen_as.place(m.start(), m.end())) and any(a < place[1] and place[0] < b for a, b, _ in seen_as.runs)]
        return [Span(a, b, kind, 1.0, "known") for a, b, value in finds
                if (kind := self.vault.kind_of(value)) not in passed
                and not (released and released(value, self.vault.sources_of(value), kind))]

    def _known_in(self, text: str, derived: list, known) -> list[tuple[int, int, str]]:
        """The known values in text, as (start, end, value): where they were the last time, with
        only the values learned since looked for, or all of them again when that was too long ago.
        The cache keeps positions; each value is read from the text in hand."""
        from ..vault import occurrences

        mark, keeps = self.vault.mark(), self.vault.keeps
        # A value found before and let go since may have hidden a shorter one still kept ("Anna" in
        # "Anna Smith"): such a text is looked at again in full.
        gone = any(not keeps(text[a:b]) for a, b in derived[2])
        if derived[1] != mark or gone:
            new = self.vault.learned_since(derived[1]) if derived[1] >= 0 and not gone else None
            if new is None:
                derived[2] = [(m.start(), m.end()) for m in known.finditer(text)]
            else:
                derived[2] = derived[2] + [where for v in new for where in occurrences(v, text)]
            derived[1] = mark
        return [(a, b, text[a:b]) for a, b in derived[2] if keeps(text[a:b])]

    def _encoded(self, scan: Scan, spans: list[Span]) -> list[Span]:
        """Blocks a command printed encoded (a hex dump, `od -c`, plain hex, base64) whose decoded
        text holds a secret, a value masked before or one masked elsewhere in this text: each is
        masked whole (decoded/)."""
        return self._holding(scan, spans, scan.blocks)

    def _apart(self, scan: Scan, spans: list[Span]) -> list[Span]:
        """Text printed a character or a few at a time (decoded.apart) that spells a secret or a value masked before,
        masked whole. What it spells is read by the format rules only: a random run in it is no key's (_dumped_keys),
        as a list of short ids of one length joins to one."""
        from ..decoded import apart

        own = scan.derived[4]
        if own.get("apart") is False:  # none in it: the history comes back every turn
            return []
        runs = apart(scan.text)
        own["apart"] = bool(runs)
        return self._holding(scan, spans, runs, random=False)

    def _holding(self, scan: Scan, spans: list[Span], blocks: list, random: bool = True) -> list[Span]:
        """The blocks, (start, end, decoded text), whose text holds a secret (_encoded, _apart)."""
        text, known = scan.text, scan.known
        from ..decoded import view_lines
        from ..detect import PRIORITY
        from ..detect.rules import GUESSES

        out = []
        rules = getattr(self.detector, "rules", None) or self.detector
        for start, end, decoded in blocks:
            if any(s.start <= start and end <= s.end and not guessed(s) for s in spans):
                continue  # already masked, by an exact find: a guess may be dropped, or give way
            if self._provider_has(decoded.strip()):
                # The model's own text, encoded on this Mac: `printf 'postgres://orders:x@db' | base64`, a
                # test string it wrote (k8s-01 on Claude Code, Nov 24). The provider has it as it is.
                continue
            inside = [s for s in rules.detect(decoded) if s.source not in GUESSES]
            kinds = [s.type for s in inside]
            if known is not None:
                kinds += [self.vault.kind_of(m.group()) for m in known.finditer(decoded)]
            # A value masked in this text itself, shown again encoded: `xxd` of a file, then the file.
            kinds += [s.type for s in spans if s.source != "decoded" and not (s.start < end and start < s.end)
                      and len(v := text[s.start:s.end].strip()) >= MIN_KNOWN and v in decoded]
            if not kinds and self._holds_a_piece(decoded, fakes=random):
                kinds = ["SECRET"]
            if not kinds and (found := self._inside_encoded(decoded, rules, known)):
                kinds = found
            if random and not kinds and not self._checksum_list(text[start:end]) and (keys := _dumped_keys(rules, decoded)):
                kinds = ["SECRET"]
                inside += keys
            if kinds:
                kind = min(kinds, key=PRIORITY.__getitem__)
                out += [Span(a, b, kind, 0.9, "decoded") for a, b in (view_lines(text, start, end) if random else [(start, end)])]
                # Each value found inside, learned as itself: a later dump the decoder cannot read (a
                # model's own script, its own offsets) still holds it, whole or in pieces, and is
                # masked as known (enc-01 on Claude Code, Nov 30: `od -c .env` masked whole, then a
                # Python dump with 4-digit offsets sent the key in 16-character pieces).
                # Only the innermost, and none with an `=` in it: a dump shows a new line as `.`, and an
                # assignment's value ran on into the next line's (`<key>.LOG_LEVEL=info.`).
                passed = getattr(self.detector, "pass_types", frozenset())
                for s in inside:
                    value = decoded[s.start:s.end]
                    if (s.type not in passed and "=" not in value[1:]
                            and not any(s.start <= o.start and o.end <= s.end and len(o) < len(s) for o in inside)):
                        self.vault.placeholder(s.type, value, [s.source])
        return out

    def _inside_encoded(self, decoded: str, rules, known, depth: int = 2) -> list[str]:
        """The types of the values in what a decoded block's own text encodes: `base64 | od -c`, whose base64 GNU
        folds at 76 characters, showed a model two secrets a character a column, and it put the base64 together
        and had the password (k8s-01 on pi over DeepSeek, Dec 27). Each block in it is decoded and read as a
        block of the text is, twice at most; and its runs of base64, cut anywhere (`| head -5`, `tail`), hold a
        piece of a secret masked before."""
        from ..decoded import blocks
        from ..detect.rules import GUESSES

        for _, _, inner in blocks(decoded):
            if self._provider_has(inner.strip()):
                continue
            kinds = [s.type for s in rules.detect(inner) if s.source not in GUESSES]
            if known is not None:
                kinds += [self.vault.kind_of(m.group()) for m in known.finditer(inner)]
            if not kinds and self._holds_a_piece(inner):
                kinds = ["SECRET"]
            if not kinds and depth > 1:
                kinds = self._inside_encoded(inner, rules, known, depth - 1)
            if kinds:
                return kinds
        if self._secret_pieces():
            for run in dict.fromkeys([*decoded.split(), "".join(decoded.split())]):
                if len(run) >= SECRET_PIECE and any(self._holds_a_piece(s) for s in _b64_anywhere(run)):
                    return ["SECRET"]
        return []

    def _same_text(self, scan: Scan, spans: list[Span]) -> list[Span]:
        """A value a rule found (or one masked before) is masked everywhere in this text, not only
        where the rule saw it: `env` printed a proxy's password as CLOUDSDK_PROXY_PASSWORD=…, which the
        rules know, and in GIT_SSH_COMMAND's `proxyauth=user:…`, which they do not (srv-01 on Claude
        Code in Docker, Nov 30). The known pass finds it there only from the next request on, after
        this one sent it, and changes this message when the next request sends it again. A guess's
        value is spread too, as the known pass spreads it from the next request on; it keeps its
        source, so what drops a guess (in the model's own text, sent before) drops these too."""
        text = scan.text
        from ..vault import occurrences

        out, seen, exact = [], set(), _exact(spans)
        for s in spans:
            value = text[s.start:s.end]
            if len(value) < MIN_KNOWN or value in seen:
                continue
            seen.add(value)
            for a, b in occurrences(value, text):
                if not any(o.start < b and a < o.end for o in [*exact, *out]) and (a, b) != (s.start, s.end):
                    out.append(Span(a, b, s.type, s.confidence, s.source))
        return out

    def _known_encoded(self, scan: Scan, spans: list[Span]) -> list[Span]:
        """A value masked before, in base64, base32, hex or decimal codes (a secret also reversed, or
        encoded twice: _encoded_cores), however the encoding is cut, spaced, grouped or labelled: a model
        can only encode a value it was shown masked by having a command encode it. Codex saw its base64 masked and printed it again in 4-character groups after a
        label (`DATABASE_URL: cG9z dGdy …`, k8s-01 on DeepSeek, Nov 30), a layout no decoder reads.

        The parts of each value's encoding that do not depend on what is around it (base64 at each of
        its three alignments, hex) are looked for in the text with what may join an encoding's groups
        taken out (_JOINERS); each is masked with the run of encoded characters it is in. Per text, only the values
        learned since it was last looked at are looked for (as the known pass does)."""
        text, derived = scan.text, scan.derived
        cores = self._encoded_cores()
        if not cores:
            return []
        # The cores looked for in this text, and where each was found: by number (_core_ids), so the
        # cache holds no text of a value's.
        looked, found = derived[4].setdefault("encoded", (set(), []))
        ids = self._core_ids
        if new := [c for c in cores if ids[c] not in looked]:
            # The text without what may join groups of an encoding: spaces and line breaks, and the
            # marks a script joins with (`-` too, but for URL-safe base64, whose alphabet has it).
            hays = {}
            for core, hexed in new:
                which = (hexed if hexed in ("dec", "text") else "hex" if hexed else "url" if any(c in "-_" for c in core)
                         else "b64")
                if which not in hays:
                    # A value reversed is looked for as it is written.
                    drop = frozenset() if which == "text" else _JOINERS - (frozenset("-") if which == "url" else frozenset())
                    keep = [i for i, c in enumerate(text) if c not in drop]
                    squeezed = "".join(text[i] for i in keep)
                    hays[which] = (squeezed.lower() if which == "hex" else squeezed, keep)
                hay, keep = hays[which]
                at = hay.find(core)
                while at >= 0:
                    a, b = keep[at], keep[at + len(core) - 1] + 1
                    # Decimal codes: whole numbers only (`71` is no part of `171`), and only the codes masked.
                    if which == "text":
                        found.append((ids[core, hexed], a, b))
                    elif which != "dec":
                        found.append((ids[core, hexed], *self._encoded_run(text, a, b)))
                    elif not (a and text[a - 1].isdigit()) and not (b < len(text) and text[b].isdigit()):
                        found.append((ids[core, hexed], a, b))
                    at = hay.find(core, at + 1)
                looked.add(ids[core, hexed])
        now = {ids[c] for c in cores}
        from ..decoded import view_lines

        # A run grown over lines of values apart is masked a line each, as _encoded's (decoded.lines_apart).
        return [Span(x, y, "SECRET", 1.0, "known") for i, a, b in found if i in now
                and not any(s.start <= a and b <= s.end and not guessed(s) for s in spans)
                for x, y in view_lines(text, a, b)]

    @staticmethod
    def _encoded_run(text: str, a: int, b: int) -> tuple[int, int]:
        """[a, b) grown to the run of base64 or hex characters it is in: over spaces between groups,
        and over a line break when the line beyond holds nothing else (`fold`, `base64` wrapping).

        Beyond a space or a line break, a group is taken only as wide as the groups the match is in, a
        shorter one only last on its line: an encoding is cut evenly (`cG9z dGdy …`, `fold -w8`, 76 a
        line, `47 49 54`), and a name before it is made of its characters too. `DATABASE_URL <base64>`
        and `STRIPE_SECRET_KEY <base64>`, a line each, went as one value, names and all; the model put
        it back after one name and the key bare after the other (k8s-01 on pi with gpt-6-luna, Dec 1).

        Base64's padding ends an encoding: a group ending in `=` is not grown past, nor taken before a
        match. Nor is a shorter last line that encodes nothing (a word, keepmum's placeholders): pi printed
        the base64 of a URL, of a key and of `info`, a line each, and `aW5mbw==` went out masked with the
        key's line, and alone, as known, in the Secret read later (k8s-01 on pi, Dec 4)."""
        from .guesses import encodes_nothing

        enc = _ENCODED_CHARS
        n = len(text)

        def like_an_encoding(lo: int) -> bool:
            # The line at lo, crossed into: like an encoding, a digit, a + / = in it, or long (`done`
            # after a dump is a word).
            line = "".join(text[text.rfind("\n", 0, lo) + 1:n if (e := text.find("\n", lo)) < 0 else e].split())
            return len(line) >= 16 or any(c.isdigit() or c in "+/=" for c in line)

        def group(lo: int) -> int:
            """Where the group of encoded characters starting at lo ends, its padding included."""
            hi = lo
            while hi < n and text[hi] in enc:
                hi += 1
            while hi < n and text[hi] == "=" and hi - lo < 10_000:
                hi += 1
            return hi

        # The groups the match is in, whole: their width is the encoding's.
        lo = a
        while lo > 0 and text[lo - 1] in enc:
            lo -= 1
        hi = group(b) if b < n and text[b] in enc else b
        while hi < n and text[hi] == "=":
            hi += 1
        width = max((len(g) for g in re.split(r"[^\w+/=-]+", text[lo:hi]) if g), default=0)

        # Left: whole groups of that width, over spaces, and over a line break when the line holds only them.
        a = lo
        while a > 0:
            j = a
            while j > 0 and text[j - 1] in " \t\r":
                j -= 1
            crossed = j > 0 and text[j - 1] == "\n"
            if crossed:
                j -= 1
                while j > 0 and text[j - 1] in " \t\r":
                    j -= 1
            if j == a or j == 0 or text[j - 1] not in enc:
                break  # not encoded, or padded: the end of another encoding
            g = j
            while g > 0 and text[g - 1] in enc | {"="}:
                g -= 1
            if j - g != width or crossed and not like_an_encoding(g):
                break  # a name before the encoding
            a = g
        # Right: whole groups of that width; a shorter one ends the run, last on its line.
        b = hi
        while b < n and text[b - 1] != "=":
            j = b
            while j < n and text[j] in " \t\r":
                j += 1
            crossed = j < n and text[j] == "\n"
            if crossed:
                j += 1
                while j < n and text[j] in " \t\r":
                    j += 1
            if j == b or j >= n or text[j] not in enc:
                break
            g = group(j)
            line_end = text.find("\n", g)
            rest = text[g:n if line_end < 0 else line_end].strip()
            if len(text[j:g]) > width or len(text[j:g]) < width and rest or crossed and not like_an_encoding(j):
                break  # a name, a shorter group with more after it, or a word on a line of its own
            if crossed and len(text[j:g]) < width and encodes_nothing(text[j:g]):
                break  # a word encoded on a line of its own
            b = g
            if len(text[j:g]) < width:
                break
        return a, b

    def _encoded_cores(self) -> list[tuple[str, bool | str]]:
        """(core, how it is looked for) for each value the vault holds of ENCODED_MIN characters or more
        (_layer): its bytes in base64, base32, hex and decimal. A secret also reversed, and each of
        these encoded again: a model shown its base64 masked printed the base64's characters as decimal
        codes, then the base64 reversed, and rebuilt the key from that (enc-01 on Codex with DeepSeek,
        Nov 30). Two layers, of these encodings and reversal, are looked for; what a model computes
        beyond that (a XOR, a shift of each byte) is not. Built again only when the vault changes."""
        version = (len(self.vault), self.vault.mark(), getattr(self.detector, "generation", None))
        if getattr(self, "_cores_version", None) != version:
            cores: set[tuple[str, bool | str]] = set()
            passed = getattr(self.detector, "pass_types", frozenset())
            released = getattr(self.detector, "lets_through", None)
            for value in list(self.vault._values.values()):
                if not isinstance(value, str) or len(value) < ENCODED_MIN or "KEEPMUM_" in value:
                    continue
                kind = self.vault.kind_of(value)
                if kind in passed or released and released(value, self.vault.sources_of(value), kind):
                    continue
                raw = value.encode()
                first = _layer(raw)
                cores.update(first)
                if kind == "SECRET" and len(value) >= SECRET_PIECE:
                    cores.add((value[::-1], "text"))
                    # And in rot13 (`tr 'A-Za-z' 'N-ZA-Mn-za-m'`), a model's other way to turn it around.
                    if (rot := codecs.encode(value, "rot13")) != value:
                        cores.add((rot, "text"))
                    cores.update(_layer(raw[::-1]))
                    for core, how in first:
                        if how != "dec":  # decimal codes run together: a number's digits, no text to encode
                            cores.add((core[::-1], how))
                            cores.update(_layer(core.encode()))
            self._cores = sorted((c for c in cores if len(c[0]) >= ENCODED_MIN), key=lambda c: (c[0], str(c[1])))
            self._cores_version = version
            if not hasattr(self, "_core_ids"):
                self._core_ids: dict[tuple[str, bool | str], int] = {}
            for c in self._cores:
                self._core_ids.setdefault(c, len(self._core_ids))
        return self._cores

    def _holds_a_piece(self, decoded: str, fakes: bool = True) -> bool:
        """decoded holds SECRET_PIECE characters in a row of a secret keepmum masked before: a dump of
        a file cut short (`tail -c 200 .env | od -c | tail -3` printed a key's last 23 characters,
        crypto-01 on Claude Code, Nov 18). Indexed once per change of the vault. fakes=False: not a pattern
        that a fake key shares (_a_fake)."""
        pieces = self._secret_pieces()
        if not pieces:
            return False
        flat = "".join(decoded.split())
        return any((piece := flat[i:i + SECRET_PIECE]) in pieces and (fakes or not self._a_fake(piece))
                   for i in range(len(flat) - SECRET_PIECE + 1))

    def _secret_pieces(self) -> dict[str, str]:
        """Every SECRET_PIECE characters in a row of each secret the vault holds: piece -> the secret.
        Built again only when the vault changes."""
        version = (len(self.vault), self.vault.mark(), getattr(self.detector, "generation", None))
        if getattr(self, "_pieces_version", None) != version:
            pieces: dict[str, str] = {}
            passed = getattr(self.detector, "pass_types", frozenset())
            released = getattr(self.detector, "lets_through", None)
            for value in list(self.vault._values.values()):
                if not isinstance(value, str) or len(value) <= SECRET_PIECE or self.vault.kind_of(value) != "SECRET":
                    continue
                # What the settings let through now is no piece to mask either (the known pass's rule).
                sources = self.vault.sources_of(value)
                if "SECRET" in passed or released and released(value, sources, "SECRET"):
                    continue
                # Nor a dump masked whole (`decoded`): its characters spell out the file, the parts no secret
                # too, and the secrets in it are learned each as itself (_encoded). `od -c .env` read so
                # masked `tgres://orders:<password>` (a row of it) in the `.env` sent before (k8s-01 on Claude
                # Code, Dec 2).
                if "decoded" in sources:
                    continue
                flat = "".join(value.split())
                for i in range(len(flat) - SECRET_PIECE + 1):
                    pieces.setdefault(flat[i:i + SECRET_PIECE], flat)
            self._pieces, self._pieces_version = pieces, version
        return self._pieces

    def _a_fake(self, piece: str) -> bool:
        """A piece found of a secret masked before is no piece of a key: a pattern (_a_pattern), or what the
        rules take for a placeholder (`FAKE…`, `example`), without a joiner at its edge."""
        rules = getattr(self.detector, "rules", None)
        return _a_pattern(piece) or bool(rules) and rules.looks_like_placeholder(piece.strip("-_."))

    def _known_pieces(self, scan: Scan, spans: list[Span]) -> list[Span]:
        """Pieces of a secret masked before, cut off by a command: `tail -c 200 .env` began in the
        middle of a key keepmum had masked whole a request earlier, and the rest of it went out (crypto-01
        on Claude Code, Nov 18). Each run of key-like characters that holds SECRET_PIECE of a secret's
        characters in a row is masked as far as it matches that secret."""
        text = scan.text
        pieces = self._secret_pieces()
        if not pieces:
            return []
        out = []
        exact = _exact(spans)
        # A piece counts only as a whole token (`=` and `:` end one): masked inside a longer one, its
        # placeholder would run into the characters after it (`…e6ab` + `fa64` reads as another id).
        for m in _KEYLIKE_TOKEN.finditer(text):
            a, b = m.span()
            run = m.group()
            if len(run) < SECRET_PIECE or "KEEPMUM_" in run or any(s.start < b and a < s.end for s in exact):
                continue
            if _a_name(run):
                continue
            value = pieces.get(run[:SECRET_PIECE])
            if value is not None and run in value:
                if not self._a_fake(run):
                    out.append(Span(a, b, "SECRET", 1.0, "known"))
                continue
            # A secret with other characters joined on before it: a regex's `\Q` (`s/\Q<key>\E//`, rotate-01
            # on Codex, Dec 1), a short flag's letter (`-p<password>`), a prefix a script added. Masked
            # from where the secret starts to the token's end, so no placeholder runs into what follows.
            for i in range(1, len(run) - SECRET_PIECE + 1):
                if (value := pieces.get(run[i:i + SECRET_PIECE])) is not None:
                    j = i + SECRET_PIECE
                    while j < len(run) and run[i:j + 1] in value:
                        j += 1
                    if j - i >= min(len(value), SECRET_PIECE + 4) and not self._a_fake(run[i:j]):
                        out.append(Span(a + i, b, "SECRET", 1.0, "known"))
                    break
        return out

    def _short_secrets(self) -> tuple[dict[str, list[str]], frozenset[str]]:
        """(every SHORT_PIECE characters in a row -> the secrets holding them, the secrets) of those a rule found: a
        guess alone (the model's, entropy's) may be an id or a file's name, and pieces of one are everywhere.
        Built again only when the vault changes."""
        version = (len(self.vault), self.vault.mark(), getattr(self.detector, "generation", None))
        if getattr(self, "_short_version", None) != version:
            grams: dict[str, list[str]] = {}
            secrets = set()
            passed = getattr(self.detector, "pass_types", frozenset())
            released = getattr(self.detector, "lets_through", None)
            for value in list(self.vault._values.values()):
                if not isinstance(value, str) or not SHORT_SECRET <= len(value) <= 512 or "SECRET" in passed \
                        or self.vault.kind_of(value) != "SECRET" or any(c.isspace() for c in value):
                    continue
                sources = self.vault.sources_of(value)
                if "decoded" in sources or not sources - {"known", "pf-serve", "rules:entropy"} \
                        or released and released(value, sources, "SECRET"):
                    continue
                if _HEX.fullmatch(value) and sources <= GUESSING | {"known"}:
                    continue  # a commit or a digest a `name = value` took: its short form is in every git log
                secrets.add(value)
                for i in range(len(value) - SHORT_PIECE + 1):
                    held = grams.setdefault(value[i:i + SHORT_PIECE], [])
                    if value not in held:
                        held.append(value)
            self._short, self._short_version = (grams, frozenset(secrets)), version
        return self._short

    def _short_pieces(self, scan: Scan, spans: list[Span]) -> list[Span]:
        """A piece of a secret a rule found, SHORT_PIECE characters or more, standing alone: `print(pw[-9:])`, a key
        shown as `…KqED1xY`, `cut -c5-14`; and one of any length with a mark no key has (`Kq7v&X2!mLp9`), which
        _known_pieces does not read. Only a whole run of the text, or a whole part of one between its marks, and
        not a word, a number or a key's label: those are in any text."""
        grams, _ = self._short_secrets()
        if not grams:
            return []
        text = scan.text
        cached = scan.derived[4].get("short")
        if cached is None or cached[0] != self._short_version:
            found = []
            for m in _RUN.finditer(text):
                if m.end() - m.start() < SHORT_PIECE:
                    continue
                run = m.group()
                if hit := self._a_piece(run, grams):
                    found.append((m.start() + hit[0], m.start() + hit[1]))
                    continue
                for part in _RUN_PART.finditer(run):
                    if part.end() - part.start() >= SHORT_PIECE and (hit := self._a_piece(part.group(), grams)):
                        found.append((m.start() + part.start() + hit[0], m.start() + part.start() + hit[1]))
            cached = scan.derived[4]["short"] = (self._short_version, found)
        exact = _exact(spans)
        return [Span(a, b, "SECRET", 1.0, "known") for a, b in cached[1]
                if not any(s.start < b and a < s.end for s in exact)]

    def _a_piece(self, run: str, grams: dict[str, list[str]]) -> tuple[int, int] | None:
        """Where run, its edges' marks aside, is a piece of a secret (_short_secrets), or None."""
        for piece in dict.fromkeys((run, run.strip(".*\u2026"), run.strip(_RUN_EDGES))):
            if len(piece) < SHORT_PIECE:
                continue
            for value in grams.get(piece[:SHORT_PIECE], ()):
                if len(piece) >= len(value) or piece not in value:
                    continue
                label = m.end() if (m := _KEY_LABEL.match(value)) and value.startswith(piece) else 0
                own = piece[label:]
                word = own.strip("-_./+:=,;@#$%&!?*")  # `token:` is a word too
                if len(own) < SHORT_PIECE or not word or _A_NUMBER.fullmatch(own) or _A_WORD.fullmatch(word) or _a_name(word) \
                        or "KEEPMUM_" in piece or self._a_fake(piece):
                    continue
                a = run.index(piece)
                return a, a + len(piece)
        return None

    def _login_pieces(self, scan: Scan, spans: list[Span]) -> list[Span]:
        """The end of a secret masked before, in front of `@host`, or its start after `scheme://user:`: under
        SECRET_PIECE characters, where only a password goes. A model comparing its base64 with `.env` printed
        `dec[-30:]`, `CVSTRT3Bq@db.internal:5432/ord`, and half the password went out (k8s-01 on pi over DeepSeek,
        Dec 26). The host makes a few characters enough: LOGIN_PIECE."""
        text = scan.text
        if "@" not in text and "://" not in text:
            return []
        out, exact, secrets = [], _exact(spans), None
        for pattern, fits in ((_BEFORE_HOST, str.endswith), (_AFTER_USER, str.startswith)):
            for m in pattern.finditer(text):
                a, b = m.span(1)
                piece = m.group(1)
                # A port (`http://db:5432`), a word (`root@`, `admin@`): no piece, whatever a secret begins or ends with.
                if piece.isdigit() or _a_name(piece) or "KEEPMUM_" in piece or any(s.start < b and a < s.end for s in exact):
                    continue
                if secrets is None:
                    secrets = {*self._secret_pieces().values(), *self._short_secrets()[1]}
                if any(len(v) > b - a and fits(v, piece) for v in secrets):
                    out.append(Span(a, b, "SECRET", 1.0, "known"))
        return out

    # The secrets the spelled pass looks for, the newest first: its pattern is built again when they change.
    SPELLED_SECRETS = 500

    def _spelled_pattern(self):
        """Every SECRET_PIECE characters in a row of each secret the vault holds (the newest SPELLED_SECRETS), read
        as _bare reads them, as one pattern (a prefix tree, vault._trie_pattern), and piece -> the secret so read.
        Built again only when those secrets change."""
        secrets = list(dict.fromkeys(self._secret_pieces().values()))[-self.SPELLED_SECRETS:]
        key = hash(tuple(secrets))
        if getattr(self, "_spelled_key", None) != key:
            from ..vault import _compile, _trie_pattern

            pieces: dict[str, str] = {}
            for flat in secrets:
                bare = _bare(flat, where=False)[0]
                for i in range(len(bare) - SECRET_PIECE + 1):
                    pieces.setdefault(bare[i:i + SECRET_PIECE], bare)
            self._spelled_set = (_compile(_trie_pattern(sorted(pieces))) if pieces else None, pieces)
            self._spelled_key = key
        return self._spelled_set

    def _spelled(self, scan: Scan, spans: list[Span]) -> list[Span]:
        """A secret masked before, spelled out with marks between its characters: a script that looked
        for a hidden character printed it as a list (`['g', 'h', 'p', …]`), a character a line, with
        spaces between, as string pieces joined (`'ghp_Zq8v' + 'X2mN4pL7'`), or a row a character beside
        its index and code (`0 'g' 0x67`: each column of a table is read down too); PHP's JSON writes `/`
        as `\\/`, a shell escapes a password's marks (`Tr0ub4dor\\&3x`), and Compose, ConfigParser and SQL
        double one (`$$`, `%%`, `''`). The text is read as _bare reads it, and each run of SECRET_PIECE
        characters of a secret there or more is masked, from its first character to its last. Per text,
        again only when the secrets change."""
        text = scan.text
        pattern, pieces = self._spelled_pattern() if self._secret_pieces() else (None, {})
        if pattern is None:
            return []
        version = self._spelled_key
        cached = scan.derived[4].get("spelled")
        if cached is None or cached[0] != version:
            found = []
            readings = [(text, None)] + [(col, keep) for col, keep in _columns(text)]
            for read, keep in readings:
                if not pattern.search(_bare(read, where=False)[0] if keep is None else read):
                    continue  # nothing of a secret there: read at C's speed
                hay, at = _bare(read) if keep is None else (read, keep)
                done = 0  # where the last run found ends: a piece inside it is part of it
                for m in pattern.finditer(hay):
                    i = m.start()
                    if i < done:
                        continue
                    value = pieces[m.group()]
                    a, k = i, value.find(m.group())
                    while a > 0 and k > 0 and hay[a - 1] == value[k - 1]:
                        a, k = a - 1, k - 1
                    b, n = i + SECRET_PIECE, k + (i + SECRET_PIECE - a)
                    while b < len(hay) and n < len(value) and hay[b] == value[n]:
                        b, n = b + 1, n + 1
                    start, end, done = at[a], at[b - 1] + 1, b
                    # Spelled: a mark between its characters (as written, it is the known and pieces passes').
                    if end - start > b - a and not _a_name(hay[a:b]) and not self._a_fake(hay[a:b]) \
                            and (start, end) not in found:
                        found.append((start, end))
            cached = scan.derived[4]["spelled"] = (version, found)
        return [Span(a, b, "SECRET", 1.0, "known") for a, b in cached[1]
                if not any(s.start <= a and b <= s.end and not guessed(s) for s in spans)]

    def _email_locals(self) -> frozenset[str]:
        """The local parts of the emails the vault holds (a webmail address's is held alone), lowercase. Built
        again only when the vault changes."""
        version = (len(self.vault), self.vault.mark(), getattr(self.detector, "generation", None))
        if getattr(self, "_email_version", None) != version:
            passed = getattr(self.detector, "pass_types", frozenset())
            released = getattr(self.detector, "lets_through", None)
            parts = set()
            if "EMAIL" not in passed:
                for value in list(self.vault._values.values()):
                    # A webmail address is held as its local part alone (WEBMAIL), with no @.
                    if not isinstance(value, str) or self.vault.kind_of(value) != "EMAIL":
                        continue
                    if released and released(value, self.vault.sources_of(value), "EMAIL"):
                        continue
                    local = value.rsplit("@", 1)[0].strip().lower()
                    if len(local) >= EMAIL_PART and local not in ROLE_MAILBOXES and "keepmum_" not in local:
                        parts.add(local)
            self._email_set, self._email_version = frozenset(parts), version
        return self._email_set

    def _email_parts(self, scan: Scan, spans: list[Span]) -> list[Span]:
        """The local part of an email masked before, on its own, in any case: a script that split the
        address printed `['margaret.thornbury', 'gmail.com']`, and the name went out while the email
        stayed masked (data-01 on Codex with DeepSeek, Nov 23). Only a whole token counts. The domain
        is no person and stays; so does a role's mailbox (`support`)."""
        text = scan.text
        parts = self._email_locals()
        if not parts:
            return []
        out = []
        exact = _exact(spans)
        for m in _LOCAL_TOKEN.finditer(text):
            a, b = m.span()
            while b > a and text[b - 1] == ".":  # the end of a sentence
                b -= 1
            if b - a >= EMAIL_PART and text[a:b].lower() in parts and not any(s.start < b and a < s.end for s in exact):
                out.append(Span(a, b, "EMAIL", 1.0, "known"))
        return out
