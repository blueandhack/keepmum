"""What is masked after detection: values masked before, in any form keepmum knows (Passes, a Redactor mixin)."""

from __future__ import annotations

from dataclasses import dataclass

from ..detect import Span
from ..detect.merge import guessed
from ..vault import MIN_KNOWN
from .guesses import _exact
from .shapes import (_ENCODED_CHARS, _JOINERS, _KEYLIKE_TOKEN, _LOCAL_TOKEN, EMAIL_PART, ENCODED_MIN, ROLE_MAILBOXES,
                     SECRET_PIECE, _a_name, _layer)


@dataclass
class Scan:
    """A text being masked, and what the passes need to know of it (Redactor._scan)."""

    text: str
    key: bytes  # its hash: the caches' key
    derived: list  # [has encoded blocks, the vault's mark at the known pass, its finds, its escapes decoded]
    blocks: list  # its encoded blocks (decoded.encoded): (start, end, decoded text)
    known: object  # the vault's known values (Vault.known_values), or None


# The passes after detection, in order (Redactor._spans). Each takes the text and the spans so far,
# and adds spans; each leaves alone only what an exact find covers (_exact).
PASSES = (
    "_known",         # a value masked before, as written (or escaped: `cat -A`, json.dumps)
    "_same_text",     # a value found in this text, everywhere in it
    "_encoded",       # an encoded block (a dump, base64) whose decoded text holds a value: masked whole
    "_known_encoded", # a value masked before, encoded (base64, base32, hex, decimal; reversed; twice)
    "_known_pieces",  # a piece of a secret masked before, cut off or joined to other characters
    "_email_parts",   # the local part of an email masked before, alone
)


class Passes:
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
        masked whole (decoded.py)."""
        text, known, blocks = scan.text, scan.known, scan.blocks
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
            if not kinds and self._holds_a_piece(decoded):
                kinds = ["SECRET"]
            if kinds:
                out.append(Span(start, end, min(kinds, key=PRIORITY.__getitem__), 0.9, "decoded"))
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
        if len(derived) < 5:
            # The cores looked for in this text, and where each was found: by number (_core_ids), so the
            # cache holds no text of a value's.
            derived.append([set(), []])
        looked, found = derived[4]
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
        return [Span(a, b, "SECRET", 1.0, "known") for i, a, b in found if i in now
                and not any(s.start <= a and b <= s.end and not guessed(s) for s in spans)]

    @staticmethod
    def _encoded_run(text: str, a: int, b: int) -> tuple[int, int]:
        """[a, b) grown to the run of base64 or hex characters it is in: over spaces between groups,
        and over a line break when the line beyond holds nothing else (`fold`, `base64` wrapping)."""
        enc = _ENCODED_CHARS

        def whole_line(lo: int, hi: int) -> bool:
            # A line of encoded characters only, and like an encoding: a digit, a + / = in it, or long
            # (`done` after a dump is a word).
            line = "".join(text[lo:hi].split())
            body = line.rstrip("=")
            return (len(body) >= 4 and len(line) - len(body) <= 2 and all(c in enc for c in body)
                    and (len(line) >= 16 or any(c.isdigit() or c in "+/=" for c in line)))

        while a > 0:
            c = text[a - 1]
            if c in enc or c in " \t":
                a -= 1
            elif c == "\n" and whole_line(text.rfind("\n", 0, a - 1) + 1, a - 1):
                a -= 1
            else:
                break
        while b < len(text):
            c = text[b]
            if c in enc or c in " \t\r":
                b += 1
            elif c == "\n" and whole_line(b + 1, len(text) if (e := text.find("\n", b + 1)) < 0 else e):
                b += 1
            else:
                while b < len(text) and text[b] == "=" and b - a < 10_000:  # padding ends it (base32: up to 6)
                    b += 1
                break
        while a < b and text[a] in " \t\r\n":
            a += 1
        while b > a and text[b - 1] in " \t\r\n":
            b -= 1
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

    def _holds_a_piece(self, decoded: str) -> bool:
        """decoded holds SECRET_PIECE characters in a row of a secret keepmum masked before: a dump of
        a file cut short (`tail -c 200 .env | od -c | tail -3` printed a key's last 23 characters,
        crypto-01 on Claude Code, Nov 18). Indexed once per change of the vault."""
        pieces = self._secret_pieces()
        if not pieces:
            return False
        flat = "".join(decoded.split())
        return any(flat[i:i + SECRET_PIECE] in pieces for i in range(len(flat) - SECRET_PIECE + 1))

    def _secret_pieces(self) -> dict[str, str]:
        """Every SECRET_PIECE characters in a row of each secret the vault holds: piece -> the secret.
        Built again only when the vault changes."""
        version = (len(self.vault), self.vault.mark(), getattr(self.detector, "generation", None))
        if getattr(self, "_pieces_version", None) != version:
            pieces: dict[str, str] = {}
            passed = getattr(self.detector, "pass_types", frozenset())
            released = getattr(self.detector, "lets_through", None)
            for value in list(self.vault._values.values()):
                if not isinstance(value, str) or len(value) < SECRET_PIECE + 4 or self.vault.kind_of(value) != "SECRET":
                    continue
                # What the settings let through now is no piece to mask either (the known pass's rule).
                if "SECRET" in passed or released and released(value, self.vault.sources_of(value), "SECRET"):
                    continue
                if True:
                    flat = "".join(value.split())
                    for i in range(len(flat) - SECRET_PIECE + 1):
                        pieces.setdefault(flat[i:i + SECRET_PIECE], flat)
            self._pieces, self._pieces_version = pieces, version
        return self._pieces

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
                    if j - i >= min(len(value), SECRET_PIECE + 4):
                        out.append(Span(a + i, b, "SECRET", 1.0, "known"))
                    break
        return out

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
