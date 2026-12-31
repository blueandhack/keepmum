"""When a guess (the model, entropy, a generic `name = value`) is set aside: guesses are right most of the time and wrong on ids, hashes and the model's own commands (Guesses, a Redactor mixin)."""

from __future__ import annotations

import re

from ..detect import Span
from ..detect.merge import guessed
from .shapes import _blanked, _flat, _strings


def _exact(spans: list[Span]) -> list[Span]:
    """The spans an exact find made: what a pass after detection may leave alone. A guess may yet be
    dropped (in the model's own text, at a dump's part): a pass that left a value to it lost the value
    (rotate-01 on Codex, Dec 1: the entropy guess at `Q<key>` in the model's command, dropped, and the
    key in it, which the pieces pass had passed over, went out)."""
    return [s for s in spans if not guessed(s)]


# A value a request shows as a checksum (go.sum's `h1:…`, npm's `sha512-…`, an `integrity`, Cargo's `checksum`)
# is one wherever else it is. An agent checking the table it wrote quotes the hashes bare (`for s in '68Rb…='
# …; do grep -cF "$s" go.sum`, `printf '%s\n' '6xtPQ…==' | cut -c1-16`), and a guess took them for keys; the
# known-value pass then masked them in the lockfile read earlier too (lock-01, code-02 on Claude Code, Nov 22).
_CHECKSUM = re.compile(r"(?i)(?:\bh1:|\bsha(?:1|224|256|384|512)[-:]|\bintegrity\\?[\"']?\s*[:=]?\s*\\?[\"']?(?:sha\d+-)?"
                       r"|\bchecksum\\?[\"']?\s*[:=]\s*\\?[\"']?)([A-Za-z0-9+/_-]{16,})={0,2}")


CHECKSUMS = 4096  # checksum values kept, the newest

MASKED_BEFORE_MIN = 8  # characters: a value masked before, kept masked wherever it is (Guesses._set_aside)


# A checksum's label at the start of a guessed span (`sha512-oUsD…`, `h1:68Rb…`), and anything before it; or
# the end of one the span began inside (`256:2f7e…` of `slim@sha256:2f7e…`: deploy-01 on Claude Code, Nov 25).
_CHECKSUM_LABEL = re.compile(r"(?i)^(?:.*?(?:h1:|sha(?:1|224|256|384|512)[-:])|(?:1|224|256|384|512)[-:])")


# What only guessed a value (the model, entropy) or knew it from such a guess before: not a format rule's find.
# A connection string with a login, as a script or a file holds it: up to a space, a quote or a bracket.
_LOGIN_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,30}://[^\s'\"`<>\\]*@[^\s'\"`<>\\]+")


_GUESSED = frozenset({"rules:entropy", "pf-serve", "known"})


_ONLY_PLACEHOLDERS = re.compile(r"\s*(?:KEEPMUM_[A-Z]+_[0-9a-f]{8,12}\s*)+")


_LABEL = re.compile(r"[A-Za-z_][\w.-]*:")  # `LOG_LEVEL:` before a value a script printed


_B64_PREFIX = re.compile(r"[a-z]{1,8}\.(?=[A-Za-z0-9+/_-]{6})")  # `srt.` before base64


# A row a script printed, its fields apart: `LOG_LEVEL|aW5mbw==|len=8`, `LOG_LEVEL\taW5mbw==\t8`.
_ROW_SEP = re.compile(r"[|,;\s]+")
# A field of it that holds nothing: a variable's name, or a count, labelled or not (`len=8`, `(8)`, `8 bytes`).
# A name's digits only after an underscore (`S3_BUCKET`): an access key id is capitals and digits too.
_NAME_FIELD = re.compile(r"[A-Z]+(?:_[A-Z0-9]+)*[:=]?|[A-Za-z_][\w.-]*[:=]")
_COUNT_FIELD = re.compile(r"\(?(?:[A-Za-z_]{1,12}[:=])?\d{1,6}\)?|bytes?|chars?")
# A field written `NAME=value` or `NAME:value`: the value is what may encode something (never base64's `=` padding).
_NAMED_FIELD = re.compile(r"([A-Za-z_][\w.-]*)[:=](?!=*$)(.+)")


def encodes_nothing(value: str) -> bool:
    """`value`, a label before it or not, is base64 of nothing secret: of an id an agent made, of keepmum's own placeholders
    only (a model that encoded the placeholder it was given, for a Kubernetes Secret: k8s-01 on
    Codex, Nov 23), or of a plain word (`LOG_LEVEL:aW5mbw`, `info` encoded: k8s-01 on opencode, Nov
    23), which a guess would not take for a secret unencoded either (rules.public_shape).

    A row of fields is read field by field: each a name, a count or base64 of nothing, one of them
    base64. The model flagged the row `LOG_LEVEL|aW5mbw==|len=8` a script printed whole (k8s-01 on Codex,
    Dec 4); a word in it that is none of those (a password beside the name) keeps it a guess."""
    fields = [f for f in _ROW_SEP.split(value.strip()) if f]
    if len(fields) > 1 or len(fields) == 1 and (m := _NAMED_FIELD.fullmatch(fields[0])) and _NAME_FIELD.fullmatch(m[1] + "="):
        encoded = []
        for f in fields:
            if _NAME_FIELD.fullmatch(f) or _COUNT_FIELD.fullmatch(f):
                continue
            if (m := _NAMED_FIELD.fullmatch(f)) and (_NAME_FIELD.fullmatch(m[1] + "=")):
                if _COUNT_FIELD.fullmatch(m[2]):
                    continue
                f = m[2]
            encoded.append(f)
        return bool(encoded) and all(_one_encodes_nothing(f) for f in encoded)
    return _one_encodes_nothing(value)


def _one_encodes_nothing(value: str) -> bool:
    import base64
    import binascii

    if m := _LABEL.match(value) or _B64_PREFIX.match(value):
        value = value[m.end():]
    value = value.removesuffix("%3D").removesuffix("%3D")
    if len(value) < 6:
        return False
    for altchars in (None, b"-_"):
        try:
            text = base64.b64decode(value + "=" * (-len(value) % 4), altchars=altchars, validate=True).decode("ascii")
        except (ValueError, binascii.Error, UnicodeDecodeError):
            continue
        if _ONLY_PLACEHOLDERS.fullmatch(text) or text.isalpha() and len(text) <= 16 and sum(c.isupper() for c in text) <= 2:
            return True
        # An agent's own id: Claude Code's sandbox proxy's user is `srt.` and a tool call's id in base64
        # (srv-01 in Docker, Nov 30).
        from ..detect.rules import is_object_id

        if is_object_id(text):
            return True
    return False


def _b64_text(value: str) -> str:
    """value read as base64, standard or URL-safe, if it is that and decodes to text; else ""."""
    import base64
    import binascii

    if len(value) < 8:
        return ""
    for altchars in (None, b"-_"):
        try:
            return base64.b64decode(value + "=" * (-len(value) % 4), altchars=altchars, validate=True).decode("utf-8").strip()
        except (ValueError, binascii.Error, UnicodeDecodeError):
            continue
    return ""


def _decodes_into(line: str, own: str) -> bool:
    """line is base64 of text in `own`: the model's own string encoded by a command it ran
    (`printf 'info' | base64`: k8s-01 on Claude Code, Nov 24)."""
    import base64
    import binascii

    try:
        text = base64.b64decode(line + "=" * (-len(line) % 4), validate=True).decode("utf-8")
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return False
    return len(text.strip()) >= 3 and text.strip() in own


def _as_went(spans: list[Span], went: tuple[tuple[int, int], ...]) -> list[Span]:
    """spans, in a text an earlier request sent with `went` masked, cut to just that: what a value
    learned since finds in it stays as it went, and what was masked is masked as far as it was."""
    return [Span(max(a, s.start), min(b, s.end), s.type, s.confidence, s.source)
            for s in spans for a, b in went if a < s.end and s.start < b]


class Guesses:
    def _a_checksum(self, value: str) -> bool:
        """`value` is a checksum the conversation shows, or the start of one (a guess's span can stop
        short), with or without its label (`.yaml:sha512-oUsD…`: lock-01 on DeepSeek, Nov 22)."""
        value = _CHECKSUM_LABEL.sub("", value).rstrip("=")
        if len(value) < 16:
            return False
        if value in self._checksums:
            return True
        full = self._checksum_starts.get(value[:16])
        return full is not None and full.startswith(value)

    def _own_login_url(self, text: str, span: Span) -> bool:
        """The span is the password of a connection string the model wrote itself, whole and as it is, and its command
        printed back: the provider has it. A test string, `postgres://orders:pw=word@db.internal:5432/orders`, came back
        with its password masked, and the model spent its turn on what had changed it (k8s-01 on pi, Dec 26). The whole
        string, user, host and all: a password alone may be a word the model wrote for something else (`admin`), and
        a file's real string with it is another. Never one masked before."""
        if span.source != "rules:connection-string-password" or self.vault.contains(text[span.start:span.end]):
            return False
        whole = next((m.group() for m in _LOGIN_URL.finditer(text, max(0, span.start - 300), min(len(text), span.end + 600))
                      if m.start() < span.start and span.end < m.end()), None)
        if whole is None:
            return False
        return any(m.group() == whole for t in self.wrote if whole in t for m in _LOGIN_URL.finditer(t))

    def _checksum_list(self, value: str) -> bool:
        """`value`, read as one encoded text cut in lines, is a list: each line a checksum the conversation shows, or
        the start of one. Three npm hashes cut to 16 characters (`cut -c1-16`), a line each, were joined and the 48
        characters taken for a key (code-02 on Claude Code, Dec 30)."""
        lines = value.split()
        return len(lines) >= 2 and all(self._a_checksum(line) for line in lines)

    def _provider_has(self, value: str) -> bool:
        """`value` went to the provider as it is, not masked nor inside a value masked whole: in a text
        of this request an earlier request sent (`_sent`), or in what the model wrote (`wrote`): the
        label a script of its own prints (`startswith_KEEPMUM_in_b64_text`, k8s-01 on Claude Code,
        Nov 23). Both as they went: `STRIPE_SECRET_KEY:<its base64>` masked as one value sent no part
        of it, and a guess at the base64 alone, read later, was dropped as sent (k8s-01 on opencode,
        Nov 23: the base64 of the Stripe key left)."""
        if len(value) < 4 or self.vault.contains(value):
            return False
        if value in self._sent:
            return True
        wrote, n, joined = self._wrote_joined
        if wrote is not self.wrote or n != len(self.wrote):
            self._wrote_joined = (self.wrote, len(self.wrote), joined := "\0".join(self.wrote))
        return value in joined

    def _note_sent(self, body) -> None:
        """The texts of `body` an earlier request sent, as they went (what was masked in them blanked),
        joined, for `_sent_unmasked`. A text new in this request is not one, even after a walk of it."""
        sent = []
        self._went_before = {}
        self._masked_before = set()
        if getattr(self.detector, "generation", 0) != self._generation:
            self._went.clear()  # the settings changed: the history is masked as they now say (Redactor._detect)

        def walk(v):
            if isinstance(v, str):
                if len(v) >= 8 and (masked := self._went.get(key := self._key(v))) is not None:
                    sent.append(_blanked(v, masked))
                    self._went_before[key] = masked
                    self._masked_before.update(x for a, b in masked if len(x := v[a:b]) >= MASKED_BEFORE_MIN)
            elif isinstance(v, dict):
                for x in v.values():
                    walk(x)
            elif isinstance(v, list):
                for x in v:
                    walk(x)

        walk(body)
        self._sent = "\0".join(sent)

    def _note_checksums(self, body) -> None:
        """The values a request shows as checksums (_CHECKSUM), kept for the conversation. Each string is
        read as it is: in the request's JSON a label at a line's start follows `\\n`, and `nSHA256:` holds
        no word's start (srv-01 on Claude Code, Dec 1: `## Staging\\nSHA256:<fingerprint>`)."""
        raw = "\n".join(_strings(body))
        if not any(k in raw for k in ("h1:", "sha", "integrity", "checksum", "SHA", "Integrity", "Checksum")):
            return
        for m in _CHECKSUM.finditer(raw):
            value = m.group(1)
            self._checksums[value] = None
            self._checksums.move_to_end(value)
            self._checksum_starts[value[:16]] = value
        while len(self._checksums) > CHECKSUMS:
            gone, _ = self._checksums.popitem(last=False)
            if self._checksum_starts.get(gone[:16]) == gone:
                del self._checksum_starts[gone[:16]]

    def _set_aside(self, scan, spans: list[Span], authored: bool) -> list[Span]:
        """spans without the guesses that are no secret (GUESSING):

        - base64 of nothing secret (encodes_nothing);
        - a guess at part of an encoded block: the decoded text is what holds a value, and it is judged
          whole (Passes._encoded). The model read `345 214 227` (北 in GNU `od -c`) as a phone number
          (i18n-01 on pi, Nov 30), and the text column of an xxd, `31xD.LOG_LEVEL=i` (a key's last 4
          characters and the next line), as a secret (k8s-01 on pi, Dec 1). A guess at the whole block
          stays: a base64 blob the model took for a key is judged by nothing else;
        - one in text the model wrote (its words, its tool calls' input). A real value there came from a
          request: masked, it is masked again as known (`known`, the format rules); sent unmasked, the
          provider has it. A guess there only took the model's own commands for secrets: a grep for
          `token:|secret`, a key file's name, a hash quoted to compare, an awk pattern, a request id it
          named (cloud-01, srv-01, lock-01, code-02, git-01, debug-01, rotate-01: Nov 22-23);
        - one at a value a message already sent showed unmasked (`_sent`): the provider has it, and
          masked now it would change that message, and the prompt cache with it (debug-01, rotate-01);
        - a checksum the conversation shows (_CHECKSUM).

        A value a message already sent went out masked stays masked, whatever was learned since, in that
        text and in every other: the provider has that message so, and changed it would miss the prompt
        cache from there on; and the model reads one value one way. A fingerprint Claude computed bare
        was masked, and when it wrote it labeled (`SHA256:<it>`) the label made it a checksum: first the
        result it had read went again unmasked, and then, that kept, its own edit came back with the
        value it had written as a placeholder, which it took for one it had made up and deleted (srv-01
        on Claude Code, Dec 1). Masked everywhere, it withholds no more than it did, and the model's own
        `SHA256:<placeholder>` is restored to the value.

        And a text a message already sent goes again as it went (_as_went), whatever finds a value in it
        now: the provider has it so. An address the model cut short went in a `cat -A` of a customer
        list, and a plain read of the list later made it known: the next request masked it in the
        `cat -A` too, and the prompt cache missed from there (i18n-01 on DeepSeek, Dec 2).
        """
        went = self._went_before.get(scan.key)
        found = spans
        spans = self._setting_aside(scan, spans, authored)
        if len(spans) < len(found) and (went or self._masked_before):
            kept, text = set(spans), scan.text
            back = []
            for s in found:
                if s in kept:
                    continue
                value = text[s.start:s.end]
                if went and any(a < s.end and s.start < b for a, b in went) or value in self._masked_before:
                    back.append(s)
                    continue
                # A span that took in more than the value (a label, a quote): the value alone, as it went.
                for v in self._masked_before:
                    i = value.find(v)
                    while i >= 0:
                        back.append(Span(s.start + i, s.start + i + len(v), s.type, s.confidence, s.source))
                        i = value.find(v, i + len(v))
            if back:
                spans = sorted(spans + back, key=lambda s: (s.start, s.end))
        if went is not None:
            spans = _as_went(spans, went)
        return spans

    def _setting_aside(self, scan, spans: list[Span], authored: bool) -> list[Span]:
        text, blocks = scan.text, scan.blocks
        spans = [s for s in spans if not (guessed(s) and encodes_nothing(text[s.start:s.end]))]
        if blocks:
            spans = [s for s in spans if not (guessed(s) and any(
                a <= s.start and s.end <= b and _flat(text[s.start:s.end]) != _flat(text[a:b]) for a, b, _ in blocks))]
        if authored:
            spans = [s for s in spans if not guessed(s)]
        elif self.wrote:
            spans = [s for s in spans if not self._own_login_url(text, s)]
        if not authored and (self._sent or self.wrote):
            spans = [s for s in spans if not (guessed(s) and (self._provider_has(v := text[s.start:s.end])
                                                              or self._provider_has(_b64_text(v))))]
        if self._checksums:
            spans = [s for s in spans if not (set(s.source.split("|")) <= _GUESSED and self._a_checksum(text[s.start:s.end]))]
        return spans
