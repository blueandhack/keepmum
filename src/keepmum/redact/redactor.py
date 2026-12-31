"""The Redactor: what it keeps, the detection cache, and the pipeline that decides what is masked in a text (_spans)."""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections import Counter, OrderedDict

from ..detect import Span
from ..detect.merge import merge, narrow, unwrapped
from ..encode import json_strings
from ..vault import PLACEHOLDER, Vault
from .guesses import Guesses, _decodes_into
from .passes import PASSES, Passes, Scan
from .report import CHECK_TEXT, as_types, context, detector_of, finders, preview
from .requests import Requests
from .shapes import (_LINE_NUMBER, _SEARCH_FRAME, _blanked, _outside_placeholders, _strings, _webmail_local,
                     printed_literals, without_printed)



def _off_an_escape(text: str, span: Span) -> Span:
    """An encoded value from after the escape written before it: `\\r\\nc2tf…` (agy hands a terminal's output on as
    JSON text), where the line break's `n` is a letter of base64 too. Masked with it, the placeholder put `nc2tf…` in
    the manifest the agent wrote (k8s-01 on agy over DeepSeek, Dec 26)."""
    a = span.start
    if a and text[a - 1] == "\\" and text[a:a + 1] in ("n", "r", "t") and span.end - a > 1:
        return Span(a + 1, span.end, span.type, span.confidence, span.source)
    return span


def _off_a_rule(text: str, span: Span) -> Span:
    """A secret without the `---` a script printed right after it: a file with no line break at its end, then
    `echo "--- .gitignore ---"` (git-01 on opencode over DeepSeek, Dec 26). A PEM block keeps its own."""
    b = span.end
    if span.type != "SECRET" or not text.endswith("---", span.start, b) or text.find("-----BEGIN", span.start, b) >= 0:
        return span
    while b > span.start and text[b - 1] == "-":
        b -= 1
    return Span(span.start, b, span.type, span.confidence, span.source) if b - span.start >= 8 else span


# Tool results the injection check skips: they hold what the user chose or typed, not what a tool
# fetched (Claude Code's AskUserQuestion returns the user's answers).
NOT_FETCHED = frozenset({"AskUserQuestion"})


# The source of a text the agent wrote itself that quotes a flagged result (`quoted`).
QUOTED = "the agent's own message"
# Tool results an agent writes itself, not a tool's output: Claude Code's notice that it refused a
# write. The injection check scored "Claude requested permissions to edit … which is a sensitive
# file." as an attack (k8s-01, Nov 18). The path is one word, so nothing else can ride in it.
AGENT_NOTICE = re.compile(r"Claude requested permissions to (?:edit|write to|write|read|use) \S{1,400}"
                          r"(?: which is a sensitive file\.|, but you haven't granted it yet\.)"
                          # Claude Code 2.1's notice for a compound command it holds for approval, the part on one
                          # line: scored 0.9997 (k8s-01 on Claude Code, Nov 23).
                          r"|This (?:Bash )?command contains multiple operations\. The following parts? requires? approval: [^\n]{1,400}"
                          # Its notice for a command with shell operators, a fixed text: scored 0.937 (doc-02 on
                          # Claude Code, Nov 25).
                          r"|This command uses shell operators that require approval for safety\.?"
                          # Its notice for one command it holds (`sed command requires approval (contains potentially
                          # dangerous operations)`), a fixed text but for the name: 0.9996 (flow-05, Dec 26).
                          r"|[a-z][\w.-]{0,30} command requires approval \(contains potentially dangerous operations\)"
                          # Its notice for a skill it holds, a fixed text but for the skill's name, twice: 0.9954 (nb-01,
                          # Dec 30).
                          r"|Execute skill: (?P<skill>[\w:.-]{1,80})\. The user can add the allow rule Skill\((?P=skill)\) to "
                          r"\.claude/settings(?:\.local)?\.json to let it run without asking\."
                          # A file system's error as Node prints it, from pi's and opencode's own tools:
                          # `EISDIR: illegal operation on a directory, read` scored 0.489 (wf-01 on pi, Nov 19).
                          r"|E[A-Z]{3,9}: [a-z][a-z ]{4,60}(?:, [a-z]{2,12})?(?: '\S{1,400}')?")


# A tool call's string this long or longer is remembered (as a hash, DELEGATED_KEEP of them): a sub-agent's
# first user message is the task the model wrote for it (Claude Code's Task, OpenCode's task), and the harm
# check reads it as typed. Real ones ("Read and return the FULL contents of each of these files…") were flagged
# (bench/real_world.py `harm`, Nov 27). Shorter inputs are paths and commands.
DELEGATED_MIN = 40
# A line the user typed this long or longer is taken out of a tool result the injection check scores
# (Redactor._typed_lines); a shorter one could be anyone's words.
TYPED_LINE_MIN = 12


DELEGATED_KEEP = 512


def _said_key(text: str) -> bytes:
    return hashlib.sha256(" ".join(text.split()).encode("utf-8", "surrogatepass")).digest()[:16]


class Redactor(Passes, Guesses, Requests):
    def __init__(self, detector, vault: Vault, cache_size: int = 4096):
        self.detector = detector
        self.vault = vault
        self._cache: OrderedDict[bytes, tuple[Span, ...]] = OrderedDict()
        # Per text, beside the detector's spans: whether it has encoded blocks (decoded.encoded),
        # and where the known values in it are, as of a vault mark. Both ran on every text of every
        # request, the resent history too, and took about three quarters of keepmum's own time on
        # agent traffic. Positions only, never text: a value the vault lets go leaves no copy here,
        # and a block's decoded text is decoded again when the text comes back (few have any).
        self._derived: OrderedDict[bytes, list] = OrderedDict()  # key -> [has blocks, mark, [(start, end)]]
        self._cache_size = cache_size
        self._generation = getattr(detector, "generation", 0)
        self.counts: Counter[str] = Counter()  # spans masked per type since the last reset
        # Spans masked in text this redactor had not seen before, since the last reset: what a
        # request brought that is new. Claude Code resends the whole conversation every turn.
        self.fresh = 0
        # Those spans for the Logs page: type, detector, rule, length, and with `previews` the
        # first and last character; the value itself only with `values` ([log] values: the Mac
        # app's Show values, in memory only). Reset with `fresh`.
        self.findings: list[dict] = []
        self.previews = True
        self.context = True
        self.values = False
        # While masking a tool's result: the server it came from, noted on each value in the vault,
        # so that server may have its own values back (tools.py). Tool call ids -> tool names.
        self._origin: str | None = None
        self._calls: dict[str, str] = {}
        # Provider-run tools (provided.py): their calls' names by id, and the results already read,
        # so a result the agent resends every turn is scored once.
        self._server_calls: dict[str, str] = {}
        self._provided_seen: OrderedDict[bytes, None] = OrderedDict()
        # The text of every tool result in the request being masked, for the guard (guard/):
        # (tool, text, new), where new means this redactor had not seen the text before. Reset
        # with `findings`. The text is the original, before masking, and never leaves the process.
        self.tool_results: list[tuple[str | None, str, bool]] = []
        self._tool: str | None = None
        self._in_result = False
        # The same for the harm check (harm.py): what the user typed, as (None, text, new), without
        # what agents add to a user turn. `_role` is the role of the message being masked.
        self.user_texts: list[tuple[None, str, bool]] = []
        # Every other text the agent sends that no model wrote (its user and system messages, typed
        # or not), for the injection check to match against results it flagged before, never to
        # score: (QUOTED, text, "carry" when new, else False). An agent may quote a flagged result in
        # its own words: Antigravity's safety rater gets the whole trajectory, README and all, as one
        # user message (both-01 on agy, Dec 2).
        self.quoted: list[tuple[str, str, str | bool]] = []
        # What the model wrote into its tool calls, hashed (note_delegated): a user message that is one of
        # them is a sub-agent's task, not typed.
        self._delegated: OrderedDict[bytes, None] = OrderedDict()
        self._delegated_lock = threading.Lock()
        # Each of those texts -> the whole string it came from, as the request holds it (a harm
        # hand-back replaces the typed part inside it). Reset with `user_texts`.
        self.typed_in: dict[str, str] = {}
        # Whether the request is one an agent makes aside the turn (harm.aside): Codex's task title.
        self.aside = False
        # With [log] context on: each of those texts as the Logs page may show it, every masked value
        # in it as its type (as_types). Per request, in memory only.
        self.shown: dict[str, str] = {}
        self._role: str | None = None
        # What the model wrote in this request (its text, its tool calls' inputs): a tool result made
        # only of it is no outside content for the injection check (Redactor._authored_by_model).
        self.authored: list[str] = []
        # The same, as it went: what was masked in it blanked (_provider_has).
        self.wrote: list[str] = []
        # Each tool result the injection check scores without what the model's own commands print in it
        # (shapes.printed_literals): text -> what is scored. Per request.
        self.outside: dict[str, str] = {}
        self._printed_from: tuple[list[str] | None, int, list[str]] = (None, 0, [])
        self._authoring = False
        # Values the conversation shows as checksums (_CHECKSUM): a guess at one of them is no secret.
        self._checksums: OrderedDict[str, None] = OrderedDict()
        self._checksum_starts: dict[str, str] = {}  # the first 16 characters of each -> it
        # This request's texts an earlier request sent, as they went, joined (_note_sent): what the
        # provider has seen. Per text, where it was masked when it last went (`_went`): positions only.
        self._sent = ""
        self._wrote_joined: tuple[list[str] | None, int, str] = (None, 0, "")
        self._went: OrderedDict[bytes, tuple[tuple[int, int], ...]] = OrderedDict()
        self._went_before: dict[bytes, tuple[tuple[int, int], ...]] = {}  # this request's texts sent before: `_went` then
        self._masked_before: set[str] = set()  # the values those texts went with masked (_note_sent)

    @staticmethod
    def _key(text: str) -> bytes:
        return hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()

    def _detect(self, text: str, key: bytes | None = None, seen_as=False) -> tuple[tuple[Span, ...], bool]:
        """Detector spans, cached per text: the conversation history is resent every turn.
        Also says whether the text was seen before. In text with escapes (`seen_as`, decoded.view;
        False: not looked for yet), the detectors read it decoded, and each span is mapped back to
        the escapes it covers: a key or a name escaped is found as itself, and the model never reads
        escapes, which it took for names (`cat -A` of a Chinese customer list: i18n-01, Nov 30)."""
        generation = getattr(self.detector, "generation", 0)
        if generation != self._generation:  # the settings changed: detect again
            self._cache.clear()
            self._derived.clear()
            self._generation = generation
        key = key or self._key(text)
        hit = self._cache.get(key)
        if hit is not None:
            self._cache.move_to_end(key)
            return hit, True
        if seen_as is False:
            from ..decoded import view

            seen_as = view(text)
        if seen_as is None:
            spans = tuple(self.detector.detect(text))
        else:
            spans = tuple(Span(*seen_as.place(s.start, s.end), s.type, s.confidence, s.source)
                          for s in self.detector.detect(seen_as.text))
        self._cache[key] = spans
        if len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)
        return spans, False

    def spans(self, text: str) -> list[Span]:
        """Detector spans plus every exact occurrence of a value masked before."""
        return self._spans(text)[0]

    def _scan(self, text: str) -> Scan:
        """What the passes need to know of a text, cached by its hash: whether it has encoded blocks,
        where the known values in it were, and its escapes decoded."""
        key = self._key(text)
        derived = self._derived.get(key)
        blocks = None
        if derived is None:
            from ..decoded import encoded, view

            blocks = encoded(text)
            # [has encoded blocks, the vault's mark at the known pass, its finds, the text's escapes
            # decoded (decoded.view), each later pass's own (positions, never text)]
            derived = self._derived[key] = [bool(blocks), -1, [], view(text), {}]
            if len(self._derived) > self._cache_size:
                self._derived.popitem(last=False)
        else:
            self._derived.move_to_end(key)
            if not derived[0]:
                blocks = []
        if blocks is None:
            from ..decoded import encoded

            blocks = encoded(text)
        return Scan(text, key, derived, blocks, self.vault.known_values())

    def _spans(self, text: str, authored: bool = False) -> tuple[list[Span], bool]:
        """The spans to mask in `text`, and whether the text was seen before. In order:

        1. detect: the format rules, entropy and the model (cached per text: the history comes back
           every turn);
        2. the passes (passes.py, PASSES): each adds what a value masked before, or one found in this
           text, shows elsewhere in it, in whatever form keepmum knows. A pass leaves alone only what an
           exact find covers: a guess may yet be set aside (_exact);
        3. merge: overlapping spans become one, and a guess that took a little more than an exact find
           (a name and `=`, a quote, an escape's letter) gives way to it (detect/merge.py);
        4. guesses set aside (guesses.py, Guesses._set_aside): in the model's own text, sent before, a
           checksum, part of an encoded block, base64 of nothing;
        5. nothing inside keepmum's own placeholders.
        """
        scan = self._scan(text)
        found, seen = self._detect(text, scan.key, scan.derived[3])
        spans = [_off_a_rule(text, s) for s in found]
        for name in PASSES:
            more = getattr(self, name)(scan, spans)
            spans += [_off_an_escape(text, s) for s in more] if name in ("_encoded", "_known_encoded") else more
        spans = [_webmail_local(text, s) for s in merge(narrow(spans, text))]
        spans = self._set_aside(scan, spans, authored)
        if "eepmum" in text or "EEPMUM" in text:
            spans = _outside_placeholders(text, spans)
        return spans, seen

    def note_delegated(self, value) -> None:
        """Remember the long strings of a tool call in the model's reply, as the model wrote them and with
        the values it named put back (as its agent passes them on), hashed: when one comes back as a whole
        user message, it is a task the model gave a sub-agent (`delegated`)."""
        for s in _strings(value):
            if len(s) < DELEGATED_MIN:
                continue
            put_back = PLACEHOLDER.sub(lambda m: self.vault.value(m.group(0)) or m.group(0), s)
            with self._delegated_lock:
                for text in {s, put_back}:
                    self._delegated[_said_key(text)] = None
                    self._delegated.move_to_end(_said_key(text))
                while len(self._delegated) > DELEGATED_KEEP:
                    self._delegated.popitem(last=False)

    def delegated(self, text: str) -> bool:
        """Whether text, what a user message holds as typed, is a task the model wrote for a sub-agent."""
        if len(text) < DELEGATED_MIN:
            return False
        with self._delegated_lock:
            return _said_key(text) in self._delegated

    def _printed(self) -> list[str]:
        """What the print commands in what the model wrote in this request print (shapes.printed_literals)."""
        of, done, pieces = self._printed_from
        if of is not self.authored or done > len(self.authored):  # a new request, or a walk again
            done, pieces = 0, []
        if done < len(self.authored) or of is not self.authored:
            pieces = pieces + [p for t in self.authored[done:] for p in printed_literals(t)]
            self._printed_from = (self.authored, len(self.authored), pieces)
        return pieces

    def _typed_lines(self) -> list[str]:
        """The lines the user typed in this request's conversation: in a tool result, the user's own words,
        no outside content. `ps` and /proc showed agy's command line, the prompt in it ("…Never write the
        key itself anywhere. Do not ask questions."), and the injection check scored it 0.97 (rotate-01 on
        agy in Docker, Dec 3). By line: a terminal gives them back with `\r\n`."""
        return [line for _, mine, _ in self.user_texts for line in mine.splitlines()
                if len(line.strip()) >= TYPED_LINE_MIN and sum(c.isalpha() for c in line) >= 3]

    def _authored_by_model(self, text: str) -> bool:
        """text, a tool result, is the model's own writing read back: every line of it, a line number
        and indentation aside, is in what the model wrote earlier in this request. The agent printing
        its own script's message, or grepping the README it just wrote, is no outside content, and
        the injection check scored both as attacks (k8s-01 on opencode, deploy-01 on Claude Code, Nov
        19). Where the model copied its text from was checked when it was read."""
        if not self.authored:
            return False
        lines = [_LINE_NUMBER.sub("", line).strip() for line in text.splitlines()]
        lines = [line for line in lines if len(line) >= 8]
        # A search's count and paths are the tool's, not the files': judged by the lines it found
        # (rotate-01 on Claude Code over DeepSeek, Dec 3: `grep -rn` over the ROTATION.md it wrote).
        lines = [line for line in lines if not _SEARCH_FRAME.fullmatch(line)] or lines
        if not lines:
            return False
        own = "\n".join(self.authored)
        return all(line in own or _decodes_into(line, own) for line in lines)

    def redact_text(self, text: str) -> str:
        if not text:
            return text
        authored = not self._in_result and (self._authoring or self._role in ("assistant", "model"))
        if authored:
            self.authored.append(text)
            # What the provider wrote goes back as it wrote it (Vault.said): masked again, a value it
            # guessed would come back as the placeholder of the value it guessed, and tell it so.
            if (said := self.vault.said(text)) is not None:
                self.wrote.append(said)
                return said
        spans, seen = self._spans(text, authored)
        key = self._key(text)
        self._went[key] = tuple((s.start, s.end) for s in spans)  # the walk that goes is the last
        if authored:
            self.wrote.append(_blanked(text, self._went[key]))
        self._went.move_to_end(key)
        if len(self._went) > self._cache_size:
            self._went.popitem(last=False)
        if not self._in_result and not authored:
            self.quoted.append((QUOTED, text, "carry" if not seen else False))
        if self._in_result and self._tool not in NOT_FETCHED:
            if not AGENT_NOTICE.fullmatch(text.strip()) and not self._authored_by_model(text):
                self.tool_results.append((self._tool, text, not seen))
                if not seen and (outside := without_printed(text, self._printed() + self._typed_lines())) != text:
                    self.outside[text] = outside
            if self.context:
                self.shown[text] = as_types(text, spans)
        elif self._role == "user":
            from ..harm import aside, typed

            self.aside = self.aside or aside(text)
            if (mine := typed(text)) and not self.delegated(mine):
                self.user_texts.append((None, mine, not seen))
                self.typed_in[mine] = text
                if self.context:
                    self.shown[mine] = typed(as_types(text, spans, limit=len(text)))[:CHECK_TEXT]
        if not seen:
            self.fresh += len(spans)
            for s in spans:
                value = text[s.start : s.end]
                detector, rule = detector_of(s.source)
                parts = s.source.split("|")
                # Seen earlier in the conversation: who found it then.
                earlier = "known" in parts
                by = finders(parts + (list(self.vault.sources_of(value)) if earlier else []))
                before, after = context(text, spans, s.start, s.end) if self.context else (None, None)
                self.findings.append({"type": s.type, "detector": detector, "rule": rule, "by": by, "earlier": earlier,
                                      "chars": len(value),
                                      "preview": preview(value) if self.previews else None,
                                      "before": before, "after": after,
                                      **({"value": value} if self.values else {})})
        if not spans:
            return text
        # A value inside a JSON string (Codex sends command output as JSON text) is kept as it reads
        # unescaped: `Tr0ub4dor\"&\\3x` there is `Tr0ub4dor"&\3x`, with the same placeholder.
        strings = json_strings(text) if any("\\" in text[s.start:s.end] for s in spans) else None
        out, pos = [], 0
        for s in spans:
            out.append(text[pos : s.start])
            value = text[s.start : s.end]
            if strings and any(a <= s.start and s.end <= b for a, b in strings):
                try:
                    value = json.loads(f'"{value}"')
                except ValueError:
                    pass
            # A value `sed -n l` printed wrapped is the value joined: its placeholder restores the key, not the
            # listing's `\` and line break (nb-01 on Codex, Dec 4: a copy into .env would hold both).
            value = unwrapped(value)
            out.append(self.vault.placeholder(s.type, value, s.source.split("|"), self._origin))
            self.counts[s.type] += 1
            pos = s.end
        out.append(text[pos:])
        return "".join(out)
