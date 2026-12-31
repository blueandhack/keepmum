"""The pipeline: L1 rules and L2 Privacy Filter, with deterministic refinement of model spans.

There is no LLM judge in v1: Phase 0 measured two (the Apple on-device model and Qwen3-4B) and
neither cleared anything the refinement rules did not already remove (bench/results/MODELS.md).
"""

from __future__ import annotations

import bisect
import hashlib
import logging
import re
import threading
from collections import Counter, OrderedDict

from . import Span
from .merge import merge, narrow
from .noise import is_noise
from .rules import ESCAPE_BODY, RulesDetector, shannon_entropy
from .strict import CHECKS as STRICT_CHECKS

_PIECE = re.compile(r"\S+")
_EDGE = "/=:\"'`,;()[]{}<>\\|"
# A sentence that ends on a quoted or bracketed value: "…, `/private/…/T/x/ws`.", "(see /private/…/ws).". The
# model's span ran over the closing mark and the full stop, which hid the mark from the edge's cleaning, so the
# path was no path and Codex's temp folder was masked (flow-06, Dec 30). Only the full stop: a password ends in `!`.
_SENTENCE_END = re.compile(r"(?<=[\"'`)\]}>])[.。]\Z")
# A CSV row's fields: the model ran a span over `5e1f0c9a-…,us` (nb-01, Nov 18). A secret has no comma.
_FIELD = re.compile(r"[^\s,]+")
# A line break escaped in JSON text ends a piece as a real one does (`None\nfor`: git-01, Nov 18).
_ESCAPED_BREAK = re.compile(r"\\[nrt]")
_PIECE_BREAK = re.compile(r"\\+[nrt]|\\*\"")
# A `name=` inside a piece: what follows is the value (`registry.npmjs.org/:_authToken=npm_…`: git-01).
_LINE_BREAK = re.compile(r"\n|\\n")
_PII_CUT = re.compile(r"\\+[nrt]|\n|,(?! )")
_INNER_LABEL = re.compile(r"[A-Za-z_][\w.-]*=(?=\S{8,}$)")


# grep -n's line number before a match (`3:`, `3-` for context), where grep puts one: at a line's start or
# after the file's name. The model ran a span from it over a CSV row's id and region, `3:7c1e9a4f-…,eu` in
# `./orders.csv:3:7c1e9a4f-…,eu,4999,failed` (nb-01 on Codex, Dec 4). A Telegram bot's token (8 to 10 digits
# and a colon) is no line number.
_LINE_NUMBER = re.compile(r"\d{1,7}[:-](?=\S)")


def _line_number_end(text: str, a: int, b: int) -> int:
    """Where a line number grep put at text[a:b]'s start ends; a when there is none."""
    m = _LINE_NUMBER.match(text, a, b)
    if not m or not (a == 0 or text[a - 1] in "\n:" or text[max(0, a - 2):a] == "\\n"):
        return a
    return m.end()


# An escape's body after its backslash (rules.ESCAPE_BODY): JSON's `\n`, `\u003c` (Go's `<`), octal `\047`.
_ESCAPE_LETTERS = ESCAPE_BODY
_ESCAPE_AT_END = re.compile(r"\\+(?:" + ESCAPE_BODY.pattern + r")$")


def _past_escape_letters(text: str, a: int, b: int) -> int:
    """a, past an escape's letters text[a:b] begins with, its backslash before a: the model began a span
    on one. In agy's JSON `\r\n` then a UUID was taken as `ne2b8d5f1-…` (nb-01 on DeepSeek, Dec 4), and
    `\u003cbase64 of 60-byte value, hidden\u003e` as `u003cbase64` (k8s-01 on agy, Dec 4). Something stays."""
    if a > 0 and text[a - 1] == "\\" and (m := _ESCAPE_LETTERS.match(text, a, b)) and m.end() < b:
        return m.end()
    return a


# A markup tag, or what a span left of one at its edge (`</cwd`, `shell>`): no part of a secret. The model ran a span
# from a folder's name into Codex's `</cwd>` (`Thornbury/project</cwd`), so the path of words was not read as one
# (fn-05 on Codex, Dec 6).
_TAG = re.compile(r"</?[A-Za-z][\w:.-]*/?>|</[A-Za-z][\w:.-]*$|^[A-Za-z][\w:.-]*>(?=\S)")


def _pieces(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """The pieces of a model span, each without markup (_TAG)."""
    out = []
    for a, b in _split_pieces(text, start, end):
        at = a
        for m in _TAG.finditer(text[a:b]):
            if m.start() > at - a:
                out.append((at, a + m.start()))
            at = a + m.end()
        if at < b:
            out.append((at, b))
    return out


def _split_pieces(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """The pieces of a model span: split at whitespace, and at commas where the piece is a row of
    fields (two or more commas, or a comma after an id)."""
    out = []
    for m in _PIECE.finditer(text, start, end):
        if _ESCAPED_BREAK.search(m.group()) or '"' in m.group():
            # An escaped line break or a quote ends a piece: a span over `…/commands","/private/…/agents`
            # ran across two entries of a JSON list (Claude Code's sandbox paths, Nov 19).
            at = m.start()
            for brk in _PIECE_BREAK.finditer(text, m.start(), m.end()):
                if brk.start() > at:
                    out.append((at, brk.start()))
                at = brk.end()
            if at < m.end():
                out.append((at, m.end()))
            continue
        at = _past_escape_letters(text, m.start(), m.end())
        piece = text[_line_number_end(text, at, m.end()):m.end()]
        if piece.count(",") >= 2 or ("," in piece and _IDENTIFIER.fullmatch(piece.split(",", 1)[0])):
            out += [f.span() for f in _FIELD.finditer(text, at, m.end())]
        else:
            out.append(m.span())
    return out
# Used with Pattern.match(text, pos), which anchors at pos (a leading ^ would not).
_LABEL = re.compile(r"[A-Za-z_][\w.-]*=")
# grep's file and line in front of a match (`web/yarn.lock:sha512-…`, `go.sum:12:h1:…`): the model ran a span
# from the file's name over the checksum after it (lock-01 on Claude Code, Nov 22). Only the prefix goes; what
# follows it is judged as any value is.
_FILE_PREFIX = re.compile(r"(?:\.{0,2}/)?(?:[\w.-]+/)*[\w-]*\.[A-Za-z][A-Za-z0-9]{0,5}(?::\d+)?:(?=\S)")  # or its end only: `.yaml:sha512-…`
_DIGEST = re.compile(r"(?i)(?:[\w.-]+@)?sha(?:1|256|384|512):")
_URL = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^\s:/@]*:([^\s@/]+)@)?[^\s/]*(\S*)")
_URL_SEGMENT = re.compile(r"[A-Za-z0-9_-]{16,}")
# Identifier shapes: UUIDs, hex (hashes, request and trace ids), digits.
# A chat channel or a page anchor (`#search-rollout`): lowercase words, no secret (doc-01 on pi, Nov 21).
_CHANNEL = re.compile(r"#[a-z][a-z0-9]*(?:[-_.][a-z0-9]+)*")
_IDENTIFIER = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{7,}|[\d.:_-]+")
_HEX_RUN = frozenset("0123456789abcdefABCDEF-")
# A piece of a path that is a word: lowercase, digits, joined by `-`, `_` or `.` (`scratch`, `task-22`, `out.json`).
_PLAIN_PIECE = re.compile(r"[a-z][a-z0-9]*(?:[-_.][a-z0-9]+)*")
# A piece of a path that is words: letters, a capital only at a word's start, joined by `-`, `_` or `.`, a dot
# before maybe (`Thornbury`, `project`, `.codex`, `Q3-Reports`); no digit, no capital inside a word.
# Python's own names have two underscores on each side (`__init__.py`: flow-02 on agy, Dec 26).
_WORD_PIECE = re.compile(r"\.?_{0,2}[A-Za-z][a-z]*(?:(?:[-.]|_{1,2}\.?)[A-Za-z][a-z]*)*_{0,2}")
# An ISO 8601 time, whole: a date, a time, its fraction and zone maybe. A secret is never one.
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:[.,]\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?")
_TIME_RUN = frozenset("0123456789-:.,TZ+")
_KEYWORD_BEFORE = re.compile(r"(?i)\b(?:api[ _-]?key|key|token|secret|passw(?:or)?d|pwd|passphrase|auth|credentials?|bearer)\b")

# Personal-data refinement. Models tag log noise as personal data: request ids and UUIDs as
# account numbers, log timestamps as dates, API paths as URLs.
_ACCOUNT_SHAPE = re.compile(r"(?:\d[ \u00a0\u2000-\u200a\u202f\u205f\u3000\u2010-\u2013-]?){8,19}|[A-Z]{2}\d{2}(?: ?[A-Z0-9]){10,30}")  # card/bank digits, IBAN
_ACCOUNT_KEYWORD = re.compile(r"(?i)\b(?:account|acct|iban|card|routing|bank|ssn|social security|tax id)\b")
# A number followed by a unit is a count or a size ("14987873 tokens left", "66060825 bytes").
_UNIT_AFTER = re.compile(r"(?i)\s?(?:tokens?|bytes?|[KMGT]i?B|B|ms|s|sec(?:onds?)?|chars?|characters?|lines?|rows?|records?"
                         r"|items?|requests?|users?|files?|words?|times|calls?|steps?|px|%)\b")
_TIME_OF_DAY = re.compile(r"\d{1,2}:\d{2}(?::\d{2})?")
_RESERVED_EMAIL = re.compile(r"(?i)@(?:[\w-]+\.)*(?:example\.(?:com|net|org)|test|invalid|localhost)$")  # RFC 2606
# The names documentation gives nobody in particular, at a reserved domain: left alone in strict mode too.
_NOBODY_EMAIL = re.compile(r"(?i)^(?:user(?:name)?|you|your[._-]?(?:name|email)|name|email|someone|somebody|foo|bar)@")
# Not a person: no-reply senders, a git server's user (`ssh -T git@gitlab.com`), and the role mailboxes of RFC 2142.
_ROLE_EMAIL = re.compile(r"(?i)^(?:no-?reply|do-?not-?reply|notifications?|postmaster|mailer-daemon|hostmaster|webmaster"
                         r"|git|abuse|noc|security|info|marketing|sales|support|help|billing)@")
_FICTIONAL_PHONE = re.compile(r"555[-. ]?01\d\d$")  # NANP reserves 555-0100..0199 for fiction


def _fictional_phone(value: str) -> bool:
    """A North American number in 555-0100..0199, which the NANP reserves for fiction: bare, with an area
    code, or with +1. Another country's number may end so and be real: +234 801 555 0101 is a Nigerian
    mobile (data-01 on opencode, Dec 4: it went to the provider as is)."""
    if not _FICTIONAL_PHONE.search(value):
        return False
    v, digits = value.strip(), re.sub(r"\D", "", value)
    if v.startswith(("+", "00")):
        return digits.removeprefix("00").startswith("1") and len(digits.removeprefix("00")) == 11
    return len(digits) in (7, 10) or len(digits) == 11 and digits.startswith("1")
_IDENTIFIER_WORD = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*")  # ops-admin, setup.sh, etl
# A project's conventional files, which the model takes for a name: `README` of `README.md` in agy's `ls -la`,
# the folder above named after a person (fn-05 on agy over DeepSeek, Dec 4). Their stems, as written.
_PROJECT_FILES = frozenset("""README LICENSE LICENCE COPYING NOTICE CHANGELOG CHANGES HISTORY NEWS AUTHORS CONTRIBUTORS
CONTRIBUTING MAINTAINERS CODEOWNERS SECURITY SUPPORT INSTALL TODO FAQ RELEASE RELEASING UPGRADING CITATION
CODE_OF_CONDUCT AGENTS GEMINI Makefile GNUmakefile Dockerfile Containerfile Gemfile Rakefile Procfile Vagrantfile
Jenkinsfile Brewfile Justfile Taskfile Pipfile Podfile Fastfile Earthfile Tiltfile""".split())
_BIRTH_BEFORE = re.compile(r"(?i)(?<![a-z])(?:born|birth|birthday|dob|d\.o\.b)(?![a-z])")  # matches date_of_birth too
_PII_EDGE = "/\\:;,.'\"`()[]{}<>|="

log = logging.getLogger("keepmum")

# Texts whose raw model output is kept: as many as the redactor caches.
MODEL_CACHE = 4096


# Places a name alone does not make an address: China's municipalities, provinces and largest cities.
_PLACES = frozenset("""北京 上海 天津 重庆 广州 深圳 杭州 南京 苏州 成都 武汉 西安 长沙 郑州 青岛 济南 沈阳 大连 厦门
福州 宁波 无锡 合肥 昆明 哈尔滨 长春 石家庄 太原 南昌 南宁 贵阳 兰州 海口 三亚 珠海 东莞 佛山 香港 澳门 台北
河北 山西 辽宁 吉林 黑龙江 江苏 浙江 安徽 福建 江西 山东 河南 湖北 湖南 广东 海南 四川 贵州 云南 陕西 甘肃
青海 台湾 内蒙古 广西 西藏 宁夏 新疆
Beijing Shanghai Tianjin Chongqing Guangzhou Shenzhen Hangzhou Nanjing Suzhou Chengdu Wuhan Xian Changsha
Zhengzhou Qingdao Xiamen Hong Kong Macau Taipei""".split())
# Agents' names for themselves, in their own prompts: the Antigravity CLI's safety monitor is told it
# oversees "Jetski, an AI agent" (data-01 on agy, Nov 22). No person's name; Claude is one, so it is not here.
_AGENT_NAMES = frozenset({"jetski", "antigravity", "codex", "cascade"})
_MONTH_OR_DIGITS = re.compile(r"(?i)\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\b|[\d\s:,./-]+")


def _plausible_address(value: str) -> bool:
    """A model ADDRESS that is one: not a number or a listing's date (`128 Nov 18`: i18n-01 on Codex),
    and not a city's name alone (北京, Paris), which a street, a number or more words would make one."""
    words = [w for w in re.split(r"[\s,;:/()0-9，、；：（）]+", value) if w]
    if words and all(w.rstrip("市") in _PLACES for w in words):
        return False  # a list of cities with their counts: `Beijing (3), Shanghai`, `北京: 3, 上海: 2` (i18n-01)
    letters = _MONTH_OR_DIGITS.sub("", value)
    if len(letters) < 2 or not any(c.isdigit() for c in value) and len(value.strip()) <= 6 and " " not in value.strip():
        return False
    return value.rstrip("市") not in _PLACES


# A counted listing's line: indented, a count, one space (`uniq -c`, `wc -l` of several files).
_COUNTED = re.compile(r"(?:^|\n|\\n)([ \t]+\d+ )(?=\S)")
# The widths a count is right-aligned to: BSD `uniq -c` 4, GNU `uniq -c` 7, BSD `wc -l` 8.
_COUNT_COLUMNS = frozenset({4, 7, 8})
# A street's kind, which makes the words after a number an address and not a name; German's ends a word (Hauptstraße).
_STREET = re.compile(r"(?i)\b(?:street|st|road|rd|avenue|ave|drive|dr|lane|ln|way|court|ct|place|pl|boulevard|blvd"
                     r"|terrace|close|crescent|square|sq|highway|hwy|parkway|row|gardens|grove|hill|mews|walk|alley"
                     r"|circle|cir|rue|via|calle)\b|(?:straße|strasse|str\.|weg|gasse|platz)\b")


def _past_count(text: str, a: int, b: int, kind: str) -> int:
    """Where a personal-data span starts that the model began at a counted listing's count: `uniq -c` of a
    customer list printed `      4 Margaret Thornbury`, and the model took `4 Margaret Thornbury` for a
    street address (data-01 on Claude Code over DeepSeek, Dec 2). Only in a listing, two such lines at
    least, or one line in a count's column and no street after it: one customer matched, and `uniq -c` printed
    `      4 Margaret Thornbury` alone (data-01 on opencode over DeepSeek, Dec 4). An address alone at a line's
    start keeps its number (`  4 Privet Drive`, `   12 Baker Street`), and a phone number alone its digits."""
    m = _COUNTED.match(text, max(text.rfind("\n", 0, a), text.rfind("\\n", 0, a), 0))
    if not m or not (m.start(1) <= a < m.end(1)) or m.end(1) >= b:
        return a
    if sum(1 for _ in _COUNTED.finditer(text)) < 2 and not (
            kind == "ADDRESS" and len(m.group(1)) - 1 in _COUNT_COLUMNS and not _STREET.search(text, m.end(1), b)):
        return a
    return m.end(1)


def _to_word_end(text: str, b: int) -> int:
    """The end of the word an address stops inside of. The model ends an address short of its street:
    `北京市西城区` of `北京市西城区金融街15号` (i18n-01 on DeepSeek, Dec 2: the last row of a `cat -A`),
    and a city and district alone is no address (_plausible_address), so the street and number went.
    Chinese has no spaces: the field is one word, to its comma or the line's end."""
    if 0 < b < len(text) and text[b - 1].isalnum() and text[b].isalnum():
        while b < len(text) and text[b].isalnum():
            b += 1
    return b


class Pipeline:
    def __init__(self, rules: RulesDetector | None, pf=None, pii: bool = False, refine: bool = True,
                 refine_pii: bool = True):
        self.rules = rules
        self.pf = pf
        self.pii = pii
        self.strict = False  # [detect] strict: example-looking values are masked too
        # Turned off only to measure what refinement does (benchmark flags :raw and :rawpii).
        self.refine = refine
        self.refine_pii_spans = refine_pii
        self.allowlist = rules.allowlist if rules else None
        # Detection funnel for the stats feed: counts only, for newly scanned text.
        self.funnel: Counter[str] = Counter()
        self.by_type: Counter[tuple[str, str]] = Counter()  # (type, found|allowed|passed|masked)
        self.by_source: Counter[str] = Counter()  # rules, model, user
        self.by_rule: Counter[str] = Counter()  # rules:<id> or user:<name>
        self.pass_types: frozenset[str] = frozenset()  # types never masked ([detect] pass)
        self.generation = 0
        # The model's raw spans per text. Settings only filter them, so they outlive a settings
        # change: the redactor scans the resent conversation again, but only the rules rerun.
        self._model_cache: OrderedDict[bytes, tuple[Span, ...]] = OrderedDict()
        self._cache_lock = threading.Lock()  # the store's writer reads the cache from its own thread
        # The same on disk across restarts (spancache.py), once keep_on_disk has given a way to
        # make one for the running model; its keyed hash is then the cache's key too.
        self._store_for = None
        self.store = None
        self.model_error: str | None = None  # why the model asked for (detect.model) is not running
        self.name = self._label()

    def _label(self) -> str:
        parts = [p for p, on in (("rules", self.rules), (getattr(self.pf, "name", "pf"), self.pf)) if on]
        flags = [f for f, on in (("pii", self.pii), ("strict", self.strict), ("raw", not self.refine), ("rawpii", not self.refine_pii_spans)) if on]
        return "+".join(parts) + "".join(f":{f}" for f in flags)

    def set_model(self, pf) -> None:
        """Turn the model on (a started PfServe) or off (None) while running. Bumps `generation`,
        so text scanned without the model is scanned again with it."""
        self.pf = pf
        if self.store is not None:
            self.store.flush()  # what the model before found, written before it is let go
        with self._cache_lock:
            self._model_cache.clear()
        self._open_store()
        self.name = self._label()
        self.generation += 1

    def keep_on_disk(self, store_for) -> None:
        """Keep the model's spans across restarts: `store_for(pf)` makes the SpanStore for a running
        model (or None), now and whenever the model is turned on again."""
        self._store_for = store_for
        self._open_store()

    def _open_store(self) -> None:
        if self.store is not None:
            self.store.flush()
        self.store = self._store_for(self.pf) if self._store_for and self.pf else None
        if self.store is not None:
            loaded = self.store.load()
            with self._cache_lock:
                self._model_cache.clear()
                self._model_cache.update(loaded[-MODEL_CACHE:])
            if loaded:
                log.info("the model's results for %d texts read from %s", len(loaded), self.store.path)

    def _cached(self) -> list[tuple[bytes, tuple[Span, ...]]]:
        with self._cache_lock:
            return list(self._model_cache.items())

    def detect(self, text: str) -> list[Span]:
        spans: list[Span] = []
        if self.rules:
            found = self.rules.detect(text, personal=self.pii, allowlist=False)
            self.funnel["candidates_rules"] += len(found)
            spans += found
        self.funnel["candidates_model"] += 0
        spans += self.model_spans(text)
        if self.pii and self.refine_pii_spans:
            # The rules' personal data gets the same noise checks as the model's: reserved
            # addresses, fictional numbers. Your own rules are kept as written.
            spans = [t for s in spans for piece in self.split_pii(text, s) if (t := self.trim_pii(text, piece)) is not None
                     and (t.type == "SECRET" or t.source.startswith("user:") or self.keep_pii(text, t, self.strict))]
            spans = [s for s in spans if not (s.source.startswith("pf") and is_noise(text, s.start, s.end, s.type))]
        if not self.pii:  # your own rules apply whatever their type
            spans = [s for s in spans if s.type == "SECRET" or s.source.startswith("user:")]
        # What only a guess (entropy, the model) took for a secret is not one when it has a public
        # shape (rules.public_shape): a file name or path, a search tool's link, a path on this Mac,
        # a pin by hash, a page's nonce. A token rule that knows the format still masks a key, wherever it is.
        from .rules import GUESSES, public_shape, synopsis_option

        # The model also calls some dated file names an EMAIL: without an @, nothing is one. A usage
        # synopsis's options are no value of any type.
        spans = [s for s in spans if not (s.source in GUESSES and (
            synopsis_option(text, s.start, s.end)
            or s.type == "SECRET" and public_shape(text, s.start, s.end)
            or s.type == "EMAIL" and "@" not in text[s.start:s.end]))]
        spans = narrow(spans, text)
        refined = len(spans)
        # Counted per value, after overlapping hits merge: three rules on one token are one secret.
        for s in merge(spans):
            self.by_type[(s.type, "found")] += 1
        if self.allowlist:
            kept = self.allowlist.filter(text, spans)
            for s in merge([s for s in spans if s not in set(kept)]):
                if not any(k.start < s.end and s.start < k.end for k in kept):
                    self.by_type[(s.type, "allowed")] += 1
            spans = kept
        allowed = len(spans)
        if self.pass_types:
            for s in merge([s for s in spans if s.type in self.pass_types]):
                self.by_type[(s.type, "passed")] += 1
            spans = [s for s in spans if s.type not in self.pass_types]
        merged = merge(spans)
        for s in merged:
            self.by_type[(s.type, "masked")] += 1
            # merge joins sources with "|": credit the user's rule first, then rules, then the model.
            parts = s.source.split("|")
            first = next((x for x in parts if x.startswith("user:")), None) or next((x for x in parts if x.startswith("rules")), None)
            self.by_source["user" if first and first.startswith("user:") else "rules" if first else "model"] += 1
            if first:
                self.by_rule[first] += 1
        # Stages: raw candidates -> after refinement -> after the allowlist -> masked (overlaps merged).
        self.funnel["after_refinement"] += refined
        self.funnel["after_allowlist"] += allowed
        self.funnel["masked"] += len(merged)
        return merged

    # --- Settings from the config, applied while running -------------------------------

    def apply_settings(self, pass_types=(), mask_rules=(), allow_strings=(), allow_patterns=(), off_rules=(),
                       pii: bool | None = None, strict: bool | None = None) -> None:
        """Types never masked, your own rules, your allowlist, built-in rules turned off. Bumps
        `generation` so cached detections (the redactor's) are dropped."""
        if pii is not None:
            self.pii = pii
        if strict is not None:
            self.strict = strict
            if self.rules:
                self.rules.set_strict(strict)
        self.pass_types = frozenset(pass_types)
        if self.rules:
            self.rules.set_user_rules(list(mask_rules))
            self.rules.allowlist.set_user(allow_strings, allow_patterns)
            self.rules.off = frozenset(off_rules)
        self.name = self._label()
        self.generation += 1

    def lets_through(self, value: str, sources: frozenset[str], kind: str = "SECRET") -> bool:
        """A value masked earlier that the settings now let through: it has an exception, it is
        personal data and personal data is now off (unless your own rule found it), or every
        detector that found it is turned off ([rules] off, or the model) or was your own rule and is gone."""
        if self.allowlist and self.allowlist.allows(value):
            return True
        from .rules import GUESSES, is_file_name, is_path, is_pin

        if kind == "SECRET" and sources and set(sources) <= GUESSES | {"known"} and (
                is_file_name(value, 0, len(value)) or is_path(value) or is_pin(value)):
            return True  # a file name or a pin masked before keepmum knew better
        mine = {f"user:{r.id}" for r in self.rules.user_rules} if self.rules else set()
        if not self.pii and kind != "SECRET" and not any(x in mine for x in sources):
            return True
        if not self.rules or not sources:
            return False
        off = {f"rules:{r}" for r in self.rules.off}
        return all(x in off or (x.startswith("user:") and x not in mine)
                   or (self.pf is None and not x.startswith(("rules:", "user:"))) for x in sources)

    def report(self) -> dict:
        """Counts for the stats feed: the funnel, then per type and per detector. Never values."""
        from . import TYPES

        types = {t: {stage: self.by_type[(t, stage)] for stage in ("found", "allowed", "passed", "masked")} for t in TYPES}
        from .rules import builtin_rules

        top = [{"rule": k.split(":", 1)[1], "user": k.startswith("user:"), "n": n,
                "type": None if k.startswith("user:") else builtin_rules().get(k.split(":", 1)[1])}
               for k, n in self.by_rule.most_common(8)]
        out = {**self.funnel, "types": types, "sources": dict(self.by_source), "rules": top,
               "pass": sorted(self.pass_types), "off": sorted(self.rules.off) if self.rules else [],
               "model": self.pf is not None}
        if self.model_error:
            out["model_error"] = self.model_error
        return out

    def model_spans(self, text: str) -> list[Span]:
        """The model's spans: secrets refined, personal data only when enabled."""
        out: list[Span] = []
        pf = self.pf
        if not pf:
            return out
        from .rules import file_view

        # With personal data on, the model reads names in file names as words (rules.file_view).
        for s in self._model_detect(pf, file_view(text) if self.pii else text):
            if s.type == "ACCOUNT" and self.refine and self.credential_not_account(text, s):
                s = Span(s.start, s.end, "SECRET", s.confidence, s.source)
            if s.type != "SECRET" and not self.pii:
                continue
            self.funnel["candidates_model"] += 1
            out += self.refine_secret(text, s) if self.refine and s.type == "SECRET" else [s]
        return out

    def _model_detect(self, pf, text: str) -> tuple[Span, ...]:
        store = self.store
        key = store.key_of(text) if store else hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()
        with self._cache_lock:
            hit = self._model_cache.get(key)
            if hit is not None:
                self._model_cache.move_to_end(key)
                return hit
        spans = tuple(pf.detect(text))  # a failure raises: nothing is cached, the request is blocked
        with self._cache_lock:
            self._model_cache[key] = spans
            if len(self._model_cache) > MODEL_CACHE:
                self._model_cache.popitem(last=False)
        if store:
            store.changed(self._cached)
        return spans

    @staticmethod
    def credential_not_account(text: str, span: Span) -> bool:
        """The model sometimes labels an API key in prose an account number ("the Datadog key for
        staging is 3f9a…"). Not shaped like card or bank digits, with a digit (so not a name such as
        `X-API-Key`), after a secret keyword: a secret."""
        value = text[span.start : span.end]
        before = text[max(0, span.start - 40) : span.start]
        return (any(c.isdigit() for c in value) and not _ACCOUNT_SHAPE.fullmatch(value)
                and bool(_KEYWORD_BEFORE.search(before)))

    def refine_secret(self, text: str, span: Span) -> list[Span]:
        """Tighten a model SECRET span. The model tends to run spans across neighboring
        `key=value` fields in logs and to tag UUIDs and hashes as secrets.

        Secrets do not contain whitespace (private keys are L1's job), so the span splits
        into pieces. Each piece loses edge punctuation and a leading `label=`. Pieces shaped
        like identifiers survive only when a secret keyword precedes them in prose or an
        assignment (not as a URL path segment).
        """
        out = []
        for a, b in _pieces(text, span.start, span.end):
            while a < b:  # an edge, or an escape JSON text leaves before a value (`password:\\n<value>`: doc-03, Nov 22)
                if text[a] in _EDGE:
                    a += 1
                elif text[a] == "\\":
                    j = a
                    while j < b and text[j] == "\\":  # at whatever depth the text is escaped
                        j += 1
                    if b - j > 1 and text[j] in "nrt":
                        a = j + 1
                    else:
                        break
                elif (past := _past_escape_letters(text, a, b)) > a:
                    a = past  # begun on an escape's letter, its backslash left out
                else:
                    break
            while b > a:  # an edge, or an escape JSON text leaves after a value (`\"`, `\n`: nb-01, Nov 18)
                if text[b - 1] in _EDGE:
                    b -= 1
                elif (end := _ESCAPE_AT_END.search(text, a, b)) and end.start() > a:
                    b = end.start()
                elif b - a > 1 and _SENTENCE_END.search(text[b - 2 : b]):
                    b -= 1
                else:
                    break
            path = _FILE_PREFIX.match(text, a, b)
            if path:
                a = path.end()
            a = _line_number_end(text, a, b)
            label = _LABEL.match(text, a, b) or _INNER_LABEL.search(text, a, b)
            if label:
                a = label.end()
            digest = _DIGEST.match(text, a, b)
            if digest:
                a = digest.end()
            url = _URL.match(text, a, b)
            if url:
                # In a URL the secret is the password, or a token-like path segment (webhooks).
                if url.group(1):
                    a, b = url.span(1)
                elif not any(shannon_entropy(seg) > 3.5 for seg in _URL_SEGMENT.findall(url.group(2))):
                    continue
            value = text[a:b]
            if len(value) < 8 or _CHANNEL.fullmatch(value):
                continue
            # A reference is not the value (os.environ["STRIPE_SECRET_KEY"], a header's name: rotate-01,
            # debug-01, Nov 18): every filter the rules apply to an assigned value, for the model too.
            # And without a joiner at its edge: the model took a fake Slack token's tail from its `-`,
            # `-FAKEfakeFAKEfake…` (self-01 on pi over DeepSeek, Dec 2), and `^fake` is the filter's.
            if self.rules and (self.rules.looks_like_placeholder(value, "all")
                               or self.rules.looks_like_placeholder(value.strip("-_"), "all")):
                continue
            # Or partway into a time: `2026-11-18T09:12:03.114Z` at a log line's start was taken from its
            # month (be-01 on pi, Dec 4). The whole run of a time's characters around it is judged.
            lo, hi = a, b
            while lo > 0 and text[lo - 1] in _TIME_RUN:
                lo -= 1
            while hi < len(text) and text[hi] in _TIME_RUN:
                hi += 1
            if _TIMESTAMP.fullmatch(text, lo, hi):
                continue
            # The model often starts a span partway into an id (".../accounts/e|65d2c19-..."):
            # judge the whole run of hex digits and hyphens around the piece.
            lo, hi = a, b
            while lo > 0 and text[lo - 1] in _HEX_RUN:
                lo -= 1
            while hi < len(text) and text[hi] in _HEX_RUN:
                hi += 1
            run = text[lo:hi]
            if _IDENTIFIER.fullmatch(value) or (run != value and _IDENTIFIER.fullmatch(run) and len(run.strip("-")) >= 16):
                # The secret word must be on the id's own line: `Authorization: Bearer …` a line above
                # a request id made it a secret (debug-01 on Codex, Nov 18).
                before = _LINE_BREAK.split(text[max(0, lo - 40) : lo])[-1]
                if before.endswith("/") or not _KEYWORD_BEFORE.search(before):
                    continue
            # A path of ids and words, from no root keepmum knows: agy's own folder, `<appDataDir>/brain/<uuid>/scratch/`,
            # as the model wrote it in a summary (wf-01 on agy, Dec 5). A key in a path has more in it than an id's
            # hex and a word's lowercase letters; one a secret word names on its line is still one.
            pieces = [p for p in value.split("/") if p]
            # Or of words alone, a capital at most at a word's start: a folder named after a person, `Margaret
            # Thornbury/project/.codex`, the surname on (fn-05 on Codex, Dec 6).
            # A piece cut short to its dot (`Thornbury/project/.` of `/.git`, the model stopped there) is no piece.
            named = [p for p in pieces if p.strip(".")]
            words = len(named) > 1 and all(_WORD_PIECE.fullmatch(p) for p in named)
            if words or (len(pieces) > 1 and all(_IDENTIFIER.fullmatch(p) or _PLAIN_PIECE.fullmatch(p) for p in pieces)
                         and any(_IDENTIFIER.fullmatch(p) and len(p.strip("-")) >= 16 for p in pieces)):
                before = _LINE_BREAK.split(text[max(0, a - 40) : a])[-1]
                if before.endswith("/") or not _KEYWORD_BEFORE.search(before):
                    continue
            out.append(Span(a, b, span.type, span.confidence, span.source))
        return out

    @staticmethod
    def split_pii(text: str, span: Span) -> list[Span]:
        """A model personal-data span cut into the fields it ran over: at a line break escaped in JSON
        text, and at a comma with no space after it (a CSV row). The model gave one ADDRESS over
        `张伟,+86 138 0013 8000,110101199003071234`, and one PERSON over two lines (i18n-01, Nov 18). An
        address's own `, ` keeps it whole."""
        if span.type == "SECRET" or not span.source.startswith("pf"):
            return [span]
        cuts = [m.span() for m in _PII_CUT.finditer(text, span.start, span.end)]
        if not cuts:
            return [span]
        out, at = [], span.start
        for a, b in cuts + [(span.end, span.end)]:
            if a > at:
                out.append(Span(at, a, span.type, span.confidence, span.source))
            at = b
        return out

    @staticmethod
    def trim_pii(text: str, span: Span) -> Span | None:
        """Model personal-data spans often carry punctuation at the edges ("/alex" in a path)."""
        if span.type == "SECRET" or span.source.startswith("rules"):
            return span
        a, b = span.start, span.end
        while a < b and text[a] in _PII_EDGE:
            a += 1
        while b > a and text[b - 1] in _PII_EDGE:
            b -= 1
        if span.type == "EMAIL":
            # An address has no space: the model ran one over the domain written after it,
            # `margaret.thornbury@gmail.com gmail.com` (data-01 on Claude Code, Nov 21).
            at = next((m for m in re.finditer(r"\S+", text[a:b]) if "@" in m.group()), None)
            if at:
                a, b = a + at.start(), a + at.end()
                while a < b and text[a] in _PII_EDGE:
                    a += 1
                while b > a and text[b - 1] in _PII_EDGE:
                    b -= 1
            # An address starts at a letter, digit or `_`: not at the mark a script joined it to its name
            # with, `Margaret Thornbury~margaret.thornbury@gmail.com` (data-01 on Claude Code over DeepSeek,
            # Dec 2: `~margaret.thornbury` went as the address).
            while a < b and not (text[a].isalnum() or text[a] == "_"):
                a += 1
        if span.type == "PHONE":  # a number starts at a digit, +, or (: not at the name before it (i18n-01)
            while a < b and not (text[a].isdigit() or text[a] in "+("):
                a += 1
            # Nor at a count before its +: `uniq -c` printed `   1 +33 1 5550 2020` (data-01 on DeepSeek, Nov 30).
            plus = text.find("+", a, b)
            if plus > a and text[a:plus].strip().isdigit():
                a = plus
        if span.type not in ("EMAIL", "URL") and a < b:
            # A name in a path or file name: not the folders before it, nor the rest of the file
            # name after it (clients/Margaret Thornbury_resume.md is Margaret Thornbury). Every type
            # but addresses with their own dots and underscores, so that no span the model also
            # gives (an ADDRESS over Thornbury_cover) merges the name back into the file name.
            from .rules import _EXT_AFTER

            value = text[a:b]
            if "/" in value:
                a += value.rindex("/") + 1
            # Cut at `_resume`, `_cover_letter`: an underscore before a lowercase word. Names are
            # capitalized, so Margaret_Thornbury stays whole.
            cut = next((i for i in range(a, b) if text[i] == "_" and text[i + 1:i + 2].islower()
                        or text[i] == "." and _EXT_AFTER.match(text, i)), b)
            b = cut
            while b > a and text[b - 1] in _PII_EDGE + " ":
                b -= 1
        if span.type == "PERSON" and a < b:
            a, b = _name_only(text, a, b)
        if span.type == "ADDRESS" and a < b:
            b = _to_word_end(text, b)
        a = _past_count(text, a, b, span.type)
        return Span(a, b, span.type, span.confidence, span.source) if a < b else None

    @staticmethod
    def keep_pii(text: str, span: Span, strict: bool = False) -> bool:
        """Drop model personal-data spans that are log noise or, unless `strict`, reserved example values."""
        value = text[span.start : span.end]
        before = text[max(0, span.start - 40) : span.start]
        if _dump_fields(text, span.start, span.end):
            return False
        # A time in a log is no one's name or number, whatever the model calls it: `timestamp 2026-01-15T10:30:00Z
        # logged` was a PERSON (Drawerrr's public cases, Dec 29).
        if _TIMESTAMP.fullmatch(value.strip().replace(" ", "T", 1)):
            return False
        if strict and span.source.removeprefix("rules:") in (*STRICT_CHECKS, "luhn", "iban"):
            return True  # a label, a checksum or a decoded value says what it is
        if span.type == "ACCOUNT":
            after = text[span.end : span.end + 16]
            if _UNIT_AFTER.match(after) or text[span.start - 1 : span.start] == "." or after[:1] == "." and after[1:2].isdigit():
                return False  # a count, a size, or part of a decimal number
            digits = sum(c.isdigit() for c in value)
            keyword = bool(_ACCOUNT_KEYWORD.search(before))
            # Short runs of digits are everywhere (sizes, ids, counters): only after an account word.
            return keyword or bool(_ACCOUNT_SHAPE.fullmatch(value)) and (digits >= 10 or not value.isdigit())
        if span.type == "DATE":
            # A personal date is a date of birth; today's date or a release date is not.
            return not _TIME_OF_DAY.search(value) and bool(_BIRTH_BEFORE.search(text[max(0, span.start - 60) : span.start]))
        if span.type == "URL":
            return "://" in value  # an API path is not a personal URL
        if span.type == "EMAIL":
            # A domain without a dot is no mail domain: Codex's plugin ids, gmail@openai-curated-remote (Nov 18).
            if "." not in value.rpartition("@")[2]:
                return False
            reserved = _RESERVED_EMAIL.search(value) and (not strict or _NOBODY_EMAIL.match(value))
            return not (reserved or _ROLE_EMAIL.match(value))
        if span.type == "PHONE":
            # A file's links, owner, group and size in `ls -l`, before its date: `1 501 dialout 1288 Nov 30`
            # (an owner with no name in a container: data-01 on DeepSeek, in Docker, Nov 30).
            gap = len(text[span.end:]) - len(text[span.end:].lstrip(" \t"))
            listing = (gap and _LISTING_DATE.match(text, span.end + gap)
                       and _LISTING_MODE.search(text[max(0, span.start - 40):span.start]))
            return not (not strict and _fictional_phone(value) or listing)
        if span.type == "PERSON":
            # A name has a capital or a space; it is no dot-file (.git, .codex in a listing), no
            # handle or path, and no city (北京 in a table of cities: i18n-01, Nov 18).
            return not (_IDENTIFIER_WORD.fullmatch(value) or value[:1] in ".@" or "/" in value or "@" in value
                        or value.strip() in _PROJECT_FILES
                        or value.rstrip("市") in _PLACES or value.strip().lower() in _AGENT_NAMES
                        or value.isascii() and " " not in value.strip() and not any(c.isupper() for c in value)  # n-rw-r--r
                        # A word and a number, no capital: `len 21`, a script's output (data-01 on DeepSeek, Nov 30).
                        or value.isascii() and any(c.isdigit() for c in value) and not any(c.isupper() for c in value)
                        # A file's owner and group in `ls -l`: `nobody nogroup`, what Claude Code's Linux sandbox
                        # shows for each file it hides (data-01 on DeepSeek, in Docker, Nov 30); `root wheel`.
                        or all(w in _UNIX_ACCOUNTS for w in value.split())
                        or _line_label(text, span.start, span.end))
        if span.type == "ADDRESS":
            # A file's size, date and name in `ls -l`: `290 Nov 29 20:33 en` (i18n-01 on DeepSeek, Nov 30).
            return _plausible_address(value) and not _LISTING_DATE.search(value)
        return True


_DUMP_FIELD = re.compile(r"[0-9A-Fa-f]{2,16}:?")
# A dump's offset: 6 digits or more (od, hexdump), or 4 or more and a colon (xxd). Groups of 4 digits are
# a card's or a phone's (`4539 1488 0343 6467 4929 …`, two cards on a line, read as an offset and 14 bytes).
_LINE_OFFSET = re.compile(r"[ \t]*(?:[0-9A-Fa-f]{6,16}:?|[0-9A-Fa-f]{4,5}:)[ \t]")
DUMP_LINE_MIN = 8  # bytes a dump's line shows
SHOWN_DIGITS_MAX = 4  # digits `od -c` shows as characters, in a guess of its bytes, that make it a number of someone's


_json_lines_last: tuple = (None, -1, -1, [])


def _json_lines(text: str, lo: int, hi: int) -> list[tuple[str, list[int]]]:
    """The JSON strings in text[lo:hi], decoded, each with where its characters start in text: kept for the
    last line asked, as each guess in one tool output asks for the same (agy's, one line of JSON). One
    tuple, read once and replaced whole: redaction runs in threads."""
    global _json_lines_last
    from ..decoded import json_strings

    last = _json_lines_last
    if last[0] is text and last[1] == lo and last[2] == hi:
        return last[3]
    lines = [(d, [p[0] + lo for p in places]) for d, places in json_strings(text[lo:hi], 1)]
    _json_lines_last = (text, lo, hi, lines)
    return lines


def _dump_fields(text: str, a: int, b: int) -> bool:
    """Whether text[a:b] is only fields of a dump: offsets and bytes written as numbers, on lines that are
    all a dump's. `od -c` of a Chinese CSV writes each byte of 北 as an octal number (`345 214 227`), and the
    model took runs of them for phone and account numbers (i18n-01 on opencode and agy, Dec 4). A byte is
    no number of anyone's: what the dump shows decoded is checked as text (keepmum/decoded/). What a dump
    shows as text, `od -c`'s characters (`1   3   8`, a phone's digits) or a text column, stays a guess. In a JSON
    document (agy's tool output) the line is read decoded, its escaped new lines as new lines."""
    from ..decoded.dumps import _byte_row, _dump_bytes, _od_c
    from ..decoded.text import _shown

    tokens = text[a:b].split()
    # `od -c`'s characters beside the bytes: a few digits are no one's number (`5 345 217 267`, the 5 of 15号
    # and the bytes of 号: i18n-01 on opencode, Dec 4); more stay a guess, read as what the dump shows.
    chars = [t for t in tokens if len(t) == 1 or len(t) == 2 and t[0] == "\\"]
    if (not tokens or len(chars) == len(tokens) or sum(t.isdigit() for t in chars) >= SHOWN_DIGITS_MAX
            or not all(_DUMP_FIELD.fullmatch(t) for t in tokens if t not in chars)):
        return False
    lo, hi = text.rfind("\n", 0, a) + 1, text.find("\n", b)
    hi = len(text) if hi < 0 else hi
    view, at, to = text, a, b
    if text.find("\\", lo, hi) >= 0:
        for decoded, starts in _json_lines(text, lo, hi):
            if starts[0] <= a < b <= starts[-1] + 1:
                view, at, to = decoded, bisect.bisect_right(starts, a) - 1, bisect.bisect_left(starts, b)
                break
    first, last = view.rfind("\n", 0, at) + 1, view.find("\n", to)
    shown = []
    for line in view[first : len(view) if last < 0 else last].split("\n"):
        line = line.rstrip("\r")
        # A dump's line shows 8 bytes or more, after an offset at its start or none: a card number on
        # its own line (`4111 1111 1111 1111`) reads as an offset and 6 bytes.
        raw = _od_c(line)
        if raw is None and _LINE_OFFSET.match(line):
            raw = _dump_bytes(line)
        if raw is not None and len(raw) >= DUMP_LINE_MIN:
            shown.append(_shown(raw))
        elif (row := _byte_row(line)) is not None and len(row[0]) >= DUMP_LINE_MIN:
            shown.append(row[1] or "")
        else:
            return False
    # A number the dump shows as text, in its text column, is that text.
    return " ".join(tokens) not in "".join(shown)


# Unix accounts and groups every system has, as `ls -l` and `ps` print them: never a person.
_UNIX_ACCOUNTS = frozenset("nobody nogroup nfsnobody root wheel staff admin daemon bin sys adm users "
                           "dialout www-data everyone".split())
# A file's type and permissions in `ls -l` (-rw-r--r--@), maybe its link count, before the guess.
_LISTING_MODE = re.compile(r"[-dlcbps][rwxsStT-]{9}[@+.]?(?:[ \t]+\d+)?[ \t]*$")
_LISTING_DATE = re.compile(r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}\d{1,2} +(?:\d{1,2}:\d{2}|\d{4})\b")
# Lowercase words that are part of a name: van Gogh, de la Cruz, bin Salman.
_NAME_PARTICLES = frozenset("van von vom de da di du del della der den des la le lo bin ibn al el dos das do "
                            "ten ter zu y e".split())


def _line_label(text: str, a: int, b: int) -> bool:
    """text[a:b] is a line's label in capitals that starts other lines too: `CUST Dev Patel`, a
    script's `print "CUST", name` (data-01 on DeepSeek, Nov 30). A surname written in capitals
    (`MOREAU Lucas`) starts no other line."""
    word = text[a:b]
    if not (word.isascii() and word.isalpha() and word.isupper() and len(word) >= 2):
        return False
    if text[text.rfind("\n", 0, a) + 1:a].strip():
        return False
    return len(re.findall(rf"(?m)^[ \t]*{word}[ \t]", text)) >= 3


# A count or a place in a list, which no name has for a word: `2` (awk's `print n, name` sorted, `uniq -c`),
# `2.`, `(2)`, `#2`, `2:`, `x2`.
_COUNT_WORD = re.compile(r"[#(\[]?\d+[.):\]]?|[x×]\d+|\d+[x×]")
# A word: no space in it, nor a tab or line break escaped in JSON text (`2\tDev Patel`).
_A_NAME_WORD = re.compile(r"(?:(?!\\[tnr])\S)+")


def _name_only(text: str, a: int, b: int) -> tuple[int, int]:
    """A name without the lowercase words the model ran it over: `closed Dev Patel`, a ticket's status
    and then its customer, printed with spaces (data-01 on DeepSeek, Nov 30); nor a count before or after
    it: `2 Dev Patel`, awk's count of a customer's tickets sorted (data-01 on pi over DeepSeek, Dec 2: the
    count went with the name, and the model read the listing without it). A particle (van, de) is part of
    the name; a span with no capital or script without case (张伟) is left as it is (a name may be written
    in lowercase), but for its counts."""
    words = list(_A_NAME_WORD.finditer(text, a, b))
    cased = any(w.group()[:1].isupper() or not w.group().isascii() for w in words)

    def stray(w: re.Match) -> bool:
        word = w.group().rstrip(",;")
        return bool(_COUNT_WORD.fullmatch(word)) or cased and (
            word.isascii() and word.isalpha() and word.islower() and word not in _NAME_PARTICLES)

    i, j = 0, len(words)
    while i < j and (stray(words[i]) or cased and i == 0 and _line_label(text, words[i].start(), words[i].end())):
        i += 1
    while j > i and stray(words[j - 1]):
        j -= 1
    if i == j:
        return a, b
    a, b = words[i].start(), words[j - 1].end()
    while b > a and text[b - 1] in ",;:":
        b -= 1
    return a, b


class ModelUnavailable(RuntimeError):
    pass


def load_model():
    """pf-serve with the pinned model, started. Fails loudly, never silently weaker."""
    from .pfserve import PfServe, PfServeError, find_binary, find_model

    off = "or run with the rules only: `keepmum model off`"
    binary, model = find_binary(), find_model()
    if binary is None:
        raise ModelUnavailable(f"pf-serve is not installed: build it with native/pf-serve/build.sh, {off}.")
    if model is None:
        raise ModelUnavailable(f"the Privacy Filter model is not downloaded: run `keepmum setup`, {off}.")
    try:
        return PfServe(binary, model)
    except (PfServeError, OSError) as e:
        raise ModelUnavailable(f"the Privacy Filter model did not load ({e}); {off}.") from e


def default_pipeline(pii: bool = False, rules_only: bool = False, allow_strings=(), allow_patterns=(),
                     pass_types=(), mask_rules=(), off_rules=(), strict: bool = False) -> Pipeline:
    """The v1 pipeline: the rules, then the model unless `rules_only` (detect.model = false)."""
    p = Pipeline(RulesDetector(), None if rules_only else load_model(), pii=pii)
    p.apply_settings(pass_types, mask_rules, allow_strings, allow_patterns, off_rules, strict=strict)
    return p


class ModelSwitch:
    """`detect.model`, applied while running. pf-serve starts and stops off the request path, and
    the swap waits for the scan in progress (`lock`, the proxy's scan lock), so a request sees the
    model or not, never half of it. Until the model has loaded, requests are scanned as before."""

    def __init__(self, pipeline: Pipeline, lock: threading.Lock, loader=None):
        self.pipeline, self.lock, self.loader = pipeline, lock, loader or load_model
        self.wanted = pipeline.pf is not None
        self._busy = threading.Lock()
        self.thread: threading.Thread | None = None

    def want(self, on: bool) -> None:
        self.wanted = on
        if on != (self.pipeline.pf is not None) or (not on and self.pipeline.model_error):
            self.thread = threading.Thread(target=self._apply, name="keepmum-model", daemon=True)
            self.thread.start()

    def _apply(self) -> None:
        with self._busy:
            while self.wanted != (self.pipeline.pf is not None):
                if self.wanted:
                    try:
                        pf = self.loader()
                    except ModelUnavailable as e:
                        self.pipeline.model_error = str(e)
                        log.error("model on, but %s Scanning with the rules only.", e)
                        return
                    with self.lock:
                        self.pipeline.model_error = None
                        self.pipeline.set_model(pf)
                    log.info("model on: scanning with %s", self.pipeline.name)
                else:
                    with self.lock:
                        old = self.pipeline.pf
                        self.pipeline.set_model(None)
                    old.close()
                    log.info("model off: scanning with the rules only")
            if not self.wanted:
                self.pipeline.model_error = None
