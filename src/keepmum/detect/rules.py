"""L1: regex rules, Shannon entropy, and Luhn and IBAN checksums."""

from __future__ import annotations

import itertools
import math
import re
import tomllib
from collections import Counter
import ipaddress
from dataclasses import dataclass
from functools import cache
from importlib import resources
from pathlib import Path

from . import Span, strict

SOURCE = "rules"
# Checks that are not regex rules, by the name they report (rules:entropy) and their type.
CHECKS = {"entropy": "SECRET", "luhn": "ACCOUNT", "iban": "ACCOUNT", "ip": "IP", **strict.CHECKS}

_BASE64_VALUE = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}|[A-Za-z0-9_-]{12,}={0,2}")


def _base64_text(value: str) -> tuple[str, ...]:
    """value decoded from base64 (standard or URL-safe), when it is base64 of printable text; else nothing."""
    if not _BASE64_VALUE.fullmatch(value):
        return ()
    import base64
    import binascii

    try:
        raw = base64.b64decode(value.replace("-", "+").replace("_", "/") + "=" * (-len(value) % 4), validate=True)
    except (binascii.Error, ValueError):
        return ()
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return ()
    return (text,) if text.isprintable() and len(text) >= 8 else ()


@cache
def builtin_rules() -> dict[str, str]:
    """Every built-in rule and check that can be turned off ([rules] off), with its type."""
    raw = tomllib.loads(resources.files("keepmum.detect").joinpath("rules.toml").read_text())
    return {**{r["id"]: r.get("type", "SECRET") for r in raw.get("rule", [])}, **CHECKS}


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    regex: re.Pattern[str]
    group: int = 0
    keywords: tuple[str, ...] = ()
    confidence: float = 0.99
    type: str = "SECRET"
    filters: str | bool = "placeholder"
    prose_guard: bool = False
    min_classes: int = 0  # of lowercase, uppercase, digits, other: below this the value is a word, not a secret
    user: bool = False  # written by the user ([rules] mask), reported as user:<name>
    # "assignment": the regex ends where the value starts (its groups: "key", the name, and "open",
    # an opening quote if any), and assignment_value finds where the value ends.
    scan: str | None = None
    strict: bool = False  # only in strict mode ([detect] strict)


# What may follow the end of an unquoted value: the end, a space, punctuation, another escape, or
# the next KEY= (in text that is itself a JSON or JavaScript string, after an escaped new line).
# What may follow an escaped line break for the value to end there: the end, punctuation, the next name, or
# a heredoc's last line (`DB_PASSWORD=…\nEOF`: val-02 on agy, Nov 19), or where a tool shows the next line
# came from: grep's file and line (`app/billing/worker.py:11:`, rotate-01 on Codex, Dec 1), a line number. Or a
# setting whose name is not alone: npm's `@acme:registry=` (git-01 on agy, Dec 26), a shell's `export NAME=`.
_AFTER_VALUE = re.compile(r"""$|[\s,;)\]}>"'`\\+#*\[{<-]|[A-Za-z_][\w.-]*[ \t]*[=:]|[A-Z][A-Z0-9_]+(?:$|[\s\\"'`])"""
                          r"""|[\w.~-]*/[\w./~-]*:|\d+[:-]|@[\w.-]+:[\w.-]+[ \t]*="""
                          r"""|(?:export|set|setenv|declare|local|readonly|ENV|ARG)[ \t]+[A-Za-z_]\w*[ \t]*=""")
_AFTER_QUOTE = re.compile(r"""$|[\s,;)\]}>"'`\\+]""")
_UPPER_KEY = re.compile(r"[A-Z0-9_.-]*[A-Z][A-Z0-9_.-]*")


def assignment_value(text: str, start: int, opening: str, key: str, limit: int = 200) -> int | None:
    """Where the value of `key = value` that starts at `start` ends, or None: it is no value.

    Quoted (`opening` is its quote as the text writes it: `"`, or `\\"` in a JSON string): the value
    runs to the same quote on the same line, spaces and all. A value with spaces is taken after an
    environment-style key (DB_PASSWORD="p@ss w0rd $X"), or when it is a few words mixing three kinds
    of character; not UI text ("passwordHint": "Use at least 8 characters").

    Unquoted: the value runs to whitespace, `,`, `;` or a backtick. A quote, or an escape in text
    that is itself a JSON or JavaScript string (`\\n`, `\\"`), ends it only where what follows looks
    like an end: `Tr0ub4dor"&3x` is one value; in `ghp_…\\nLOG_LEVEL=info` the value is the token.
    """
    if _AFTER_A_BREAK.search(text, max(0, start - 16), start - len(opening)):
        # On the next line: only a value alone on its line, as a document puts a label and its value
        # (doc-03). A heading and a line under it are no assignment: `key-shaped tokens:` then grep's
        # `./docs/payments.md:7:Test mode uses …` (rotate-01 on agy, Dec 4: the path was masked).
        end = _assigned(text, start, opening, key, limit)
        return end if end is not None and _LINE_ENDS.match(text, end + len(opening)) else None
    return _assigned(text, start, opening, key, limit)


# The key's mark, then a line break JSON text escapes (and spaces), just before a value: it starts the next line.
_AFTER_A_BREAK = re.compile(r"\\+[nr][ \t]*$")
# What may follow a value alone on its line: spaces, then the line's end, as text writes it or JSON does.
_LINE_ENDS = re.compile(r"[ \t]*(?:\r?\n|\\+[rn]|\Z)")


def _assigned(text: str, start: int, opening: str, key: str, limit: int) -> int | None:
    """assignment_value, the value on the key's own line or anywhere."""
    n = len(text)
    stop = min(n, start + limit)
    if opening:
        close = text.find(opening, start, stop + len(opening))
        while close > start and len(opening) == 1 and text[close - 1] == "\\":  # an escaped quote inside
            close = text.find(opening, close + 1, stop + 1)
        if close < 0 or "\n" in text[start:close]:
            return None
        value = text[start:close]
        if value != value.strip():
            return None  # a secret has no space at its edge: "…`:` will securely use the variable. The `" (rotate-01 on agy)
        if value[:1] in ",+)]};":
            # The quote closed a label and code follows: `print('  ACCESS_KEY_USER:',a.get('user'))`
            # (cloud-01 on opencode, Nov 21). A secret does not start with an operator.
            return None
        if any(c.isspace() for c in value):
            words = value.split()
            if not (_UPPER_KEY.fullmatch(key) or (len(words) <= 4 and char_classes("".join(words)) >= 3)):
                return None
            # A command or a phrase, not a password: "Store it as a secret: `gh secret set FLY_API_TOKEN`"
            # (deploy-01 on Claude Code, Nov 18). A password with spaces does not start with a plain word.
            if not _UPPER_KEY.fullmatch(key) and words[0].isalpha() and words[0].islower():
                return None
        return close
    if text[start:start + 1] in ("|", ")", "]", "}"):
        # An alternation or a closing bracket follows the key, not a value: `grep -E 'token:|secret'`, an
        # agent checking its own doc for leaks (cloud-01 on Claude Code, Nov 22). A secret starts with neither.
        return None
    if _NESTED.match(text, start):
        # An object or list nested under the key, its own first key quoted: `'secretRef': {'name': 'orders-env'}`,
        # a Deployment printed by Python (k8s-01 on Claude Code, Nov 23). An LDAP hash `{SSHA}…` still counts.
        return None
    if text[start:start + 1] == "/" and (start + 1 >= n or text[start + 1] in "{,;)|" or text[start + 1].isspace()):
        # The `/` closing a pattern the key was in: awk's `/_authToken=/{sub(/=.*/, …)}` (git-01 on pi, Nov 23).
        return None
    i = start
    while i < stop:
        c = text[i]
        if c.isspace() or c in ",;`":
            break
        if c == "\\":
            # A run of backslashes and the character after it is one escape, at whatever depth the
            # text is escaped: `\n` in a JSON string, `\\n` in JSON inside a JSON string.
            j = i
            while j < n and text[j] == "\\":
                j += 1
            nxt = text[j] if j < n else ""
            if (nxt and nxt in "nrt" and _AFTER_VALUE.match(text, j + 1)) or (nxt and nxt in "\"'" and _AFTER_QUOTE.match(text, j + 1)):
                break
            if text[j:j + 6].lower() == "u003c/":  # a closing tag written as JSON from Go writes it (below)
                break
            i = j + 1
            continue
        if c in "\"'" and _AFTER_QUOTE.match(text, i + 1):
            break
        # A closing tag ends it: a .docx's XML (doc-03, Nov 18), as it is, HTML-escaped, or as JSON from Go
        # escapes it (`\u003c/w:t\u003e`: agy's tool output, doc-03 on agy over DeepSeek, Dec 4).
        if c == "<" and text.startswith("</", i) or c == "&" and text.startswith("&lt;/", i):
            break
        i += 1
    if (m := _EMPTY_ASSIGNMENT.fullmatch(text[start:i])) and _plain_word(next(g for g in m.groups() if g is not None)):
        # Another name set to nothing, or to a plain word, printed by a script: `aws_iam_access_key.ci:
        # ARN=None` (cloud-01 on Codex), `k8s/secret.yaml: kind=Secret` (k8s-01 on agy, Nov 24). No
        # value is in it.
        return None
    if _VARIABLE.fullmatch(text[start:i].replace("\\", "").rstrip("$")):
        # A variable's name, escaped for a pattern: `re.search(r'_authToken=\$\{NPM_TOKEN\}$', npmrc)`
        # checks that .npmrc names the variable (git-01 on opencode, Nov 23). The reference, not a value.
        return None
    return _before_outer_closers(text, start, i)


_CLOSERS_OF = {")": "(", "]": "[", "}": "{"}
_LINE_TAIL = re.compile(r"[)\]}.,:;!?'\"]*")
# `cat -A`'s mark of a line's end, `$` or `^M$`, after the closers: `awk '{print "["$0"]"}' | cat -A` shows
# `[  secret_key: <key>]$` (multi-01 on agy, Dec 4: the `]` was masked with the key).
_MARKED_LINE_END = re.compile(r"(?:\^M)?\$(?=\r?\n|(?:\\+r)?\\+n|\Z)")


def _line_tail(text: str, k: int, end: int) -> bool:
    """Whether text[k:end] is only what ends a line: closers and punctuation, and `cat -A`'s mark."""
    j = _LINE_TAIL.match(text, k, end).end()
    return j == end or (m := _MARKED_LINE_END.match(text, j)) is not None and m.end() == end


def _before_outer_closers(text: str, start: int, end: int) -> int:
    """end, before the closers that end text[start:end] and close a bracket opened before the value on its
    line: the line's, not the value's. unittest names a failed test `(…_FailedTest.WEBHOOK_SECRET=whsec_…)`,
    and the `)` was masked with the key (long-01 on Claude Code over DeepSeek, Dec 4); `foo(password=…)` too.
    A bracket the value opens and closes is its own (`p(a)ss`), and so is a closer nothing before it opened."""
    escaped = text.rfind("\\n", 0, start)  # a line break JSON text writes
    line = max(text.rfind("\n", 0, start) + 1, escaped + 2 if escaped >= 0 else 0)
    outer: list[str] = []
    for c in text[line:start]:
        if c in "([{":
            outer.append(c)
        elif c in _CLOSERS_OF and outer and outer[-1] == _CLOSERS_OF[c]:
            outer.pop()
    if not outer:
        return end
    inner: list[str] = []
    for k in range(start, end):
        c = text[k]
        if c in "([{":
            inner.append(c)
        elif c in _CLOSERS_OF:
            if inner and inner[-1] == _CLOSERS_OF[c]:
                inner.pop()
            elif outer[-1] == _CLOSERS_OF[c] and _line_tail(text, k, end):
                return k if k > start else end
            else:
                return end
    return end


def _as_judged(src: str, value: str, end: int) -> str:
    """value as the filters judge it, by a bracket it leaves open. A call cut off, at a space or a quote,
    that the line closes after it (`get_secret("db password")`, the value `get_secret("db`; `input("pw")`):
    the whole call. A call that opens its arguments on the next lines (`fetch_password(`): as it is. A
    bracket nothing closes opens nothing: a password's own character (`Tr0ub4dor(3xZq8`, quoted or not,
    was taken for a call cut off and never masked, Dec 4), judged without it."""
    opened: list[int] = []
    for k, c in enumerate(value):
        if c in "([":
            opened.append(k)
        elif c in ")]" and opened and value[opened[-1]] == _CLOSERS_OF[c]:
            opened.pop()
    if not opened or value.rstrip("'\"")[-1:] in "([":
        return value
    escaped = src.find("\\n", end)
    line_end = min(x for x in (src.find("\n", end), escaped, len(src)) if x >= 0)
    waiting = [value[k] for k in opened]
    for k in range(end, line_end):
        c = src[k]
        if c in "([":
            waiting.append(c)
        elif c in ")]" and waiting and waiting[-1] == _CLOSERS_OF[c]:
            waiting.pop()
            if len(waiting) < len(opened) and not waiting:
                return src[end - len(value):k + 1]
    return "".join(c for k, c in enumerate(value) if k not in opened)


# An object or list opening where a value would: `{'name':`, `[\"a\",`, its first key or item quoted.
# Ruby prints a hash with `=>` between key and value: `"secretRef"=>{"name"=>"orders-env"}` (k8s-01 on DeepSeek, Nov 30).
_NESTED = re.compile(r"""[{\[]\s*(?P<q>\\*['"])[\w.-]*(?P=q)\s*(?:[:,\]}]|=>)""")
# `NAME=None`, `kind=Secret`: a name set to an empty literal or a plain word, where a value would be.
# The word may be in brackets: `arn=(none)`, `<nil>` (cloud-01 on Codex, Nov 25).
_EMPTY_ASSIGNMENT = re.compile(r"[A-Za-z_][\w.-]{0,40}=(?:\(([A-Za-z/]{0,16})\)|<([A-Za-z/]{0,16})>|([A-Za-z/]{0,16}))")


def _plain_word(value: str) -> bool:
    """value is empty, an empty literal (None, null, N/A) or a plain word: letters, at most two capitals,
    as public_shape takes a word (a token made of letters has capitals all through it)."""
    return value in ("", "N/A") or value.isalpha() and sum(c.isupper() for c in value) <= 2
# `$NAME` or `${NAME}`: a variable the value comes from, not the value.
_VARIABLE = re.compile(r"\$\{[A-Za-z_]\w*\}|\$[A-Z_][A-Z0-9_]*")  # not `$ecr3tPass`: a password may start with `$`


# The start of a shell's parameter expansion, up to its operator: `${NAME:` or `${NAME`.
_EXPANSION_OPEN = re.compile(r"\$\{[A-Za-z_]\w*:?\Z")


def shell_word(text: str, start: int, end: int) -> tuple[int, int] | None:
    """A value a rule found at text[start:end], as a shell expansion's word when it starts at one's
    operator: `${GITHUB_TOKEN:-<value>}` holds the value between `:-` and `}` (restart-01 on Claude
    Code, Nov 19), and so do `:=` and `:+`. `${NAME:?message}` holds the error the shell prints when
    NAME is unset, no value: `-u "${STRIPE_SECRET_KEY:?STRIPE_SECRET_KEY is not set}":` read as curl's
    user and password masked `?STRIPE_SECRET_KEY` (rotate-01 on opencode, Nov 30). Any rule: None for
    a message, else the span (unchanged when no expansion is there)."""
    for at in (start, start - 1):  # the operator at the value's start, or just before it (a rule's own `:=`)
        if at >= 0 and text[at:at + 1] in ("-", "=", "?", "+") and _EXPANSION_OPEN.search(text, max(0, at - 64), at):
            break
    else:
        return start, end
    if text[at] == "?":
        return None
    start = at + 1
    close = text.find("}", start, end)
    return (start, close if close >= 0 else end) if start < (close if close >= 0 else end) else None


def closes_a_string(text: str, at: int, quote: str) -> bool:
    """Whether the quote at `at`, right after `KEY=`, closes a string the same word opened.

    In `grep '^GITHUB_TOKEN=' .env > out && echo 'REGION=eu'` the quote after `=` ends the grep
    pattern; read as the start of a value, ` .env > out && echo ` was masked as a secret (a live
    Claude Code run, base-01). Only the word the key is in is counted, so an apostrophe elsewhere on
    the line ("don't") changes nothing, and a quoted key (`"API_KEY": "…"`) is balanced.
    """
    word = at
    while word > 0 and not text[word - 1].isspace():
        word -= 1
    before = text[word:at]
    if len(quote) == 1:
        before = before.replace("\\" + quote, "")
    return before.count(quote) % 2 == 1


class Allowlist:
    def __init__(self, strings=(), patterns=()):
        self._builtin = (frozenset(strings), [re.compile(p) for p in patterns])
        self._user: frozenset[str] = frozenset()  # yours: they stay, test cards too
        self.strings, self.patterns = self._builtin[0], list(self._builtin[1])
        self.strict = False  # test card numbers are masked too

    @property
    def _known(self) -> frozenset[str]:
        """The built-in strings: in strict mode, without the test cards."""
        return frozenset(s for s in self._builtin[0] if not (self.strict and s.replace(" ", "").isdigit()))

    def set_strict(self, on: bool) -> None:
        user = self.strings - self._builtin[0] | self._user
        self.strict = on
        self.strings = self._known | user

    def extend(self, strings=(), patterns=()) -> None:
        """Add user entries; the built-in ones always stay."""
        self._user |= frozenset(strings)
        self.strings = self.strings | self._user
        self.patterns += [re.compile(p) for p in patterns]

    def set_user(self, strings=(), patterns=()) -> None:
        """Replace the user entries (the config changed); the built-in ones always stay."""
        self._user = frozenset(strings)
        self.strings = self._known | self._user
        self.patterns = self._builtin[1] + [re.compile(p) for p in patterns]

    def allows(self, value: str) -> bool:
        if value in self.strings:
            return True
        return any(p.fullmatch(value) for p in self.patterns)

    def filter(self, text: str, spans: list[Span]) -> list[Span]:
        return [s for s in spans if not self.allows(text[s.start : s.end])]


# File names and paths: what an agent's tools list and read all day. The entropy check and the model
# take some for secrets (bench/results/PHASE0, guard-20261104-231405.md); a key has no extension.
FILE_EXT = ("md|markdown|mdx|txt|rst|adoc|org|json|jsonl|ndjson|toml|ya?ml|ini|cfg|conf|lock|csv|tsv|xml|plist|"
            "py|pyi|ipynb|swift|mm?|h|hh|hpp|c|cc|cpp|rs|go|java|kt|kts|scala|rb|php|cs|lua|dart|ex|exs|"
            "js|mjs|cjs|jsx|ts|mts|cts|tsx|vue|svelte|astro|html?|css|scss|sass|less|sh|bash|zsh|fish|ps1|sql|"
            "svg|png|jpe?g|gif|webp|ico|icns|pdf|gguf|safetensors|onnx|dmg|pkg|zip|tar|gz|tgz|bz2|xz|whl|"
            "log|patch|diff|tmpl|j2|proto|graphql|tf|hcl|gradle|cmake|mk|dockerfile|storyboard|xib|xcconfig")
_FILE = re.compile(rf"(?:[\w.~@+-]*/)*[\w.@+-]*[A-Za-z0-9]\.(?:{FILE_EXT})", re.I)
_EXT_AFTER = re.compile(rf"\.(?:{FILE_EXT})(?![\w])", re.I)
_ESCAPES_AT_END = re.compile(r'(?:\\[nrt"\\/])+$')
# Detectors that guess at secrets from a string's look, not from a token's known format.
GUESSES = frozenset({"rules:entropy", "pf-serve"})

# What may be joined onto a value without being part of it: an escape's backslash and letter (a regex's
# `\Q<key>\E`: rotate-01 on Codex, Dec 1; a string's `\n` printed literally), and a short flag's letter
# with the value after it (`-p<password>`).
def _blank(text: str, places: list[tuple[int, int]]) -> str:
    """text with each place written over in spaces: same length, so every other place stays."""
    for a, b in places:
        text = text[:a] + " " * (b - a) + text[b:]
    return text


_JOINER = re.compile(r"\\(?:u[0-9a-fA-F]{4}|x(?:2[27]|60)|04[27]|140|[A-Za-z])(?=[A-Za-z0-9])|(?<![^\s\"'=])-[A-Za-z](?=[A-Za-z0-9_]{12})")


_JOINED = re.compile(r"(?<=[A-Za-z])_(?=[A-Za-z])")


def file_view(text: str) -> str:
    """text as the model should read it: in file names, an underscore between letters is a space
    (Margaret Thornbury_resume.md). The model reads `Thornbury_resume` as one word and either misses
    the name or takes the whole file name for it. Same length, so spans map back as they are."""
    if "_" not in text:
        return text
    return _FILE.sub(lambda m: _JOINED.sub(" ", m.group()), text)


# A piece of a path as people name things: one word in one case, or a few joined by - _ .
_WORDISH = r"(?:[a-z][a-z0-9]*|[A-Z][A-Z0-9]*|[A-Z][a-z0-9]+|[0-9]+)"
_PATH_OF_WORDS = re.compile(rf"\.{{0,2}}/?(?:{_WORDISH}(?:[-_.]{_WORDISH})*/)+{_WORDISH}(?:[-_.]{_WORDISH})*/?")


def is_path(value: str) -> bool:
    """value is a path of named pieces, with or without an extension (bench/results/PHASE0); not a
    key that happens to hold a slash (wJalrXUtnFEMI/K7MDENG/…, whose pieces mix case at random). A
    piece may be a hash, as in a link to a commit's file (`…/blob/537a48f3…/Misc/NEWS.d/…`, cut at
    the hash when pi wrapped the page: wf-03, Nov 24), with two named pieces beside it."""
    if "/" not in value:
        return False
    if _PATH_OF_WORDS.fullmatch(value):
        return True
    named = _HASH_PIECE.sub("h", value)
    return named != value and sum(1 for x in named.split("/") if x and x != "h") >= 2 and bool(_PATH_OF_WORDS.fullmatch(named))


_HASH_PIECE = re.compile(r"(?<![^/])[0-9a-f]{7,64}(?![^/])")  # a whole piece of lowercase hex


# An absolute path on this Mac (or a Linux box), from a root folder, as tools print them: a workspace,
# macOS's per-user temp folder (/var/folders/ng/f6k2…0000gn/T/), an agent's own folders by UUID
# (~/.gemini/antigravity/brain/<uuid>/). The model takes their random-looking pieces for secrets
# (wf-01 live, Nov 18). Not a URL's path: `https://host/Users/…` starts after a host, not at a root.
# Nor does an escaped line break before it hide one: agy hands `find`'s output on as JSON text, `…/CHANGELOG.md\\r\\n/private/…`
# (flow-02 on agy over DeepSeek, Dec 26).
_SYSTEM_PATH = re.compile(r"(?:(?<=file://)|(?<=\\[nrt])|(?<![\w.~/:-]))(?:~|/(?:Users|private|var|tmp|home|opt|Library|Applications|"
                          r"Volumes|System|usr|etc|root|mnt|srv|workspaces?))(?:/[\w.@+~-]+)+/?")


def in_system_path(text: str, start: int, end: int) -> bool:
    """text[start:end] lies inside an absolute file-system path (_SYSTEM_PATH), wherever in it: between
    its slashes, or inside a folder's name with none near (Claude Code names a folder for the path it
    works in, `/tmp/claude-501/-private-var-folders-ng-f6k2…0000gn-T-keepmum-e2e-…/`, and the model took
    `ng-f6k2…0000gn-T` for a secret: srv-01 on Claude Code over DeepSeek, Dec 2)."""
    begin = max(0, text.rfind(" ", 0, start), text.rfind("\n", 0, start))  # the token the path is in
    if "/" not in text[begin:start + 1]:
        return False
    for m in _SYSTEM_PATH.finditer(text, begin):
        if m.start() > start:
            return False
        if end <= m.end():
            return True
    return False


# A pin: something fixed to a hash so it can be checked, made to be copied. A Docker image by digest
# (python:3.12-slim@sha256:<64 hex>), an Action or a module pinned to a commit (actions/setup-node@<40
# hex>), a commit or digest on its own. The model takes them for secrets (deploy-01, code-02 live, Nov 18).
# Bare hex is a key as often as a hash (a wallet's private key, an AES key): it counts as a hash only
# with no secret word right before it, and the hex-key rules catch a key named as one.
_PIN = re.compile(r"(?:[\w./-]*(?::[\w.-]+)?@)?(?:sha(?:1|224|256|384|512):)?[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24}|[0-9a-fA-F]{56}"
                  r"|[0-9a-fA-F]{88})?")
_HASH_MARK = re.compile(r"@|sha(?:1|224|256|384|512):")
# A nonce, sent to every browser that loads the page: `nonce="…"`, CSP's `'nonce-…'` (fe-01, Nov 18).
_NONCE_BEFORE = re.compile(r"(?i)nonce(?:-|\s*=\s*\\*[\"']?)$")  # a quote escaped too: JSON text in a string


# A word that names what follows as a secret ("the wallet's private key is 4c0883…", "token: 9f…").
_SECRET_WORD_BEFORE = re.compile(r"(?i)\b(?:api[ _-]?key|key|token|secret|passw(?:or)?d|pwd|passphrase|auth|credentials?"
                                 r"|bearer|seed)\b")


def is_pin(value: str) -> bool:
    """value is a pin by hash (_PIN) that says which hash it is (`@`, `sha256:`), with at most names or
    versions joined on: a script printed `Missing action pin: uses: actions/setup-node@<sha>@actions/setup-node`,
    the model took it whole for a secret, and its parts were masked everywhere after (code-02 on Codex, Nov 30)."""
    if _PIN.fullmatch(value):
        return bool(_HASH_MARK.search(value))
    for m in _PIN.finditer(value):
        if _HASH_MARK.search(m.group()) and all(_JOINED_NAME.fullmatch(w) for w in _PIN_JOINER.split(value[:m.start()] + " " + value[m.end():]) if w):
            return True
    return False


# What may be joined to a pin: a name or a path of words (`actions/setup-node`), a version (`v4.1.0`).
_JOINED_NAME = re.compile(r"[A-Za-z][A-Za-z._/-]*|v?\d+(?:\.\d+)*")
_PIN_JOINER = re.compile(r"[\s@:#,;]+")


# A package, plugin or tool by name and where it comes from or which version: Codex lists its plugins as
# `figma@openai-curated-remote`, and the model took them for secrets (wf-01 on Codex, Nov 18); npm's
# `react@18.3.1`, Homebrew's `node@20`. Words and numbers only, the registry without a dot (so not an
# email): a token after an @ mixes letters and digits in one piece and is still masked.
_PACKAGE_REF = re.compile(r"@?[a-z][a-z-]*(?:/[a-z][a-z-]*)?@(?:[a-z]+(?:-[a-z]+)*|v?\d+(?:\.\d+)*(?:-[a-z]+(?:\.\d+)?)?)")


def is_package_ref(value: str) -> bool:
    """value names a package, plugin or tool and its registry or version (_PACKAGE_REF)."""
    return bool(_PACKAGE_REF.fullmatch(value))


# A constant's or a variable's name: STRIPE_SECRET_KEY as a YAML key in a Kubernetes Secret, which the
# model took for the secret (k8s-01, Nov 18); masked once, keepmum masked the name everywhere after.
_CONSTANT_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")


def is_constant_name(value: str) -> bool:
    """value is an UPPER_SNAKE name whose parts are words (_CONSTANT_NAME), not a key's characters."""
    return bool(_CONSTANT_NAME.fullmatch(value)) and all(
        part.isalpha() or part.isdigit() for part in value.split("_"))


# A checksum that says what it is: Subresource Integrity (`sha512-…`, npm and pnpm lockfiles) and
# Go's module hashes (`h1:…`). The model took them for secrets (lock-01, Nov 18).
_LABELED_DIGEST = re.compile(r"(?:sha(?:1|256|384|512)-|h1:)[A-Za-z0-9+/]+={0,2}")
# An object's id, made to be shown and quoted: Stripe's and its imitators' prefixed ids (ord_7Hc2:
# debug-01). Never a key's prefix (sk_, rk_, whsec_), which their own rules mask. A model's tool call
# too: `call_00_KLE4FTmTDYkkaIIxOkFS2956` (DeepSeek's, in Codex's CODEX_TOOL_CALL_ID: fe-01, Nov 30),
# OpenAI's `call_…`, Anthropic's `toolu_…`.
# The ids an agent or a model's API gives its own objects, which agents print as they work: Anthropic's
# (`msg_01XFDUDYJgAACzvnptvVoYEL`, `msgbatch_…`, `file_011CNha8…`), OpenAI's (`chatcmpl-B9MH…`, `asst_…`,
# `thread_…`, `run_…`, `file-BK7b…`), and opencode's, any noun then a time in 12 hex digits and 14 random
# characters (`image_237ab5438001fS6zfNcrH7q8Hh`, an image job's: wf-01 on opencode over DeepSeek, Dec 2;
# `ses_`, `msg_`, `prt_`), a shape a random token has once in ten million. No session's noun (`sess-…` was
# ChatGPT's login), and no prefix a key has: a key of a format no rule knows still goes as a guess.
_OBJECT_ID = re.compile(r"(?:ord|cus|ch|pi|pm|in|il|ii|sub|si|prod|price|evt|req|acct|txn|re|po|src|card|seti|"
                        r"cs|usr|org|prj|inv|item|sku|cart|ship)_[A-Za-z0-9]{2,32}|(?:call(?:_\d{2})?|toolu)_[A-Za-z0-9]{8,40}"
                        r"|(?:msg|msgbatch|srvtoolu|mcptoolu|file|resp|asst|thread|run|step|batch|vs|ftjob)_[A-Za-z0-9]{8,64}"
                        r"|(?:chatcmpl|file|ftjob|batch)-[A-Za-z0-9]{8,64}"
                        r"|(?!(?:sk|pk|rk|key|keys|tok|token|secret|pass|pwd|auth|api|apikey|access|bearer|cred|sess|session)_)"
                        r"[a-z]{2,12}_[0-9a-f]{12}[0-9A-Za-z]{14}"
                        # agy's background task: its conversation's id, then the task's number (be-01, Dec 4)
                        r"|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/(?:task|job|run|step)-\d{1,6}"
                        # GitHub's GraphQL node ids, in every reply of its API: a type's prefix, then MessagePack in
                        # base64 (`RE_kwDODH7Rn84IU4-L`, a release: deploy-01 on opencode over DeepSeek, Dec 5)
                        r"|[A-Z]{1,4}_k[gw]D[A-Za-z0-9_-]{4,48}")
# GitHub's node ids before 2021, still in its replies: base64 of `04:User583231`, a number, a type, its id.
_LEGACY_NODE_ID = re.compile(r"0\d{1,2}:[A-Z][A-Za-z]{1,40}\d{1,20}")
# An environment variable that names a terminal's or an agent's session, not a login: TERM_SESSION_ID
# (macOS Terminal), XDG_SESSION_ID, CODEX_SESSION_ID (fe-01 on DeepSeek, Nov 30: `env` of a command
# Codex ran). A bare SESSION_ID, or a cookie (`sessionid=`), is still masked.
_SESSION_ID_VAR = re.compile(r"(?<![\w.-])[A-Z][A-Z0-9_]*_SESSION_ID['\"]?[ \t]*[=:][ \t]*['\"]?\Z")


# A host's name, with its port: an RDS endpoint or an EKS server has a random-looking label, which the
# model took for a secret (cloud-01, Nov 18). Dotted labels ending in a known top-level domain.
_HOSTNAME = re.compile(r"(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|ai|cloud|co|"
                       r"internal|local|lan|corp|edu|gov|us|uk|de|fr|jp|cn|eu)(?::\d{1,5})?")


def is_hostname(value: str) -> bool:
    return bool(_HOSTNAME.fullmatch(value))


# A ticket's, an invoice's or an order's reference (OPS-2291, INV-2026-0412): made to be quoted
# (doc-01, doc-02 on Codex, Nov 18). Capitals, then numbers between hyphens.
_REFERENCE = re.compile(r"[A-Z]{2,10}(?:-\d{1,8})+")
# What brackets a value (`(none)`), and a lowercase name set to it inside another's value (`arn=`).
_BRACKETS = "()[]{}<>"
# <, > and & as JSON, HTML or both write them: agy wraps a tool's output in Go's JSON, which escapes them
# (`ACME_API_KEY=\u003cset\u003e`, an agent's own stand-in for a key it hid: doc-02 on DeepSeek, Dec 4), and
# again inside a JSON string (`\\u003c`).
_ESCAPED_MARK = re.compile(r"(?i)\\+u0026(?:lt|gt|amp);?|\\+u003[ce]|\\+u0026|&(?:lt|gt|amp);|&#0*(?:60|62|38);|&#x0*(?:3c|3e|26);")
_MARKS = {"": "&", "lt": "<", "gt": ">", "amp": "&", "003c": "<", "003e": ">", "0026": "&", "60": "<", "62": ">", "38": "&",
          "3c": "<", "3e": ">", "26": "&"}


_JSON_UNICODE = re.compile(r"\\+u([0-9a-fA-F]{4})")


def unescaped(value: str) -> str:
    """`value` as it reads: each JSON `\\uXXXX` (however many backslashes) and HTML reference decoded."""
    return unescape_marks(_JSON_UNICODE.sub(lambda m: chr(int(m.group(1), 16)), value))


def unescape_marks(value: str) -> str:
    """`value` with <, > and & as written, however JSON or HTML escaped them: what a placeholder test reads."""
    def mark(m: re.Match) -> str:
        key = re.sub(r"(?i)^\\+u0026|^\\+u|^&#x?0*|^&|;$", "", m.group()).lower()
        return _MARKS.get(key, m.group())
    return _ESCAPED_MARK.sub(mark, value)
_NESTED_NAME = re.compile(r"[a-z]+(?:_[a-z]+)*=(?![=>])")  # `arn=`: a lowercase name before the value
_CLOSERS = {"'": "'", '"': '"', "(": ")", "[": "]", "{": "}", "<": ">"}
_FIELD_END = ("", ",", ";", ")", "]", "}", ">", " ", "\t", "\n", "\r")
# A field named only for holding something: what it holds is what the name before it says (`secret_key: value=…`).
_GENERIC_FIELD = frozenset("value val v data content contents text raw string str plaintext plain b64 base64 hex".split())

# A piece of a key's prefix: a short word in one case, or capitalized (`sk`, `live`, `xoxb`, `dckr`, `FLWSECK`,
# `Bearer`). Not a key's random part, which mixes cases in one long run: with any letters allowed, a key whose
# random part has no digit and ends at a separator, `dckr_pat_kCNr…`, passed for its
# prefix and was not masked (about 1 Docker Hub token in 3,000, Dec 6).
_PIECE = r"(?:[A-Z]?[a-z]{1,12}|[A-Z]{1,12})"
# A key's prefix alone (`sk_live_`), words and separators only: what a key looks like, not one (doc-02).
# Also after its name, as an agent shows a key's kind and not the key: `cut -c1-12` of a config printed
# `token:ghp_` and the model took it for a secret (multi-01 on Claude Code, Dec 3).
_PREFIX_ONLY = re.compile(rf"(?:[\w.-]+[:=][ \t]*)?{_PIECE}(?:[_-]{_PIECE})*[_-]")
# A token's frame alone: its prefix, then numbers and separators only. The numbers are ids (Slack's team
# and bot, before the random part); a key's random part has letters in it. `xoxb-12345678901-12345678901-`
# in an agent's web search, for a Slack token's look (self-01 on agy, Dec 4).
_FRAME_ONLY = re.compile(rf"{_PIECE}(?:[._-]{_PIECE})*[_-][\d._-]*")
# A guess's frame (the model's): cut off at a separator, where the random part would start. `xoxe.xoxb-1-`, a
# rotating Slack token's kind in a search's summary (self-01 on agy, Dec 4). Not `summer-2024`: a password.
_FRAME_CUT = re.compile(rf"{_PIECE}(?:[._-]{_PIECE})*[_-](?:\d+[._-])*")


def is_reference(value: str) -> bool:
    return bool(_REFERENCE.fullmatch(value) or _PREFIX_ONLY.fullmatch(value) or _FRAME_CUT.fullmatch(value))


_PATH_TOKEN_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/~@+-")


def in_path_token(text: str, start: int, end: int) -> bool:
    """text[start:end] is part of a path of named pieces: the model began `ploy_ed25519` inside
    `keys/deploy_ed25519` (srv-01 on opencode, Nov 18). The whole token decides (is_path)."""
    a, b = start, end
    while a > 0 and text[a - 1] in _PATH_TOKEN_CHARS:
        a -= 1
    while b < len(text) and text[b] in _PATH_TOKEN_CHARS:
        b += 1
    token = text[a:b].strip("./-")
    return (a, b) != (start, end) and is_path(token)


# A dot-file's name: .gitignore, .npmrc, .env.example (cloud-01 on Claude Code: "show .gitignore", Nov 19).
_DOTFILE = re.compile(r"\.[a-z][a-z0-9_-]{1,30}(?:\.[a-z0-9_-]{1,12})*")


def is_dotfile(value: str) -> bool:
    return bool(_DOTFILE.fullmatch(value))


def is_markup(value: str) -> bool:
    """A tag's text: `</STEP_9>`, an agent's own `<…_OUTPUT>` (agy, doc-03)."""
    return "</" in value or "><" in value


def is_labeled_digest(value: str) -> bool:
    return bool(_LABELED_DIGEST.fullmatch(value))


_B64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
# SHA256:… an SSH key's fingerprint (srv-01); "Integrity SHA-512: `…`" in a model's own table (lock-01, Nov 19).
_DIGEST_LABEL_BEFORE = re.compile(r"(?i)(?:sha-?(?:1|224|256|384|512)|h1|md5|integrity|checksum|digest)[\s:=`'\"-]{0,4}$")


def in_labeled_digest(text: str, start: int, end: int) -> bool:
    """text[start:end] is part of a labeled checksum: the model masked the base64 alone, or a piece of
    it, without its `h1:` or `sha512-` (lock-01, Nov 18)."""
    a = start
    while a > 0 and text[a - 1] in _B64_CHARS:
        a -= 1
    return bool(_DIGEST_LABEL_BEFORE.search(text, max(0, a - 16), a))


_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:")


def in_hostname(text: str, start: int, end: int) -> bool:
    """text[start:end] is part of a host's name: the model stopped an RDS endpoint at `.rds` (cloud-01)."""
    a, b = start, end
    while a > 0 and text[a - 1] in _HOST_CHARS:
        a -= 1
    while b < len(text) and text[b] in _HOST_CHARS:
        b += 1
    return "." in text[start:end] and is_hostname(text[a:b].strip(".:-"))


# A pattern, not a value: a character class with a range, an alternation, an escape class
# (`STRIPE_KEY|STRIPE_SECRET_KEY|sk_(live|test)_`, `?-?[A-Za-z0-9+/=]+`: an agent's grep, Nov 18;
# `openai|langchain_openai|google.generativeai|…`, in Claude Code's own instructions; `KEEPMUM|AKIA|token:|secret`,
# cloud-01 on Claude Code, Nov 22), or a name anchored as a pattern (`grep 'deploy_ed25519$'`: srv-01 on Codex).
_REGEX_SHAPE = re.compile(r"\[[^\]]*\w-\w[^\]]*\]|\([^()]*\|[^()]*\)|\\[dwsbS]|^[\w.():|-]+\|[\w.():|-]+$|\\\|"  # `\|`: grep's alternation
                          r"|^\^?[a-z][a-z0-9]*(?:[_.-][a-z0-9]+)+\$$|^\^[a-z][a-z0-9]*(?:[_.-][a-z0-9]+)+$")


def is_regex(value: str) -> bool:
    return bool(_REGEX_SHAPE.search(value))


# What only a pattern holds, for the rules' values too: a character class with a range, an alternation in
# brackets, an escape class, grep's `\\|`. A key in a token's format never has them, and a password hardly:
# `curl -u sk_(?:live|test)_[A-Za-z0-9]+:` in a model's own regex went masked from `live` on, in messages
# already sent (rotate-01 on pi, Dec 2).
_PATTERN_ONLY = re.compile(r"\[[^\]]*\w-\w[^\]]*\]|\([^()]*\|[^()]*\)|\\[dwsbS](?:[+*?{]|$)|\\\||\(\?[:=!<]")


def is_pattern(value: str) -> bool:
    return _PATTERN_ONLY.search(value) is not None


def in_pattern(text: str, start: int, end: int) -> bool:
    """text[start:end] is part of a pattern: the token around it (up to a space or a quote) holds what only
    a pattern holds, over the guess. The model took `xoxb-[0-9` from `"xoxb-[0-9]" regex`, then
    `a-zA-Z0-9` from a Slack token's regex, in an agent's web searches (self-01 on agy, Dec 4); known, the
    first went masked in every later search."""
    a, b = start, end
    while a > 0 and start - a < 200 and not text[a - 1].isspace() and text[a - 1] not in "\"'`":
        a -= 1
    while b < len(text) and b - end < 200 and not text[b].isspace() and text[b] not in "\"'`":
        b += 1
    return any(a + m.start() < end and start < a + m.end() for m in _PATTERN_ONLY.finditer(text[a:b]))


def is_object_id(value: str) -> bool:
    return bool(_OBJECT_ID.fullmatch(value)) or _legacy_node_id(value)


def _legacy_node_id(value: str) -> bool:
    if not value.startswith("MD") or not 8 <= len(value) <= 80:
        return False
    import base64
    import binascii

    try:
        text = base64.b64decode(value.rstrip("=") + "=" * (-len(value.rstrip("=")) % 4), validate=True).decode("ascii")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return False
    return bool(_LEGACY_NODE_ID.fullmatch(text))


def in_object_id(text: str, start: int, end: int) -> bool:
    """text[start:end] is in an object's id, from where the guess began: the model took OpenAI's
    `file-BK7b…` from its `-`."""
    a, b = start, end
    while a > 0 and (text[a - 1].isalnum() or text[a - 1] in "_-"):
        a -= 1
    while b < len(text) and (text[b].isalnum() or text[b] in "_-"):
        b += 1
    return (a, b) != (start, end) and is_object_id(text[a:b])


def is_bare_hash(text: str, start: int, end: int) -> bool:
    """text[start:end] is hex of a hash's length (a commit, a digest, a transaction or block hash
    written 0x…) with no secret word in the 40 characters before it: hex named a key is one (Nov 18)."""
    value = text[start:end]
    if value[:2] in ("0x", "0X"):
        value = value[2:]
    elif value[:1] == "#":  # a link's fragment: yarn.lock's `….tgz#<sha1>`, with the `#` (lock-01 on Claude Code, Nov 22)
        value = value[1:]
    return (bool(_PIN.fullmatch(value)) and bool(_HEX_ONLY.fullmatch(value))
            and not _SECRET_WORD_BEFORE.search(text, max(0, start - 40), start))


# Response headers whose value names the response, not who may make a request: a cache's version tag and
# the ids a server or a CDN gives a request to trace it. `curl -I` printed `etag: "CF7n3vFbaRFrdGvMamHi7Q"`,
# and the entropy check masked it (wf-01 on agy, Dec 3). `curl -v` puts `< ` before each. A header that
# carries a credential (authorization, cookie, x-api-key) is not one of these: its value stays masked.
_ID_HEADER = re.compile(
    r"[ \t]*(?:<[ \t]*)?(?i:etag|x-(?:amz-|amzn-|github-|fastly-|vercel-|nf-|ms-|goog-)?request-?id|x-amz-(?:id-2|cf-id)"
    r"|cf-ray|x-served-by|x-cache(?:-hits)?|x-timer|x-cloud-trace-context|x-trace-?id|x-correlation-id|traceparent"
    r"|x-b3-traceid|x-runtime)[ \t]*:[ \t]*")
_ONE_TOKEN = re.compile(r"\S*")


def in_id_header(text: str, start: int, end: int) -> bool:
    """text[start:end] lies in the value of a response header that only identifies the response or the
    request (_ID_HEADER): one token, all its line holds after the header's name."""
    lo = max((m.end() for m in _LINE_END.finditer(text, 0, start)), default=0)
    hi = m.start() if (m := _LINE_END.search(text, end)) else len(text)
    head = _ID_HEADER.match(text, lo)
    return (head is not None and head.end() <= start and bool(_ONE_TOKEN.fullmatch(text, head.end(), start))
            and bool(_ONE_TOKEN.fullmatch(text[end:hi].rstrip(" \t\r"))))


# A label that names the id after it an agent's or a tool's own: agy runs a long command in the background and
# says `…background task with task id: <uuid>/task-22`, then `Task id "<uuid>/task-22" finished`, and the
# model took the id for a secret (be-01 on agy, Dec 4). No login's: a session's id, a key's, a client's.
_ID_LABEL = re.compile(r"(?i)\b(?:task|job|run|step|process|build|conversation|trajectory|trace|request|correlation)"
                       r"[ _-]?id\b[\\\"' \t]*(?:[:=][ \t]*[\\\"']*)?$")


def after_id_label(text: str, start: int, end: int) -> bool:
    """text[start:end] is the id a label right before it names a task's, a job's or a run's (_ID_LABEL)."""
    return bool(_ID_LABEL.search(text[max(0, start - 40):start]))


def after_nonce(text: str, start: int, end: int) -> bool:
    """text[start:end] is a nonce: it starts with `nonce-`, or a nonce marker comes right before it."""
    value = text[start:end].lower()
    return (value.startswith("nonce-") or bool(_NONCE_BEFORE.search(text, max(0, start - 12), start))
            or value.startswith("-") and text[max(0, start - 5):start].lower() == "nonce")  # `nonce` | `-q7Xv…` (fe-01)


# A symbol a compiler mangled: its prefix (Itanium C++ and Rust's legacy `_ZN`, Swift's `$s`, Rust's `_R`),
# then names each after its length (`$s5MyApp11ContentViewV4body…`, `_ZN4core3ptr…17h1d4f3a2b9c8e7d6fE`).
# A crash log or a backtrace is full of them, and the entropy check took their ends for keys.
_MANGLED = re.compile(r"(?:_{1,2}Z|_?\$[sS]|_R)\w")
_LENGTH = re.compile(r"[1-9]\d{0,3}")
_SYMBOL_NAME = re.compile(r"[A-Za-z_][A-Za-z_$.]*")
_WORD_IN_NAME = re.compile(r"[a-z]{3}")


def in_mangled_symbol(text: str, start: int, end: int) -> bool:
    """text[start:end] lies in a mangled symbol (_MANGLED) that holds two names or more, each after its length,
    without digits and with three small letters in a row (`4core`, `11ContentView`). Of random tokens that
    begin like a symbol, about 3% hold two such by chance (measured, Dec 1); a key seldom begins so."""
    a = start
    while a > 0 and not text[a - 1].isspace() and text[a - 1] not in "\"'`(<[,":
        a -= 1
    b = end
    while b < len(text) and not text[b].isspace() and text[b] not in "\"'`)>],":
        b += 1
    token = text[a:b]
    if not _MANGLED.match(token):
        return False
    i, names = 0, 0
    while i < len(token) and names < 2:
        m = _LENGTH.match(token, i)
        if (m and _SYMBOL_NAME.fullmatch(name := token[m.end():m.end() + int(m.group())]) and len(name) == int(m.group())
                and _WORD_IN_NAME.search(name)):
            names, i = names + 1, m.end() + len(name)
        else:
            i += 1
    return names >= 2


_NAME_PARTS = re.compile(r"[-_.:/]+")
_WORDLIKE = re.compile(r"[a-z]+|[A-Z]+|(?:[A-Z][a-z]+)+|[a-z]+(?:[A-Z][a-z]+)+|\d+|(?=[0-9a-f]*\d)[0-9a-f]+")


def is_generated_name(value: str) -> bool:
    """value is a name a tool built: words, numbers and hex ids joined by marks, with one short random piece
    at most (8 characters or fewer: a hash a build or a styling library adds). CSS-in-JS's
    `css-1x9k2mq-Container`, an ARN's `security-group/sg-0a1b2c3d4e5f67890`. A key's random part is longer.
    For the entropy check only: a passphrase is words too."""
    parts = [p for p in _NAME_PARTS.split(value) if p]
    if len(parts) < 2:
        return False
    other = [p for p in parts if not _WORDLIKE.fullmatch(p)]
    return len(other) <= 1 and all(len(p) <= 8 for p in other) and any(p.isalpha() and len(p) >= 3 for p in parts)


def public_shape(text: str, start: int, end: int) -> bool:
    """A guess (entropy, the model) at text[start:end] is not a secret: it is a file name or path, a
    link a provider's search tool issued, a path on this Mac, a pin by hash, a commit or digest
    not named a secret, a package or plugin id, a constant's name, a labeled
    checksum, an object's id, a lowercase word, a file in base64, an SSH public key, a page's nonce, a
    response's etag or request id, a task's or job's id so named, or part of a pattern. A token
    rule that knows a key's format still masks it wherever it is."""
    value = text[start:end]
    return (is_file_name(text, start, end) or is_path(value) or in_issued_link(text, start, end)
            or in_system_path(text, start + _tag_end(value), end) or in_encoded_file(text, start, end) or is_pin(value) or is_bare_hash(text, start, end) or is_package_ref(value)
            or is_constant_name(value) or is_labeled_digest(value) or is_object_id(value) or in_object_id(text, start, end)
            or is_hostname(value)
            or in_labeled_digest(text, start, end) or in_hostname(text, start, end) or is_regex(value)
            or is_reference(value) or is_markup(value) or in_path_token(text, start, end) or is_dotfile(value)
            or is_time(value) or is_file_mode(value) or is_process_tag(value) or is_escaped_text(value) or is_pem_armor(value)
            or in_ssh_public_key(text, start, end) or in_binary_noise(text, start, end) or in_noise_list(text, start, end)
            or in_binary_bytes(text, start, end)
            # A word: `contexts`, a YAML key; `HttpOnly` (cloud-01, debug-01). Not a token made of letters,
            # which has capitals all through it.
            or value.isalpha() and len(value) <= 16 and sum(c.isupper() for c in value) <= 2
            or after_nonce(text, start, end) or in_id_header(text, start, end) or after_id_label(text, start, end)
            or in_pattern(text, start, end))


_LINE_END = re.compile(r"\n|\\n")


def synopsis_option(text: str, start: int, end: int) -> bool:
    """A guess (entropy, the model) at text[start:end] lies in a usage synopsis's option group: a `[`, one
    or two dashes, an option, up to the group's own `]` on that line. Commands print one for a flag they do
    not know, and the model reads their letters and argument names as personal data or secrets: `cat
    [-belnstuv]` an address (i18n-01 on pi over DeepSeek, Dec 3), `sort [-bcCdfigMmnrsuz]`, `sed [-EHalnru]`
    and the `E` of `xargs [-E eofstr]` a person, `ssh [-S ctl_path]` an address, `ps [-AaCcEefhjlMmrSTvwXx]`
    a secret, and the entropy rule `ls [-@ABCF…y1%,]`'s. A synopsis names its arguments, it holds no value;
    a value glued to a flag in a command (`-pS3cret`) has no bracket before it and stays masked."""
    lo = max((m.end() for m in _LINE_END.finditer(text, 0, start)), default=0)
    hi = (m.start() if (m := _LINE_END.search(text, end)) else len(text))
    if _LINE_END.search(text, start, end):
        return False
    # The group the guess starts in: its own `[` when it begins with one, else the nearest open one before it.
    opened, depth = None, 0
    for k in range(start if text[start:start + 1] == "[" else start - 1, lo - 1, -1):
        if text[k] == "]":
            depth += 1
        elif text[k] == "[":
            if not depth:
                opened = k
                break
            depth -= 1
    if opened is None or not re.match(r"\[--?[\w@%,]", text[opened:hi]):
        return False
    depth = 0
    for k in range(opened, hi):
        depth += (text[k] == "[") - (text[k] == "]")
        if not depth:
            return end <= k + 1
    return False


# What `strings` prints of a picture, a compressed file: runs of printable bytes from random data, one a
# line, mostly as short as it lets through (`-n 4`), the odd one longer by chance. The model took one of
# 8, `DIrkQv}@`, for a secret, among 27 shorter it also took (wf-01 on deepseek-v4-pro, Dec 2). A secret has
# a length it was made with: a list of passwords or recovery codes is of 8 characters or more a line.
_NOISE_LINE = re.compile(r"(?:\\+r)?\\+n|\r?\n|\r")  # a line break escaped once or more (JSON in JSON)
_A_WORD = re.compile(r"[a-z]{4}")
_JSON_ESCAPE = re.compile(r"\\(.)")
_JSON_OPENER = re.compile(r'.*[:\[,{]\s*"')


def _unescaped(text: str, depth: int = 1) -> str:
    """JSON text's escapes read, depth times for JSON in JSON, but a byte's stays an escape (backslash, x,
    two hex digits): one byte to _shown."""
    for _ in range(depth):
        text = _JSON_ESCAPE.sub(lambda m: "\t" if m[1] == "t" else "\\x" if m[1] == "x" else m[1], text)
    return text


# A run printed as a literal: Python's `b'L$?_)Z'` for each run a script found (wf-01 on pi over DeepSeek, Dec 2).
_A_LITERAL = re.compile(r"""[bB]?(['"])(.*)\1""")
_AN_ESCAPE = re.compile(r"\\x[0-9a-fA-F]{2}|\\.")


def _shown(text: str) -> str:
    """What a run printed as a literal is: its quotes and `b` off, each escape one byte."""
    m = _A_LITERAL.fullmatch(text)
    return _AN_ESCAPE.sub("\0", m[2] if m else text)


NOISE_MAX = 16  # a longer run of printable bytes is all but never chance (0.37 ** 17)
NOISE_NEIGHBOURS = 10  # lines around the guess, at least, to judge them by
GUTTER_MAX = 32  # a listing's gutter: an offset, a label, a line number (`string at 150536 `: wf-01 on pi, Dec 2)


# The same runs printed as a list on one line: `print(re.findall(rb'[ -~]{6,}', data)[:30])` gave
# `[b'N(--m)', b'z}3IDw', b'KmrO$s', …]`, and the model took a dozen of them for secrets, the injection check the
# list for an instruction (wf-01 on pi over DeepSeek, Dec 6). Judged as the lines are: NOISE_NEIGHBOURS items or
# more, most of them short and wordless, of a median length under 8.
_LIST_ITEM = re.compile(r"""[bB]?(?:'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)")""")
_LIST_SEP = re.compile(r"[ \t]*,[ \t]*")


def noise_lists(text: str, lo: int = 0, hi: int | None = None) -> list[tuple[int, int]]:
    """(start, end) of each list of quoted runs starting in text[lo:hi] that is a binary file's printable bytes."""
    hi = len(text) if hi is None else hi
    out: list[tuple[int, int]] = []
    i = text.find("[", lo, hi)
    while i >= 0:
        items, at, last = [], i + 1, i + 1
        while (m := _LIST_ITEM.match(text, at)) is not None:
            items.append(_AN_ESCAPE.sub("\0", m.group(1) if m.group(1) is not None else m.group(2)))
            last = m.end()
            if (sep := _LIST_SEP.match(text, last)) is None:
                break
            at = sep.end()
        if len(items) >= NOISE_NEIGHBOURS and _noise_runs(items):
            out.append((i, last + (text[last:last + 1] == "]")))
            i = text.find("[", last, hi)
        else:
            i = text.find("[", i + 1, hi)
    return out


def _noise_runs(runs: list[str]) -> bool:
    noise = [r for r in runs if len(r) <= NOISE_MAX and not _A_WORD.search(r)]
    lengths = sorted(len(r) for r in runs)
    return len(noise) >= 0.8 * len(runs) and lengths[len(lengths) // 2] < 8


def in_noise_list(text: str, start: int, end: int) -> bool:
    """text[start:end] lies in a list of a binary file's printable runs (noise_lists), as written or in JSON text
    (once or twice escaped: `b\\"T'g3w\\"`)."""
    lo, hi = max(0, start - 8000), min(len(text), end + 8000)
    if "[" not in text[lo:start + 1]:
        return False
    window, at = text[lo:hi], list(range(lo, hi + 1))  # at[i]: where window[i] is in text
    for depth in range(3):
        a, b = _index(at, start), _index(at, end)
        if any(x <= a and b <= y for x, y in noise_lists(window, 0, a + 1)):
            return True
        if "\\" not in window or depth == 2:
            return False
        window, at = _json_unescaped(window, at)
    return False


def _index(at: list[int], pos: int) -> int:
    import bisect

    return bisect.bisect_left(at, pos)


def _json_unescaped(text: str, at: list[int]) -> tuple[str, list[int]]:
    """text with JSON's escapes read once (`\\"` a quote, `\\\\` a backslash, `\\n` a line break), and where each
    character of it came from."""
    out, where, i = [], [], 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            c = text[i + 1]
            out.append({"n": "\n", "t": "\t", "r": "\r"}.get(c, c))
            where.append(at[i])
            i += 2
            continue
        out.append(text[i])
        where.append(at[i])
        i += 1
    where.append(at[len(text)] if len(at) > len(text) else (where[-1] + 1 if where else 0))
    return "".join(out), where


# A secret's word before a literal: what it holds is the secret, even in random bytes (`key = b'\x9f…'`).
_SECRET_BEFORE = re.compile(r"(?i)(?:key|token|secret|passw|pwd|auth|cred|salt|seed|nonce|cookie|session)[\w\]\[\"']*\W{0,4}$")


def in_binary_bytes(text: str, start: int, end: int) -> bool:
    """text[start:end] is a short piece of a bytes literal that is mostly bytes no text has: a file's header
    printed by a script (`head: b'\\x10\\xed\\t\\x9d\\x01*…'`, where the model took `a.\\x94H$` for a secret:
    wf-01 on pi over DeepSeek, Dec 2). A third of the literal at most, and no secret's word before it: a
    key's random bytes printed so, guessed whole or named a key, stay masked (is_escaped_text)."""
    lo = max(text.rfind("b'", max(0, start - 4000), start + 2), text.rfind('b"', max(0, start - 4000), start + 2))
    if lo < 0 or "\n" in text[lo:start]:
        return False
    quote = text[lo + 1]
    if re.search(rf"(?<!\\){re.escape(quote)}", text[lo + 2:start]):
        return False  # that literal closed before the guess
    close = lo + 2
    while close < len(text) and close - lo < 8000:
        if text[close] == quote and text[close - 1] != "\\":
            break
        close += 1
    else:
        return False
    if close < end or _SECRET_BEFORE.search(text[max(0, lo - 40):lo]):
        return False
    inner = text[lo + 2:close]
    escapes = len(re.findall(r"\\+x[0-9a-fA-F]{2}", inner))
    size = len(re.sub(r"\\+x[0-9a-fA-F]{2}|\\+.", "\0", inner))
    piece = len(re.sub(r"\\+x[0-9a-fA-F]{2}|\\+.", "\0", text[start:end]))
    return 2 * escapes >= size and size >= 3 * piece


def _gutter(gutter: str) -> re.Pattern:
    """The gutter a listing puts before each line's text, as it reads on any of its lines: its numbers and
    offsets any others (`   1a2b `, `    fea `, `cat -n`'s), its spaces any number of them, the rest as
    written (`str: `)."""
    parts = re.split(r"(\b[0-9a-fA-F]+\b|[0-9a-fA-F]*[0-9][0-9a-fA-F]*|\s+)", gutter)
    return re.compile("".join(re.escape(p) if i % 2 == 0 else r"\s+" if p[0].isspace() else "[0-9a-fA-F]+"
                              for i, p in enumerate(parts)))


_LITERAL_LINE = re.compile(r"""[bB]?(['"])(.*)\1,?""")


def _literal_inside(line: str) -> str:
    """A line that is one quoted literal, a script's `print(chunk)` of bytes (`b' Kdm7g-5e'`), as what it quotes:
    its spaces are the bytes', no gutter (wf-01 on agy, Dec 5: a PNG's runs, one inside a space, went masked)."""
    m = _LITERAL_LINE.fullmatch(line)
    return m.group(2) if m and m.group(2).strip() else line


def in_binary_noise(text: str, start: int, end: int) -> bool:
    """text[start:end] is a run of printable bytes among a binary file's, one a line (`strings`): the
    whole of a short line, among NOISE_NEIGHBOURS lines or more, most of them short and wordless too,
    of a median length under 8. A listing may put a gutter before each run (`strings -t x`'s offsets, a
    script's `print(' str:', s)`): when the lines around share the run's, what follows it is judged."""
    value = text[start:end]
    if len(value) > NOISE_MAX or any(c.isspace() for c in value):
        return False
    lo, hi = max(0, start - 600), min(len(text), end + 600)
    lines, own, at = [], None, lo
    breaks = list(_NOISE_LINE.finditer(text, lo, hi))
    # Escaped once a line break is `\n`, twice `\\n` (agy's run_command, Dec 5), three times 4 backslashes.
    depth = max((m[0].count("\\") // (2 if "r" in m[0] else 1)).bit_length() for m in breaks) if breaks else 1
    depth = max(depth, 1)
    for m in [*breaks, None]:
        stop = m.start() if m else hi
        if at <= start < stop + 1 and own is None:
            own = len(lines)
        lines.append(_literal_inside(_unescaped(text[at:stop], depth).strip()))
        at = m.end() if m else hi
    # Its line, but for a gutter the lines around it share, up to a space before it.
    line, value = (lines[own] if own is not None else ""), _unescaped(value, depth)
    at = line.find(value)
    if at < 0 and (inside := re.sub(r"""^[bB]?['"]|['"]$""", "", value)) != value:
        value, at = inside, line.find(inside)  # its line read as what it quotes (_literal_inside)
    if at < 0:
        return False
    near = [ln for ln in lines[max(0, own - 12):own] + lines[own + 1:own + 13] if ln]
    # The first line of a JSON string's text starts after its field's name: `{"output": "     28 b'7Cn…'`.
    if opener := _JSON_OPENER.match(line[:at]):
        cut = len(line) - len(line[opener.end():].lstrip())
        line, at = line[cut:], at - cut
    at = max((i + 1 for i, c in enumerate(line[:at]) if c.isspace()), default=0)
    if at:
        shared = [m for m in map(_gutter(line[:at]).match, near) if m]
        if at <= GUTTER_MAX and len(shared) >= 0.8 * len(near):
            line, near = line[at:], [b for m in shared if (b := m.string[m.end():].strip())]
        elif at > 2:  # a prefix of its own, not the listing's: no run of bytes
            return False
    line, value, near = _shown(line), _shown(re.sub(r"""^[bB]?['"]|['"]$""", "", value)), [_shown(ln) for ln in near]
    # A piece of its line will do: the model's guess, cut at a quote the run holds (`^WaL|V"o2`).
    if value not in line or len(line) > NOISE_MAX or len(near) < NOISE_NEIGHBOURS:
        return False
    noise = [ln for ln in near if len(ln) <= NOISE_MAX and not _A_WORD.search(ln)]
    lengths = sorted(len(ln) for ln in near)
    return len(noise) >= 0.8 * len(near) and lengths[len(lengths) // 2] < 8


# A time of day, as a log or an ISO timestamp writes it: `09:12:03.114Z` (be-01 on DeepSeek, Nov 30).
_TIME = re.compile(r"T?\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?")
# A program's name and its process (and thread) id, as a log line starts: `chrome-headless-shell[97663:15803283`
# (design-01 on DeepSeek, Nov 30), syslog's `sshd[812]`.
_PROCESS_TAG = re.compile(r"[\w.-]*\[\d+(?::\d+)*\]?:?")
_BYTE_ESCAPE = re.compile(r"\\*x([0-9a-fA-F]{2})")


# A PEM block's armor, or a piece of it: `-----BEGIN OPENSSH PRIVATE KEY-----`, the same in every key
# (srv-01 on DeepSeek, Nov 30: the model masked `-----BEGIN` and `KEY-----` of a key's first lines).
_PEM_ARMOR = re.compile(r"-{5}(?:BEGIN|END)(?: [A-Z0-9]+)*(?:-{5})?|(?:[A-Z0-9]+ )*[A-Z0-9]+-{5}")


def is_pem_armor(value: str) -> bool:
    """value is a PEM block's armor line or a piece of it (_PEM_ARMOR)."""
    return bool(_PEM_ARMOR.fullmatch(value))


# An OpenSSH public key, as a .pub file or authorized_keys holds it: `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI… deploy@ci`.
# Public by design (srv-01 on DeepSeek, Nov 30: `cat keys/deploy_ed25519.pub`, and the model masked its
# algorithm and its key as two secrets). A private key's base64 starts `b3BlbnNzaC1rZXkt` (openssh-key-v1).
_SSH_ALG = r"(?:sk-)?(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp\d+)(?:@openssh\.com)?"
_SSH_PUBLIC = re.compile(rf"\b({_SSH_ALG})[ \t]+(AAAA[A-Za-z0-9+/]+={{0,2}})(?![A-Za-z0-9+/=])")


def _ssh_blob(alg: str, blob: str) -> bool:
    """blob is base64 of an SSH public key of algorithm alg: a 4-byte length, then alg's name."""
    import base64
    import struct

    try:
        raw = base64.b64decode(blob, validate=True)
    except ValueError:
        return False
    n = len(alg)
    return len(raw) > 4 + n and struct.unpack(">I", raw[:4])[0] == n and raw[4:4 + n] == alg.encode()


def in_ssh_public_key(text: str, start: int, end: int) -> bool:
    """text[start:end] is an OpenSSH public key line's algorithm, its key, or both (_SSH_PUBLIC)."""
    if re.fullmatch(_SSH_ALG, text[start:end]):
        return True
    for m in _SSH_PUBLIC.finditer(text, max(0, start - 64), min(len(text), end + 2048)):
        if m.start() <= start and end <= m.end() and _ssh_blob(m.group(1), m.group(2)):
            return True
    return False


def secret_data(value: str) -> bool:
    """value, under a key in a file that holds a `kind: Secret`, may be a Secret's base64 data: it has
    a digit, `+`, `/` or `=` (random bytes encoded nearly always do), or decodes to text (a password, a
    URL). Letters alone that decode to no text are a word: `imagePullPolicy: IfNotPresent` in the
    Deployment next to the Secret (k8s-01 on DeepSeek, Nov 30)."""
    if not value.isalpha():
        return True
    import base64

    try:
        text = base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    return all(c.isprintable() or c in "\n\t\r" for c in text)


# A file's mode as `ls -l` and `stat -c %A` print it: its type, then read, write and run for owner, group
# and others, and a mark after it on some systems (`@`, extended attributes on macOS; `+`, an ACL; `.`,
# an SELinux context). `drwxr-xr-x@` went masked as a secret (deploy-01 on Codex, Dec 2).
_FILE_MODE = re.compile(r"[-dlcbpsD][r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-][@+.]?")


def is_file_mode(value: str) -> bool:
    return _FILE_MODE.fullmatch(value) is not None


def is_time(value: str) -> bool:
    """value is a time of day (_TIME)."""
    return bool(_TIME.fullmatch(value))


def is_process_tag(value: str) -> bool:
    """value is a program's name and process id in brackets (_PROCESS_TAG)."""
    return "[" in value and bool(_PROCESS_TAG.fullmatch(value))


def is_escaped_text(value: str) -> bool:
    """value is text printed as its UTF-8 bytes, escaped: Python's `b'\\xe5\\xbc\\xa0…'` for 张…, read with
    or without a piece's first backslash (i18n-01 on DeepSeek, Nov 30). The bytes must decode as text
    with letters beyond ASCII; a key's random bytes printed so almost never do, and stay masked."""
    if len(_BYTE_ESCAPE.findall(value)) < 3:
        return False
    body = value[2:] if value[:2] in ("b'", 'b"') else value
    raw = bytearray()
    pos = 0
    for m in _BYTE_ESCAPE.finditer(body):
        raw += body[pos:m.start()].replace("\\", "").encode("ascii", "replace")
        raw.append(int(m.group(1), 16))
        pos = m.end()
    raw += body[pos:].rstrip("'\"\\").replace("\\", "").encode("ascii", "replace")
    while raw and 0x80 <= raw[0] <= 0xBF:  # a piece cut inside a character
        raw = raw[1:]
    for cut in range(4):  # and at its end
        try:
            text = bytes(raw[:len(raw) - cut]).decode("utf-8")
            break
        except UnicodeDecodeError:
            continue
    else:
        return False
    wide = [c for c in text if not c.isascii()]
    if len(wide) < 2 or not all(c.isalpha() for c in wide):
        return False
    import unicodedata

    # Text is written in one script (CJK, HANGUL, CYRILLIC…); a key's bytes land in scattered ones.
    return len({unicodedata.name(c, "?").split()[0] for c in wide}) == 1


_TAG_END = re.compile(r"[\w-]*>(?=[/~])")


def _tag_end(value: str) -> int:
    """The length of a tag's end the model took in front of a path (`path>/private/var/…`: Codex lists
    its sandbox's folders as `<path>…</path>`, lock-01, Nov 19)."""
    m = _TAG_END.match(value)
    return m.end() if m else 0


def in_issued_link(text: str, start: int, end: int) -> bool:
    """text[start:end] is a link a provider's own search tool issued (_ISSUED_LINK), or part of one, with
    nothing a key could be beside it: the model ran a guess from a source's name into its link,
    `getknit.dev](https://vertexaisearch…/grounding-api-redirect/AUZIYQ…`, in a list of sources (self-01 on
    agy, Dec 4: 160 links masked). The source's name is no key, however long: `githubusercontent.com](https://…`
    was one by its 17 letters, and what it masked was then known, and masked the start of every other link (self-01
    on agy, Dec 30: 31 links)."""
    if "grounding-api-redirect/" not in text:
        return False
    links = [m.span() for m in _ISSUED_LINK.finditer(text) if m.start() < end and start < m.end()]
    if not links:
        return False
    rest = text[start:end]
    for a, b in links:
        lo, hi = max(a, start) - start, min(b, end) - start
        site = _LINKED_SITE.search(rest, 0, lo)
        lo = site.start() if site else lo
        rest = rest[:lo] + " " * (hi - lo) + rest[hi:]
    return not _KEY_RUN.search(rest)


_KEY_RUN = re.compile(r"[A-Za-z0-9_+/-]{12,}")
# A site's name as a markdown link's text, or the end of one, up to its link: `raw.githubusercontent.com](`.
_LINKED_SITE = re.compile(r"(?<![A-Za-z0-9_+/=.-])(?:[a-z][a-z-]{0,62}\.|[a-z0-9-]{1,11}\.|\.){1,6}[a-z]{2,24}\]\($")


def encoded_files(text: str) -> list[tuple[int, int]]:
    """Where text holds a file from its own signature on: in base64 (_ENCODED_FILE), or its bytes printed
    as escapes in a string (_ESCAPED_FILE)."""
    out = []
    if _FILE_MAGIC_HINT.search(text):
        out += [m.span() for m in _ENCODED_FILE.finditer(text)]
    if _BYTES_MAGIC_HINT.search(text):
        out += [m.span() for m in _ESCAPED_FILE.finditer(text)]
    return out


def in_encoded_file(text: str, start: int, end: int) -> bool:
    """text[start:end] lies inside a file printed from its own signature on (encoded_files)."""
    return any(a <= start and end <= b for a, b in encoded_files(text))


def is_file_name(text: str, start: int, end: int) -> bool:
    """text[start:end] is a file name or path: it ends in a known extension, or one follows it."""
    value = _ESCAPES_AT_END.sub("", text[start:end])  # a path in JSON text: notes/plan.md\\n
    if m := _EXT_AFTER.match(text, end):
        value += m.group()
    return bool(_FILE.fullmatch(value))


def shannon_entropy(value: str) -> float:
    n = len(value)
    if n == 0:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in Counter(value).values())


def char_classes(value: str) -> int:
    """How many of lowercase, uppercase, digits and other characters a value uses."""
    return (any(c.islower() for c in value) + any(c.isupper() for c in value) + any(c.isdigit() for c in value)
            + any(not c.isalnum() for c in value))


def luhn_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_valid(iban: str) -> bool:
    """ISO 13616 mod-97: move the first four characters to the end, letters become 10..35."""
    s = iban[4:] + iban[:4]
    return int("".join(str(int(c, 36)) for c in s)) % 97 == 1


# '=' only as trailing base64 padding, so `NAME=value` never becomes one candidate.
_PROSE_WORD = re.compile(r"[A-Z]?[a-z]+(?:[-/][a-z]+)*")
# A word that more words follow is prose; one an operator follows is a variable in code (`secret =
# directory / 'secret.yaml'`, k8s-01 on Codex, Nov 18). Capitalized too: an error after a file or a
# command named for a secret starts a sentence (`touch: cannot touch '/etc/passwd': Permission denied`,
# `passwd: Authentication token manipulation error`; srv-01 on opencode, Dec 1).
# Or a command its arguments follow, as a script printed it: `STRIPE_SECRET_KEY=printf %s \047…\047 | base64`
# (k8s-01 on Codex, Dec 5): a format, a quote, a variable, an escape or a flag after the word.
_PROSE_NEXT = re.compile(r" (?:[a-z]|[-+*/%|&] |%[-0-9.]*[sdqbxf]|['\"$\\]|-{1,2}[A-Za-z])")
# A name whose word after its secret's keyword says what about the secret it holds: its state, its age, its
# rules, where it is or goes. `ACCESS_KEY_STATUS=Active` in a Terraform state's summary was masked as the
# key (cloud-01 on Codex over DeepSeek, Dec 2). `SECRET_KEY_BASE`, `API_KEY_PROD` hold the secret.
_SECRET_KEYWORD = re.compile(r"(?i)passw(?:or)?d|pwd|passphrase|secret|token|key|credentials?")
_ABOUT_THE_SECRET = frozenset("""status state enabled disabled active expiry expires expiration expired ttl
lifetime age created updated rotated rotation last length len min max minimum maximum count policy type kind
format algorithm alg header prefix name names file path dir url uri endpoint issuer audience scope scopes
provider mode version id ids""".split())


# keepmum's own placeholder, and the hex its model ran on into (`KEEPMUM_SECRET_d9c62584db.internal`).
_OWN_PLACEHOLDER = re.compile(r"(?i)keepmum[_-][a-z]+[_-][0-9a-f]{8,12}")


def named_by_a_placeholder(key: str) -> bool:
    """`key`, an assignment's name, has a secret's keyword only in keepmum's own placeholder: the model put
    one in a URL, `postgres://orders:KEEPMUM_SECRET_d9c62584db.internal:5432/orders`, and encoded it; read
    back decoded, `KEEPMUM_SECRET_…internal:` named `5432/orders` a secret (k8s-01 on agy, Dec 4)."""
    return "eepmum" in key.lower() and not _SECRET_KEYWORD.search(_OWN_PLACEHOLDER.sub(" ", key))


def about_the_secret(key: str) -> bool:
    """`key`, an assignment's name with a secret's keyword in it, names something about the secret, not the
    secret: the first word after its last keyword is one of _ABOUT_THE_SECRET (`ACCESS_KEY_STATUS`,
    `tokenExpiresAt`, `PASSWORD_MIN_LENGTH`)."""
    last = None
    for last in _SECRET_KEYWORD.finditer(key):
        pass
    if last is None:
        return False
    rest = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key[last.end():])
    words = [w for w in re.split(r"[_.\-]+", rest.lower()) if w]
    return bool(words) and words[0] in _ABOUT_THE_SECRET


_ENTROPY_CANDIDATE = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
# An escape's body after its backslash, which a value written right after one does not begin with: JSON's `\n`,
# `\r`, `\t` and `\u003c`, and a quote in octal or hex, as awk and printf write one: `printf %s \047sk_live_…\047`
# was masked from its `047` (k8s-01 on Codex, Dec 5). Not any byte's: in `b'\x8f\x12…'` the escapes are the key.
ESCAPE_BODY = re.compile(r"[nrt]|u[0-9a-fA-F]{4}|x(?:2[27]|60)|04[27]|140")
_ESCAPE_LETTERS = ESCAPE_BODY
_URL_TOKEN_START = re.compile(r"[\s\"'`(<\[]")
_PIECE = re.compile(r"[^/]+={0,2}")


def _entropy_candidates(text: str):
    """The entropy check's candidates. In a link's path each piece is one: `apps.microsoft.com/detail/
    9NQ7512CXL7T` is a host's end, a word and a store id, none a secret, though together they look
    random (wf-03 on DeepSeek, Nov 30). Its query and anything outside a link go whole: a signature
    in base64 holds slashes."""
    for m in _ENTROPY_CANDIDATE.finditer(text):
        if m.start() and text[m.start() - 1] == "\\" and (esc := _ESCAPE_LETTERS.match(text, m.start())):
            # Begun on an escape's letters, its backslash before: `token:\nXy7p…` in JSON text is `\n` and a
            # key, not `nXy7p…` (the placeholder took the line break's letter, and the rule's exact span gave way).
            if not (m := _ENTROPY_CANDIDATE.match(text, esc.end(), m.end())):
                continue
        if "/" in m.group() and _in_url_path(text, m.start()):
            yield from _PIECE.finditer(text, m.start(), m.end())
        else:
            yield m


def _in_url_path(text: str, start: int) -> bool:
    """text at `start` is in a link's host or path: `scheme://` opens its token, no `?` or `#` yet."""
    begin = max((x.end() for x in _URL_TOKEN_START.finditer(text, max(0, start - 2048), start)), default=max(0, start - 2048))
    before = text[begin:start]
    scheme = before.find("://")
    return scheme > 0 and "?" not in before[scheme:] and "#" not in before[scheme:]


_DIGEST_PREFIX = re.compile(r"(?i)(?:sha(?:1|224|256|384|512)|md5|nonce)[-:]")  # CSP: 'sha256-…', 'nonce-…'
_HEX = re.compile(r"[0-9a-fA-F]+")
_HEX_ONLY = _HEX
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
# 13-19 digits, optionally grouped by single spaces or hyphens.
# Public keys and certificates are long base64 by design; entropy hits inside them are noise.
_PUBLIC_PEM = re.compile(r"-----BEGIN (?:PUBLIC KEY|RSA PUBLIC KEY|CERTIFICATE|X509 CRL|SSH2 PUBLIC KEY|PGP PUBLIC KEY BLOCK)-----[\s\S]*?-----END [A-Z0-9 ]+-----")
# Links a provider's own search tool hands the model: Google's grounding redirects (the Antigravity
# CLI's search_web, Gemini CLI's google_web_search). Their opaque handle is Google's own, made for the
# model; masked, the model loses its sources and Google learns nothing (wf-03, Nov 18). Only these
# hosts: a token in another URL (a Slack webhook, a presigned link) is still a guess worth masking.
# A file in base64, from its signature: PNG, JPEG, GIF, WebP or WAV (RIFF), PDF, zip (and docx, xlsx).
# Its lines may be wrapped, by new lines or, in JSON text, by escaped ones (GitHub's contents API wraps
# at 60). A secret never starts with a file's magic bytes; the model flagged the last line of a PNG
# Codex fetched (wf-02 on Codex, Nov 18).
# A certificate or a public key, PEM in base64 (a kubeconfig's certificate-authority-data: cloud-01).
_FILE_MAGIC = r"(?:iVBORw0KGgo|/9j/|R0lGOD[lh]h|UklGR|JVBERi0|UEsDB|LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t|LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS)"
_FILE_MAGIC_HINT = re.compile(_FILE_MAGIC)
# Codex cuts a long output's middle out, in place: `…1234 tokens truncated…`. A file's base64 runs on across it
# (a notebook's chart, nb-01 on Codex, Nov 23: the model flagged the run on each side of the cut).
_CUT = r"…\d+ tokens truncated…"
_ENCODED_FILE = re.compile(r"(?<![A-Za-z0-9+/])" + _FILE_MAGIC + r"(?:[A-Za-z0-9+/]|\\{1,3}[nr]|\r?\n|" + _CUT + r")*={0,2}")  # padding ends it
# The same files' bytes printed as escapes, in a string from its first byte: Python's `b'RIFF\xa6M\x02\x00WEBPVP8 …'`
# for a WebP's head, where the model flagged three runs of the image's bytes (wf-01 on pi, Nov 30). Escapes
# doubled in JSON text too. A key's own bytes printed so start with no file's signature and stay masked.
_ESC = r"\\{1,3}"
_BYTES_MAGIC = (rf"(?:{_ESC}x89PNG|{_ESC}xff{_ESC}xd8{_ESC}xff|GIF8[79]a|RIFF|%PDF-|PK{_ESC}x03{_ESC}x04|{_ESC}x7fELF"
                rf"|{_ESC}x1f{_ESC}x8b)")
_BYTES_MAGIC_HINT = re.compile(r"\\x(?:89PNG|ff|7fELF|1f)|GIF8|RIFF|%PDF-|PK\\")
_ESCAPED_FILE = re.compile(r"(?<![\w])b?(?P<q>\\{0,3}['\"])" + _BYTES_MAGIC + r"(?:(?!(?P=q))[^\n])*")
_ISSUED_LINK = re.compile(r"https?://vertexaisearch\.cloud\.google\.com/grounding-api-redirect/[A-Za-z0-9_=-]+")
# What people and typesetting put between a card's groups: a space, a hyphen, and Unicode's other spaces
# (no-break, en to hair, narrow no-break, ideographic) and hyphens. A tab or a line break is a table's.
_CARD_SEP = r"[ \u00a0\u2000-\u200a\u202f\u205f\u3000\u2010-\u2013-]"
# In strict mode, other marks too, digits apart, and a break between two lines: `4111.1111…`, `4 1 1 1 …`.
_CARD_ANY = re.compile(r"(?<![\d.-])\d(?:(?:[ ._/-]{1,3}|\r?\n)?\d){12,18}(?![\d-]|\.\d)", re.ASCII)
_CARD_ANY_GROUPS = re.compile(r"\d{4}(?:[ ._/\r\n-]{1,3}\d{4}){3}|\d{4}[ ._/-]\d{6}[ ._/-]\d{4,5}|\d(?P<one>[ ._/-])\d(?:(?P=one)\d){11,17}")
_CARD_IIN_ANY = re.compile(r"4|5[1-5]|2[2-7]|3[47]|3[068]\d{12}$|(?:35|5[06-8]|6)\d{14,17}$")  # Diners, JCB, UnionPay, Maestro too; no EAN
_CARD = re.compile(rf"(?<![\d-])\d(?:{_CARD_SEP}?\d){{12,18}}(?![\d-])", re.ASCII)
# How a card number is written: unbroken, in fours (a last group shorter), or 4-6-5 (Amex) and 4-6-4
# (Diners), one separator throughout. One in ten digit strings passes Luhn: `od -c`'s octal bytes of
# Chinese text, `345 267 262 345 217 221`, were taken for a card (i18n-01 on Claude Code, Dec 1).
_CARD_GROUPS = re.compile(r"\d{13,19}|\d{4}(?P<sep>" + _CARD_SEP + r")\d{4}(?:(?P=sep)\d{4}){1,2}(?:(?P=sep)\d{1,4})?"
                          r"|\d{4}(?P<amex>" + _CARD_SEP + r")\d{6}(?P=amex)\d{4,5}")
# An IP address, in strict mode: four numbers, or IPv6 with a `::` or all its groups (ip_address checks them). It may
# follow an escaped line break (`\n10.1.2.3`) and end a sentence, but is no part of a longer dotted number (an
# OID), a name (ip-10-1-2-3, app-1.2.3.4) or a pre-release (1.2.3.4-rc1).
_IPV4 = re.compile(r"(?:(?<![\w.-])|(?<=\\[nrt])|(?<=\d-))\d{1,3}(?:\.\d{1,3}){3}(?!\w|\.\w|-[A-Za-z])", re.ASCII)
_IPV6 = re.compile(r"(?:(?<![\w:.])|(?<=\\[nrt]))(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:]|\.\w)", re.ASCII)
_IP_REVERSE = re.compile(r"(?i)(?<![\w.-])(\d{1,3}(?:\.\d{1,3}){3})(?=\.in-addr\.arpa\b)", re.ASCII)
_IP_NUMBER = re.compile(r"(?i)\bh(?:tt|xx)ps?://(\d{8,10})(?=[/:?#\s]|$)", re.ASCII)  # an address as one number
_IP_HOST = re.compile(r"(?i)(?<![\w-])ip-(\d{1,3}(?:-\d{1,3}){3})(?![\w-])", re.ASCII)  # a cloud host named after its address
# What makes four numbers a version or a section: a word for one before them, a requirement's operator
# (`pkg==1.2.3.4`), a product's name and slash (`Chrome/120.0.0.0`), a heading's marks.
_VERSION_BEFORE = re.compile(
    r"(?:(?i:version|semver|(?<![a-z])(?:release|revision|firmware|build|section|chapter|figure|ver|rev|tag|table|clause|oid))s?"
    r"(?i:[ \t]+(?:tag|number|no\.?|is|was))?\\?[\"']?[ \t]*[:=]?[ \t]*\(?\\?[\"']?"
    r"|[\w\]](?:[=~!<>]=|===)|\b[A-Z][A-Za-z]+/|(?:^|\n)#+[ \t]+|\u00a7[ \t]?)$")
_NOBODYS_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",  # this host, loopback, link-local (a cloud's metadata address)
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "3fff::/20",  # documentation
    "224.0.0.0/3",  # multicast, reserved, netmasks, broadcast
    # Public DNS resolvers.
    "1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "2606:4700:4700::/48", "2001:4860:4860::/48"))
# The IPv6 in use: global, unique local, link-local. Others are times, hashes and C++ names that parse as one.
_IPV6_USED = tuple(ipaddress.ip_network(n) for n in ("2000::/3", "fc00::/7", "fe80::/10"))
# The private ranges themselves, as a firewall or a VPC names them: they say nothing of anyone's network.
_PRIVATE_RANGES = frozenset(("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fd00::/8", "fe80::/10"))
_PREFIX_LENGTH = re.compile(r"/\d{1,3}(?!\d)")
# A hex dump's row: an offset (xxd, hexdump, od: a multiple of 16, so it ends in 0), then its bytes.
_DUMP_ROW = re.compile(r"[ \t]*[0-9a-fA-F]{5,15}0:?(?:[ \t]+[0-9a-fA-F]{2,8})*[ \t]+")
_HEX_GROUP = re.compile(r"[0-9a-fA-F]+")


def in_hex_row(text: str, start: int, end: int) -> bool:
    """text[start:end], digits a card could be, is bytes in hex: groups of a dump's row, which run on past
    a card's in groups as wide (`xxd`: `2253 6561 7263 6820 7072 6f64`, `"Search products`, taken for a
    card: i18n-01 on pi over DeepSeek, Dec 2), or follow a dump's offset; or a piece of one hex token
    (`xxd -p`), a hex letter against it."""
    value = text[start:end]
    if (start and text[start - 1] in _HEX_LETTERS) or (end < len(text) and text[end] in _HEX_LETTERS):
        a, b = start, end
        while a and text[a - 1] in _HEX_CHARS:
            a -= 1
        while b < len(text) and text[b] in _HEX_CHARS:
            b += 1
        if (a == 0 or not text[a - 1].isalnum()) and (b == len(text) or not text[b].isalnum()):
            return True
    sep = next((c for c in value if c in " -"), None)
    if sep is None:
        return False
    width = len(value.split(sep)[0])
    line_start = text.rfind("\n", 0, start) + 1
    if _DUMP_ROW.fullmatch(text, line_start, start):
        return True
    # The groups as wide as the card's first, by the same separator, just before or just after it.
    before = text[max(line_start, start - width - 1):start]
    after = text[end:end + width + 1]
    return (before[-1:] == sep and len(before) == width + 1 and _HEX_GROUP.fullmatch(before[:-1]) is not None
            and (start - width - 1 == line_start or not text[start - width - 2].isalnum())) \
        or (after[:1] == sep and len(after) == width + 1 and _HEX_GROUP.fullmatch(after[1:]) is not None
            and (end + width + 1 == len(text) or not text[end + width + 1].isalnum()))


_FOURS = re.compile(r"\d{4}(?:[ -]\d{4})+", re.ASCII)


def in_card_list(text: str, start: int, end: int) -> bool:
    """text[start:end] is one of several card numbers side by side, `4539 1488 0343 6467 5127 9476 …`: every four
    groups of the row are a card's, which a dump's bytes are one time in hundreds."""
    for m in _FOURS.finditer(text, text.rfind("\n", 0, start) + 1):
        if m.end() >= end:
            digits = re.sub(r"\D", "", m.group())
            return m.start() <= start and len(digits) >= 32 and len(digits) % 16 == 0 and all(
                _CARD_IIN.match(c) and luhn_valid(c) for i in range(0, len(digits), 16) if (c := digits[i:i + 16]))
    return False


_HEX_LETTERS = frozenset("abcdefABCDEF")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
# Issuer prefixes for Visa, Mastercard, Amex, Discover; cuts Luhn-valid noise like timestamps.
_CARD_IIN = re.compile(r"4|5[1-5]|2[2-7]|3[47]|6(?:011|5)")
# Country code, check digits, then the account part, compact or in groups of four.
_IBAN = re.compile(r"(?<![A-Za-z0-9])([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)(?![A-Za-z0-9])")
_IBAN_ANY = re.compile(r"(?i)(?<![a-z0-9])([a-z]{2}\d{2}(?:[ .-]?[a-z0-9]{4}){2,7}(?:[ .-]?[a-z0-9]{1,3})?)(?![a-z0-9])")  # strict: small letters, hyphens, dots
# Countries in the SWIFT IBAN registry.
_IBAN_COUNTRIES = frozenset(
    "AD AE AL AT AZ BA BE BG BH BI BR BY CH CR CY CZ DE DJ DK DO EE EG ES FI FK FO FR GB GE GI GL GR GT HN HR HU IE IL "
    "IQ IS IT JO KW KZ LB LC LI LT LU LV LY MC MD ME MK MN MR MT MU NI NL NO OM PK PL PS PT QA RO RS RU SA SC SD SE SI "
    "SK SM SO ST SV TL TN TR UA VA VG XK YE".split()
)


# Runs of identical characters mark a placeholder when they are at least this share of the value
# (rules.toml, filters.repeated). 0: any run, as before Nov 17, 2026.
REPEATED_SHARE = 1 / 3


SEQUENTIAL_SHARE = 2 / 3
SEQUENTIAL_RUN = 6


class _Sequential:
    """Matches (search) a value made up of the alphabet or the digits in order, runs of
    SEQUENTIAL_RUN or more covering SEQUENTIAL_SHARE of it: AbCdEfGhIjKl…, abcdef123456,
    1234567890. A fake token an agent writes for a test (self-01, Nov 18); a real key has no such run.
    A real password that only holds one (Password0123456789!) is still a secret."""

    def search(self, value: str):
        low, total, run = value.lower(), 0, 1
        for i in range(1, len(low) + 1):
            if i < len(low) and low[i].isalnum() and low[i - 1].isalnum() and ord(low[i]) == ord(low[i - 1]) + 1:
                run += 1
                continue
            if run >= SEQUENTIAL_RUN:
                total += run
            run = 1
        return total > 0 and total >= SEQUENTIAL_SHARE * len(value)


class _PathReference:
    """The `reference` filter's paths: a value that starts like a path (`/`, `./`, `../`, `~/`) and is
    one of named pieces (is_path), a dot-file's leading dot aside. Not a key in base64 that happens
    to start with `/`: the filter let every such AWS secret key through (cloud-01, Nov 19)."""

    def search(self, value: str):
        if not value.startswith(("/", "./", "../", "~/")):
            return False
        flat = "/".join(piece.lstrip(".") for piece in value.lstrip("~").split("/"))
        return is_path(flat) or is_path("." + flat if flat.startswith("/") else flat)


class _Repeated:
    """The `repeated` filter: matches (search) when runs of one character, six or more, are at least
    REPEATED_SHARE of the value. A placeholder is mostly such runs; a real token has one by chance."""

    def __init__(self, runs: re.Pattern[str]):
        self.runs = runs

    def search(self, value: str):
        total = sum(m.end() - m.start() for m in self.runs.finditer(value))
        return total > 0 and total >= REPEATED_SHARE * len(value)


class RulesDetector:
    name = SOURCE

    def __init__(self, path: Path | None = None):
        if path is None:
            raw = resources.files("keepmum.detect").joinpath("rules.toml").read_text()
        else:
            raw = path.read_text()
        cfg = tomllib.loads(raw)
        self.rules = [
            Rule(
                id=r["id"],
                regex=re.compile(r["regex"]),
                group=r.get("group", 0),
                keywords=tuple(k.lower() for k in r.get("keywords", ())),
                confidence=r.get("confidence", 0.99),
                type=r.get("type", "SECRET"),
                filters=r.get("filters", "placeholder"),
                prose_guard=r.get("prose_guard", False),
                min_classes=r.get("min_classes", 0),
                scan=r.get("scan"),
                strict=r.get("strict", False),
            )
            for r in cfg.get("rule", [])
        ]
        allow = cfg.get("allowlist", {})
        self.allowlist = Allowlist(allow.get("strings", ()), allow.get("patterns", ()))
        f = cfg.get("filters", {})
        self._filters = f
        self.set_strict(False)
        self.entropy = cfg.get("entropy", {"enabled": False})
        if self.entropy.get("enabled"):
            self._skip_before = re.compile(self.entropy["skip_before"])
        self.luhn = cfg.get("luhn", {"enabled": False})
        self.iban = cfg.get("iban", {"enabled": False})
        self.user_rules: list[Rule] = []
        self.off: frozenset[str] = frozenset()  # built-in rules and checks turned off ([rules] off)

    def set_strict(self, on: bool) -> None:
        """Strict ([detect] strict): a value that calls itself an example (`FAKE-…`, `…EXAMPLE`) is judged as any other."""
        self.strict = on
        self.allowlist.set_strict(on)
        f = self._filters
        words = "placeholder_strict" if on else "placeholder"
        self._placeholder_filters = [re.compile(f[k]) for k in ("stopwords", words, "public") if k in f]
        if "repeated" in f:  # not a plain search: how much of the value its runs are (_Repeated)
            self._placeholder_filters.append(_Repeated(re.compile(f["repeated"])))
        self._placeholder_filters.append(_Sequential())
        self._all_filters = self._placeholder_filters + [re.compile(f[k]) for k in ("reference", "numeric") if k in f] + [_PathReference()]
        self._prose_filters = self._all_filters + [re.compile(f[k]) for k in ("identifier",) if k in f]

    def set_user_rules(self, rules: list[dict]) -> None:
        """Your own patterns ([rules] mask): always masked, never filtered as placeholders.
        A pattern with a group masks group 1, else the whole match."""
        out = []
        for r in rules:
            rx = re.compile(r["pattern"])
            out.append(Rule(id=r["name"], regex=rx, group=1 if rx.groups else 0, type=r.get("type", "SECRET"),
                            confidence=1.0, filters=False, user=True))
        self.user_rules = out

    def looks_like_placeholder(self, value: str, level: str | bool = "placeholder") -> bool:
        if not level:
            return False
        filters = {"all": self._all_filters, "prose": self._prose_filters}.get(level, self._placeholder_filters)
        plain = unescape_marks(value)
        # And what it is in base64, when that is text: a Kubernetes Secret's `data:` holds every value so, and a model
        # writing one out wrote `UkVQTEFDRV9XSVRI…`, base64 of `REPLACE_WITH_DATABASE_URL` (k8s-01 on pi, Dec 6).
        # Only the filters for a placeholder's words: a reference's shapes (`scheme://`, `ENV_NAME`) are a real
        # value's once decoded, `postgres://app:…@db/orders` is the secret itself.
        decoded = _base64_text(plain.strip(_BRACKETS))
        return any(p.search(v) for v in {value, plain, plain.strip(_BRACKETS)} for p in filters) or \
            any(p.search(v) for v in decoded for p in self._placeholder_filters)

    def detect(self, text: str, personal: bool = True, allowlist: bool = True, disguises: bool = True) -> list[Span]:
        """Spans over `text`. With `personal` off, only secrets and your own rules: the pipeline
        would drop personal data anyway."""
        lowered = text.lower()
        spans: list[Span] = []
        # The rules again over the text with each joiner blanked (same length, so places stay): a value
        # whose rule wants a word to end before it, joined to an escape's or short flag's letter.
        blanks = [m.span() for m in _JOINER.finditer(text)] if "\\" in text or "-" in text else []
        joined, unjoined = _blank(text, blanks), []
        blank_ends = {b: a for a, b in blanks}
        for rule in self.rules + self.user_rules:
            if not rule.user and (rule.id in self.off or not personal and rule.type != "SECRET" or rule.strict and not self.strict):
                continue
            if rule.keywords and not any(k in lowered for k in rule.keywords):
                continue
            matches = ((text, m) for m in rule.regex.finditer(text))
            if blanks:
                matches = itertools.chain(matches, ((joined, m) for m in rule.regex.finditer(joined)))
            for src, m in matches:
                if rule.scan == "assignment":
                    if src[max(0, m.start("key") - 3):m.start("key")] == "://":
                        continue  # a URL's user and password (https://x-access-token:ghp_…@github.com): the URL rule's (git-01)
                    if about_the_secret(m.group("key")) or named_by_a_placeholder(m.group("key")):
                        continue
                    start, opening = m.end(), m.group("open") or ""
                    if opening and closes_a_string(src, start - len(opening), opening):
                        continue
                    end = assignment_value(src, start, opening, m.group("key"))
                    if end is None:
                        continue
                else:
                    start, end = m.span(rule.group)
                if start < 0 or start == end:
                    continue
                # Inside a shell's `${NAME:-word}`: the word, or nothing (shell_word).
                if (word := shell_word(src, start, end)) is None:
                    continue
                if (rule.scan == "assignment" or word != (start, end)) and word[1] - word[0] < 6:
                    continue  # `${USER:-bob}`: a default as short is no secret
                start, end = word
                value = src[start:end]
                # Code closes calls after a value (`flag=False))`), and a tool brackets a lack of one (`(none)`,
                # `<none>`): judge the value without them.
                # Over the joined text, an escape blanked right before the value is the value's own when it
                # writes a bracket (`KEY=\u003cset\u003e`, agy's JSON: a stand-in, Dec 4): judge it with it.
                if src is joined and start in blank_ends:
                    value = text[blank_ends[start]:end]
                # Only marks, once unescaped, as no value is written out: `STRIPE_SECRET_KEY =\u003e c2tf…` is a
                # printed `=>` in agy's JSON, and `\u003e` was masked as the key's value (k8s-01, Dec 4).
                if not any(ch.isalnum() for ch in unescaped(value)):
                    continue
                value = _as_judged(src, value, end)
                if any(self.looks_like_placeholder(v, rule.filters) for v in {value.rstrip(")]}>"), value.strip(_BRACKETS)}):
                    continue
                value = src[start:end]
                # A value that is another name set to something: a field of a repr or a summary, which the name
                # before it only labels. It is that field's: no secret when it is such a word (`arn=(none in
                # state)`), nor when the field's name is no secret's and its value is quoted or bracketed
                # (`aws_iam_access_key.ci: user='ci-deployer', key_id='AKIA…'`: cloud-01 on Codex, Dec 4).
                # The key id has its own rule; `hunter=Zq8v…`, bare, may be a password with `=` in it.
                if rule.scan == "assignment" and (inner := _NESTED_NAME.match(value)):
                    rest = value[inner.end():]
                    if self.looks_like_placeholder(rest.strip(_BRACKETS), rule.filters):
                        continue
                    field = inner.group()[:-1]
                    if rest[:1] in "'\"([{<" and field not in _GENERIC_FIELD and not _SECRET_KEYWORD.search(field):
                        continue
                    # A field kept (`secret_key: value='Zq8v…'`) holds the secret: mask what its quotes or brackets
                    # hold, not its name, when they close and the field ends there. Otherwise (`'it''s …'`) all of it;
                    # bare (`password: hunter=Zq8v…`), the `=` may be the password's own.
                    if (closer := _CLOSERS.get(rest[:1])) and len(rest) > 1:
                        a = start + inner.end() + 1
                        b = cut if (cut := src.find(closer, a, end)) >= 0 else end
                        if b > a and src[b:b + 1] == closer and src[b + 1:b + 2] in _FIELD_END:
                            start, end, value = a, b, src[a:b]
                if not rule.user and is_pattern(src[max(0, start - 8):end]):
                    continue  # a regex, not a value: the model's own pattern for one
                if not (rule.user or rule.strict) and rule.scan != "assignment" and _FRAME_ONLY.fullmatch(value):
                    continue  # `xoxb-12345678901-12345678901-`: ids before a key's random part, not one
                if rule.scan == "assignment" and _PREFIX_ONLY.fullmatch(value):
                    continue  # `STRIPE_SECRET_KEY=sk_live_`: what kind of key, not one (an example, a key's start)
                if rule.prose_guard and _PROSE_WORD.fullmatch(value) and _PROSE_NEXT.match(src, end):
                    continue
                if rule.min_classes and char_classes(value) < rule.min_classes:
                    continue
                if rule.id == "kubernetes-secret-data" and not secret_data(value):
                    continue
                if rule.id == "session-cookie" and _SESSION_ID_VAR.search(src, max(0, start - 64), start):
                    continue
                span = Span(start, end, rule.type, rule.confidence, f"user:{rule.id}" if rule.user else f"{SOURCE}:{rule.id}")
                if src is text:
                    spans.append(span)
                elif not any(x < end and start < y for x, y in blanks):  # a joiner is no part of a value
                    unjoined.append(span)
        # Only what the text as it is did not show: `\h` inside a value (`c0rrect\horse`) is part of it.
        spans += [u for u in dict.fromkeys(unjoined) if not any(o.start < u.end and u.start < o.end for o in spans)]
        if self.entropy.get("enabled") and "entropy" not in self.off:
            spans.extend(self._entropy_spans(text))
        if personal and self.luhn.get("enabled") and "luhn" not in self.off:
            spans.extend(self._card_spans(text))
        if personal and self.iban.get("enabled") and "iban" not in self.off:
            spans.extend(self._iban_spans(text))
        if personal and self.strict and "ip" not in self.off:
            spans.extend(self._ip_spans(text))
        if self.strict:
            spans.extend(self._strict_spans(text, personal, disguises))
        return self.allowlist.filter(text, spans) if allowlist else spans

    def _strict_spans(self, text: str, personal: bool, disguises: bool) -> list[Span]:
        """What strict.py finds, minus the checks turned off, and personal data when that is off."""
        found = strict.labeled(text, lambda v: self.looks_like_placeholder(v, "all"))
        if disguises and "disguised" not in self.off:
            found += strict.disguised(text, lambda said: self.allowlist.filter(said, self._plain_spans(said, personal)))
        return [s for s in found if s.source.removeprefix(f"{SOURCE}:") not in self.off and (personal or s.type == "SECRET")]

    def _plain_spans(self, said: str, personal: bool) -> list[Span]:
        """The spans of text read plain: an address nobody has (user@example.com) is none, written any way."""
        from .pipeline import Pipeline

        found = self.detect(said, personal, disguises=False)
        return [s for s in found if s.type == "SECRET" or Pipeline.keep_pii(said, s, True)]

    def _entropy_spans(self, text: str, min_len: int | None = None) -> list[Span]:
        """High-entropy runs (the [entropy] settings); min_len: a shorter least length than theirs."""
        e = self.entropy
        out = []
        public = [m.span() for m in _PUBLIC_PEM.finditer(text)] if "-----BEGIN" in text else []
        if "grounding-api-redirect/" in text:
            public += [m.span() for m in _ISSUED_LINK.finditer(text)]
        public += encoded_files(text)
        for m in _entropy_candidates(text):
            if any(a <= m.start() < b for a, b in public):
                continue
            value = m.group().strip("=-_")
            n = len(value)
            if n < (min_len or e["min_len"]) or n > e["max_len"]:
                continue
            if _HEX.fullmatch(value) or _UUID.search(value) or _DIGEST_PREFIX.match(value):
                continue
            has_lower = any(c.islower() for c in value)
            has_upper = any(c.isupper() for c in value)
            has_digit = any(c.isdigit() for c in value)
            classes = has_lower + has_upper + has_digit
            if classes < 2 or (classes == 2 and n < 32):
                continue
            if shannon_entropy(value) < e["min_ratio"] * math.log2(min(n, 64)):
                continue
            if self._skip_before.search(text, max(0, m.start() - 24), m.start()):
                continue
            after = text[m.end() : m.end() + 1]
            if after in ("=", ":") or (m.group().endswith("=") and after and not after.isspace() and after not in "\"'`,;)]}"):
                continue  # a key name (distributionSha256Sum=...), not a value; real padding ends the value
            if self.looks_like_placeholder(value, "all"):
                continue
            start = m.start() + m.group().index(value)
            # Shape alone: a compiler's symbol, or a name a tool built. Not for the model, which reads what a
            # value is: a passphrase is words too (`hunter2-correct-horse`).
            if is_generated_name(value) or in_mangled_symbol(text, start, start + n):
                continue
            out.append(Span(start, start + n, "SECRET", e["confidence"], f"{SOURCE}:entropy"))
        return out

    def _card_spans(self, text: str) -> list[Span]:
        out = []
        for m in _CARD.finditer(text):
            digits = re.sub(r"\D", "", m.group())
            if not _CARD_GROUPS.fullmatch(m.group()) or in_hex_row(text, m.start(), m.end()) and not in_card_list(text, m.start(), m.end()):
                continue
            if 13 <= len(digits) <= 19 and _CARD_IIN.match(digits) and luhn_valid(digits):
                out.append(Span(m.start(), m.end(), "ACCOUNT", self.luhn["confidence"], f"{SOURCE}:luhn"))
        for m in _CARD_ANY.finditer(text) if self.strict else ():
            digits = re.sub(r"\D", "", m.group())
            if (digits == m.group() or _CARD_ANY_GROUPS.fullmatch(m.group())) and _CARD_IIN_ANY.match(digits) \
                    and luhn_valid(digits) and not in_hex_row(text, m.start(), m.end()):
                out.append(Span(m.start(), m.end(), "ACCOUNT", self.luhn["confidence"], f"{SOURCE}:luhn"))
        return out

    def _ip_spans(self, text: str) -> list[Span]:
        """IP addresses that could be someone's: not loopback, documentation's, a public resolver or a version."""
        out = []
        for rx, read in ((_IP_REVERSE, lambda v: ".".join(reversed(v.split(".")))), (_IP_NUMBER, int)):
            for m in rx.finditer(text):
                try:
                    ip = ipaddress.ip_address(read(m.group(1)))
                except ValueError:
                    continue
                if not any(ip in n for n in _NOBODYS_NETWORKS):
                    out.append(Span(*m.span(1), "IP", 0.8, f"{SOURCE}:ip"))
        for m in _IP_HOST.finditer(text):
            try:
                if ipaddress.ip_address(m.group(1).replace("-", ".")).is_private:
                    out.append(Span(*m.span(1), "IP", 0.8, f"{SOURCE}:ip"))
            except ValueError:
                pass
        for rx in (_IPV4, _IPV6):
            for m in rx.finditer(text):
                try:
                    ip = ipaddress.ip_address(m.group())
                except ValueError:
                    continue
                if any(ip in n for n in _NOBODYS_NETWORKS) or ip.version == 6 and not any(ip in n for n in _IPV6_USED):
                    continue
                if (length := _PREFIX_LENGTH.match(text, m.end())) and m.group().lower() + length.group() in _PRIVATE_RANGES:
                    continue
                if ip.version == 4 and _VERSION_BEFORE.search(text[max(0, m.start() - 48):m.start()]):
                    continue
                out.append(Span(m.start(), m.end(), "IP", 0.85, f"{SOURCE}:ip"))
        return out

    def _iban_spans(self, text: str) -> list[Span]:
        out = []
        for m in (_IBAN_ANY if self.strict else _IBAN).finditer(text):
            iban = re.sub(r"[ .-]", "", m.group(1)).upper()
            end = m.end(1)
            while self.strict and len(iban) > 15 and not iban_valid(iban) and (cut := max(text.rfind(c, m.start(1), end) for c in " .-")) > 0:
                end = cut  # words after it: `es18… is what`
                iban = re.sub(r"[ .-]", "", text[m.start(1):end]).upper()
            if 15 <= len(iban) <= 34 and iban[:2] in _IBAN_COUNTRIES and iban_valid(iban):
                out.append(Span(m.start(1), end, "ACCOUNT", self.iban["confidence"], f"{SOURCE}:iban"))
        return out
