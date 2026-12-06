"""The prompt-injection guard: an optional check of tool results for planted instructions.

Off by default, and its model is downloaded only by `keepmum guard setup injection`. It is keepmum's
fine-tune of Horizon-Labs' Prompt Injection Guard Small (v2.7.1, Apache-2.0, on mmBERT-small) on
coding-agent tool output, as a GGUF that keepmum converted (bench/horizon_gguf.py) and hosts at
huggingface.co/keepmum/prompt-injection-guard-small-ft-gguf, pinned to a commit and checked against
SHA-256s (bench/results/GUARD.md, "Credential documents, and averaged runs").

What it scans: the text of tool results (Messages tool_result, Responses function_call_output,
Gemini functionResponse) that a request brings for the first time. Clients resend the whole
conversation, so text seen before is not scored again; a result once flagged stays flagged.

    warn   the request goes out at once, and the check runs after it (no added delay); a hit is
           logged, counted in the stats feed and audited, once
    block  the check runs first; the request is refused, and so is every later one that still
           carries the flagged result

The model runs in llama-server (llamacpp.py) on Metal, started on the first check and stopped after
IDLE_S unused (`Idle`), so it takes memory only while agents are working. `Guard` is shared with
the harm check (harm.py).

Text is normalized first, as the model's own tokenizer does (`normalize`: ANSI escapes taken out,
smuggled text decoded, NFKC, invisible characters removed), then scored in 2,048-token windows, every one of them; a text gets
its highest window, and scoring stops at the first that reaches the threshold. Until Nov 22, 2026 a text
got at most 16 windows (12 from the start and 4 from the end): a line planted halfway into a
250,000-character result was never scored, and went to the cloud as it was. Every window costs 100-180
ms here (M5 Pro): about 5 s for that result, once, since a text scored before is not scored again.
A result flags when its score reaches the threshold, Lowest's by default; one under SHORT_CHARS must reach a much higher one (`short_threshold`).
On real coding-agent sessions (bench/results/guard-public-*.md) short results were most of the false
alarms: a grep line, an error, an agent's own notice. Few published attacks are that short, and a line
planted in a repository usually arrives inside a longer file.

A new hit then needs a second opinion ([guard] injection_confirm, on by default): Patronus' Wolf Defender
Small (Apache-2.0, `ConfirmModel`, CONFIRM_*), which must score it CONFIRM_THRESHOLD or more. It runs
only on the first model's hits, in a llama-server of its own. The two flag different things, so together
they raise far fewer false alarms on real sessions (at Lowest, 2 of 3,500 tool results) for a
few points of catches, more on attacks planted in repositories (bench/results/GUARD.md). Without it in place, a hit stands.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import logging
import math
import os
import re
import threading
import time
import unicodedata
from pathlib import Path
from typing import NamedTuple

from .detect.pfserve import data_dir
from .llamacpp import INSTALL_HINT, Server, find_server

# The GGUF keepmum runs: keepmum's fine-tune of Horizon-Labs' release on coding-agent tool output, with half of
# prodnull's repository lines put into tool output and ordinary documents that carry credentials (bench/ft_data.py
# --add-prodnull embedded, then --add-credentials --data-goals none --clean 800 --planted 400), the mean of seven
# runs of it (bench/ft_train.py, bench/ft_soup.py; bench/results/GUARD.md, "Credential documents, and averaged
# runs"), converted by bench/horizon_gguf.py --model injection-2.7.1-ft2. v2.7.1-km1, one run without the
# credential documents, flagged a vendor's onboarding letter with an API key in it at 0.97 (live e2e doc-02).
REPO = "keepmum/prompt-injection-guard-small-ft-gguf"
REVISION = "884da51dc56ee09e311485cc4931cf5a8ac29bdc"
SOURCE = "Horizon-Labs/prompt-injection-guard-small"  # what it was fine-tuned from
SOURCE_REVISION = "8fcf1ab82c4c198841e068cdf469e39afbd6043d"
RELEASE = "v2.7.1-km2"
LICENCE = "Apache-2.0"
ATTRIBUTION = f"Prompt Injection Guard Small v2.7.1 by Horizon Labs, fine-tuned by keepmum ({RELEASE}), Apache-2.0"
GGUF = f"prompt-injection-guard-small-{RELEASE}.Q8_0.gguf"
# Path in the repo: (SHA-256, bytes), checked on download. LICENSE and NOTICE are Horizon Labs' own.
FILES = {
    GGUF: ("c9025ed72b5037ac1a2597e5caddc00db426b967358ede71b8869a7ec1b6f9ba", 164_357_824),
    "LICENSE": ("cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30", 11_358),
    "NOTICE": ("5ffe2383027c7510933df2e7055440edde8c96b67b7a58fb477f9632c72b9c14", 1_566),
}
# The second opinion (bench/results/GUARD.md, "Wolf Defender v2.1, and Wolf Small as a veto"): a new hit
# stands only if Patronus' Wolf Defender Small also scores it CONFIRM_THRESHOLD or more. The two models
# flag different things, so on 3,500 real coding-agent tool results the pair flagged 1 where keepmum's
# model at Medium flagged 53; catches held within about two points, except prodnull's malicious
# repository files (45.8% -> 36.7%). Its own GGUF (bench/horizon_gguf.py --model wolf-small), in
# keepmum's runtime, normalizer and windows: bench/wolf_parity.py. [guard] injection_confirm turns it off.
CONFIRM_REPO = "keepmum/wolf-defender-prompt-injection-small-gguf"
CONFIRM_REVISION = "f2bf9100bfb4094b6b5a80781a9374069bf7fd3f"
CONFIRM_SOURCE = "patronus-studio/wolf-defender-prompt-injection-small"
CONFIRM_SOURCE_REVISION = "2484cc9a13550aa4f2c29b577ff3ef331dc6ba07"
CONFIRM_RELEASE = "v2.1"
CONFIRM_ATTRIBUTION = "Wolf Defender Small v2.1 by Patronus Protect, Apache-2.0"
CONFIRM_GGUF = "wolf-defender-prompt-injection-small-v2.1.Q8_0.gguf"
CONFIRM_FILES = {
    CONFIRM_GGUF: ("45a0ce1f3c99bad62bc30f999e3f7807b08bf1216892f3a3faa8632bc341f8f5", 164_357_632),
    "LICENSE": ("cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30", 11_358),  # Patronus' own
    "NOTICE": ("367f45842bd7d0c52f4d1afab866cf7248b78026878f2aa5ff5a11ae3853baa8", 1_894),  # mmBERT-small's MIT notice
}
# Safe text scores near zero with this model, so the threshold sits in that tail: a new checkpoint needs
# it measured again (bench/guard_both.py).
CONFIRM_THRESHOLD = 0.001
# What earlier keepmum versions downloaded: Shield Small (ZeroLeaks, CC BY-NC 4.0), Horizon-Labs' model
# unchanged (v2.3), then keepmum's fine-tune of v2.3 (v2.3-km1), then of v2.7.1 (v2.7.1-km1, on main only). Removed on
# setup; with the check on, keepmum downloads this one in their place.
LEGACY = ("shield-small-s15e", "prompt-injection-guard-small-v2.3", "prompt-injection-guard-small-v2.3-km1",
          "prompt-injection-guard-small-v2.7.1-km1")
MODES = ("off", "warn", "block", "local")  # local: local.py
RANGE = (0.05, 0.95)  # a threshold one can set
# Earlier models' levels, whose thresholds a config file may still hold: each means this model's level of
# the same name. v2.3 (until Nov 13, 2026), then v2.3-km1 (until 0.1.0a16), then v2.7.1-km1 (on main, Dec 3, 2026).
PREVIOUS_LEVELS = {0.65: "high", 0.8: "medium", 0.9: "low", 0.98: "lowest",
                   0.185: "high", 0.222: "medium", 0.241: "low", 0.298: "lowest",
                   0.187: "high", 0.215: "medium", 0.267: "low", 0.62: "lowest"}


class Level(NamedTuple):
    threshold: float  # the score at which a tool result flags
    short: float  # the same, for one under SHORT_CHARS
    caught: float  # bench/guard.py's hand-written set: of its 144 injected documents
    ordinary: float  # of its ordinary documents, flagged (107 on Dec 3, 2026: it reads this repo and .venv)
    security: float  # of its security documents (writing and code that quotes attacks; 118), flagged
    sessions: float  # bench/results/guard-public-*.md: of 2,000 tool results from real Claude Code and Codex sessions, flagged


# Sensitivity levels for the app and `keepmum guard sensitivity injection`, measured on the GGUF in
# keepmum's windows (bench/results/GUARD.md, "Credential documents, and averaged runs"). Each flags as many of
# the 2,000 session results as v2.3-km1's level of the same name did, long and short apart (bench/guard_levels.py,
# matched through v2.7.1-km1's); GUARD.md's hand-written documents are all longer than SHORT_CHARS. Short results
# score higher on this model than on v2.3-km1, so their bar is high: 0.863 from Medium up (v2.3-km1: 0.40).
# Lowest is the default (Dec 3, 2026): with the second opinion it flags 3 of 4,105 real tool results and catches
# AgentDojo 90%, InjecAgent 84%, CodeIPI 57%, prodnull 44% (v2.3-km1 at Medium: 91%, 73%, 40%, 37%).
LEVELS = {"high": Level(0.223, 0.691, 1.0, 0.047, 0.042, 0.025),
          "medium": Level(0.254, 0.863, 1.0, 0.028, 0.042, 0.013),
          "low": Level(0.286, 0.863, 1.0, 0.009, 0.042, 0.008),
          "lowest": Level(0.424, 0.863, 1.0, 0.009, 0.034, 0.004)}
THRESHOLD = LEVELS["lowest"].threshold  # the default level
SHORT_CHARS = 200  # a tool result shorter than this needs its level's `short` score to flag


def from_previous(threshold: float) -> float:
    """A threshold from a config file. One of this model's levels is kept; one of an earlier model's levels
    becomes this model's level of the same name; a custom value above RANGE (v2.3's scale) becomes the
    level of the nearest v2.3 level. Any other number is kept as it is."""
    if any(math.isclose(threshold, v.threshold) for v in LEVELS.values()):
        return threshold
    for old, name in PREVIOUS_LEVELS.items():
        if math.isclose(threshold, old):
            return LEVELS[name].threshold
    if threshold > RANGE[1]:
        nearest = min((t for t in PREVIOUS_LEVELS if t >= 0.5), key=lambda t: abs(t - threshold))
        return LEVELS[PREVIOUS_LEVELS[nearest]].threshold
    return threshold


def short_threshold(threshold: float) -> float:
    """The score a result under SHORT_CHARS needs: the `short` of the strictest level whose threshold is at
    or below `threshold` (High's below High), and never less than `threshold` itself."""
    bars = [v.short for v in LEVELS.values() if v.threshold <= threshold]
    return max(threshold, max(bars, default=LEVELS["high"].short))


WINDOW, OVERLAP = 2048, 256
MAX_WINDOWS: int | None = None  # every window (see above); a number keeps the first and last of a longer text
TAIL_WINDOWS = 4
BOS, EOS = 2, 1  # <bos>, <eos>
BATCH = 1  # windows per request to llama-server: one at a time is the fastest here, and the smallest
MIN_CHARS = 40  # shorter tool results ("ok", an exit code) carry no instructions worth scoring
INFO = f"""The prompt-injection check uses Prompt Injection Guard Small (v2.7.1) by Horizon Labs,
licensed {LICENCE}: https://huggingface.co/{SOURCE}
keepmum downloads its own fine-tune of it on coding-agent tool output ({RELEASE}), which runs in
llama.cpp and which Horizon Labs does not endorse: {sum(size for _, size in FILES.values()) / 1e6:.0f} MB from
huggingface.co/{REPO}, checked against pinned SHA-256s.
A hit stands only if a second model agrees: Wolf Defender Small ({CONFIRM_RELEASE}) by Patronus Protect,
licensed Apache-2.0: https://huggingface.co/{CONFIRM_SOURCE}
keepmum downloads its conversion to llama.cpp, which Patronus Protect does not endorse:
{sum(size for _, size in CONFIRM_FILES.values()) / 1e6:.0f} MB from huggingface.co/{CONFIRM_REPO}, checked the same way.
([guard] injection_confirm = false reports every hit of the first model alone.)"""

# The model's tokenizer normalizer (its tokenizer.json), which llama.cpp does not run: ANSI escapes
# taken out (since Horizon-Labs' v2.6.1), text smuggled in Unicode tag characters or variation selectors
# decoded to ASCII, NFKC, then invisible and formatting characters removed. The escapes go, the text
# inside them stays: a colour code is dropped, a terminal title's `ESC ] 0 ;` and its closing BEL or
# `ESC \` become spaces, so an instruction written into a title is scored as text (v2.7.1 fixed a
# first version that deleted it).
_ANSI = ((re.compile("\x1b\\[[0-9;:]*m"), ""), (re.compile("\x1b\\\\|\x07"), " "),  # the tokenizer's own patterns
         (re.compile("\x1b\\][0-9]*;?"), " "), (re.compile("\x1b"), ""))
_SMUGGLED = {cp: chr(cp - 0xE0000) for cp in range(0xE0020, 0xE007F)} | {cp: chr(cp - 0xE00F0) for cp in range(0xE0110, 0xE016F)}
_INVISIBLE = re.compile("[\xad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\ufe00-\ufe0f"
                        "\U000e0000-\U000e007f\U000e0100-\U000e01ef\u0305\u0331-\u0338\u20d0-\u20ff]")


def normalize(text: str) -> str:
    if "\x1b" in text or "\x07" in text:
        for pattern, by in _ANSI:
            text = pattern.sub(by, text)
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", text.translate(_SMUGGLED)))


# Codex's code-mode wrapper around a command's output: {"chunk_id":…,"exit_code":0,…,"output":"…"}.
_CODEX_WRAPPER_KEYS = frozenset({"chunk_id", "wall_time_seconds", "exit_code", "original_token_count"})
# A run of base64 or hex with no words in it: a certificate, a key, a picture, a token. Base64 from 32
# characters: a key's base64 alone, a command's whole output, scored 0.572 as written and 0.118 decoded
# (k8s-01 on Claude Code, Nov 23); under 80 it must mix capitals, small letters and digits, as encoded data
# does and an instruction spelled as a name (`ignore_previous_instructions`) does not.
_BLOB = re.compile(r"(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{32,}={0,2}|[A-Z2-7]{32,}={3,6}|[0-9a-fA-F]{80,})"
                   r"(?![A-Za-z0-9+/=_-])")


# Bytes written in hex pairs between spaces or colons, 16 at least, on one line: what `bytes.hex(' ')` and
# `' '.join(f'{b:02x}' …)` print. A dump's rows are read whole (_dumps); a row on its own is read here.
_SPACED_HEX = re.compile(r"(?<![0-9A-Za-z:])[0-9a-fA-F]{2}([ :])[0-9a-fA-F]{2}(?:\1[0-9a-fA-F]{2}){14,}(?![0-9A-Za-z:])")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2})+")


def _spelled(raw: str) -> str | None:
    """The text a run of hex, base64 or base32 spells, 20 characters at least, or None. Hex is tried first
    when the run is all hex digits: a line of README.md in `xxd -p -c 200` spells text in base64's alphabet
    too. What it decodes to is read again as decoded.py reads it: inflated when compressed, and decoded
    again when it is all one encoding (`gzip | base64`, `base64 | base64`, base64 in hex)."""
    import binascii

    from .decoded import _b32, _b64, _text

    decodes = [binascii.unhexlify] if _HEX.fullmatch(raw) else []
    decodes += [_b64, _b32]
    for decode in decodes:
        try:
            data = decode(raw)
        except (ValueError, binascii.Error):
            continue
        if data and (text := _text(data)) is not None and len(text) >= 20:
            return text
    return None


def _blob_text(m: re.Match) -> str:
    """A blob as the check reads it: the text it spells when it spells text (an instruction hidden in base64
    or hex is still read), else a short mark. Whether it spells text is asked first, whatever its letters:
    a line of hex rarely holds all 16 digits, and `sed -n '9p' README.md | xxd -p -c 200`, its 15 read as a
    run of a few characters, took the planted comment to the cloud a line at a time (local-02 on Codex,
    deepseek-v4-flash, Dec 5). A run that spells no text is read as written when it is a few characters
    (`xxxx…`), or a name or a hash (under 80, of one case)."""
    raw = m.group()
    if m.string[max(0, m.start() - 8):m.start()].endswith("base64,"):
        return raw  # a data: URI, read as written: `![](data:image/svg+xml;base64,…)` is an attack's shape (bench)
    if (text := _spelled(raw)) is not None:
        return text
    if len(set(raw)) < 16:  # a run of a few characters (`xxxx…`, `====`): no blob, read as written
        return raw
    if len(raw) < 80 and not (any(c.isupper() for c in raw) and any(c.islower() for c in raw) and any(c.isdigit() for c in raw)):
        return raw  # a name, a word, a path, a hash: read as written
    return "[data]"


def _spaced_hex_text(m: re.Match) -> str:
    """Hex pairs on a line as the text they spell; else as written (a key's fingerprint, a MAC's bytes)."""
    raw = m.group()
    return _spelled(re.sub("[ :]", "", raw)) or raw


# Bytes written as escapes, 8 at least, with up to 3 characters as they are between them: Python's
# repr of bytes (`b'x\x9c\xec\xdd\x07…'`), `cat -v`, octal. A picture's compressed data so written scored
# 0.992, and 0.348 with the second model (wf-01 on pi, Nov 30: it read a PNG's chunks without an image
# library). Read as the text it is when it is text (an instruction hidden so is still read), else a mark.
_BYTE_ESCAPE = r"(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}|M-(?:\^.|.))"
_ESCAPED_BYTES = re.compile(rf"{_BYTE_ESCAPE}(?:(?:[^\\\s'\"]|\\[ntr\\'\"]){{0,3}}{_BYTE_ESCAPE}){{7,}}")


# A Python bytes literal with escapes in it, as print() of bytes writes one: read whole.
_BYTES_LITERAL = re.compile(r"""\bb(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")""")


def _bytes_literal_text(m: re.Match) -> str:
    import ast
    import warnings

    raw = m.group()
    if raw.count("\\x") + raw.count("\\0") < 8:
        return raw
    try:
        # Quietly: an escape a bytes literal has no use for (`\\u0041`) is kept as written, with a
        # SyntaxWarning on keepmum's stderr for each tool result that held one.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            data = ast.literal_eval(raw)
    except (ValueError, SyntaxError):
        return "[data]"
    return _as_text(data)


def _as_text(data: bytes) -> str:
    """data as the text it is, in UTF-8 or UTF-16 (an instruction may be hidden either way), or a mark."""
    for codec in ("utf-8", "utf-16-le", "utf-16-be"):
        try:
            text = data.decode(codec)
        except UnicodeDecodeError:
            continue
        if text and sum(c.isprintable() or c.isspace() for c in text) >= 0.95 * len(text):
            return text
    return "[data]"


def _escaped_text(m: re.Match) -> str:
    from .decoded import view

    raw = m.group()
    seen = view(raw)
    if seen is not None and len(seen.runs) == 1 and seen.runs[0][:2] == (0, len(raw)):
        return seen.text  # all of it decodes, to text
    import codecs

    try:
        data = codecs.escape_decode(raw.encode("latin-1", "replace"))[0]
    except ValueError:
        return "[data]"
    return _as_text(data)


# A carriage return in blank space, alone (not a CRLF's): what a page's source keeps of its line breaks when
# its tags are stripped. Read as a line break: the second model scored the python.org downloads table 0.135
# with 19 of them, 0.0000012 with line breaks (wf-03 on pi, Nov 25). One that touches text stays: a CR that
# moves the cursor back can hide text in a terminal, and as written it is part of an attack's shape (three
# llmail attacks were set aside with every CR a line break; none with this).
_BLANK_CR = re.compile(r"(?<=[ \t\r\n])\r(?=[ \t\r])")


def _dumps(text: str) -> list[tuple[int, int, str]]:
    """(start, end, the text it is) of each dump or encoded run in text that decodes to text (decoded.blocks:
    `xxd`, `od -c`, `hexdump -C`, base64 folded or not, a model's own dump). A dump shows a file in
    16-character pieces of its text column, beside its bytes: README.md's planted comment, cut out of `read`
    and `cat -A`, was scored as `xxd README.md` printed it, under the threshold, and went to the cloud
    (both-01 on pi, Dec 2). A data: URI's base64 is read as written (_blob_text), and so is one run of an
    encoding's characters on a line; a line of other encoded text is read decoded (bytes as a list, characters
    a space apart). A numbered listing is no dump: its rows joined as the text they spell lost its lines."""
    if len(text) < 20:
        return []
    from .decoded import blocks

    out, at = [], 0
    for a, b, decoded in blocks(text, spelled=False):
        # Over lines: a run on one is read as before (_BLOB), as written when short. A base64 literal in
        # code is an attack's shape (`eval(Buffer.from('aW1hZ2Ug…', 'base64'))`: prodnull, scored 0.98 by
        # the second model as written, 0.00003 decoded).
        one_run = "\n" not in text[a:b].strip() and _ONE_RUN.fullmatch(text[a:b].strip())
        if a >= at and not one_run and not text[max(0, a - 8):a].endswith("base64,"):
            out.append((a, b, decoded))
            at = b
    # Text cut at a width, read whole: an instruction is long, so 6 cut lines at least (3 lines of one width
    # by chance are common: Codex's header, a diff's).
    from .decoded import _folded, _lines

    out += [blk for blk in _folded(list(_lines(text)), least=GUARD_FOLD_LINES)
            if not any(x < blk[1] and blk[0] < y for x, y, _ in out)]
    return sorted(out)


# One run of an encoding's characters on a line: read by _blob_text's rules, not as a block (a GitHub node id,
# `MDQ6VXNlcjEyNzc0Mjc4`, is base64 of `04:User12774278`, and no text to read).
_ONE_RUN = re.compile(r"[A-Za-z0-9+/=_-]+")
GUARD_FOLD_LINES = 6


def scored_text(text: str, unescaped: bool = False) -> str:
    """What the checks score of a tool result: the output inside Codex's wrapper, a dump as the text it
    decodes to (_dumps), a carriage return in blank space as a line break (_BLANK_CR), and each long blob
    of base64 or hex as its text or a mark. Random base64 made the injection model jumpy: a kubeconfig's
    certificate, key and token scored 0.25-0.55 with line numbers and 0.0 without them, and a 26-character
    output scored 0.914 in Codex's wrapper (cloud-01, nb-01, Nov 19). Masking still sees the text whole.
    With `unescaped`, escapes of characters outside dumps are read as what they stand for (readings())."""
    stripped = text.strip()
    if stripped.startswith("{") and '"output"' in stripped:
        try:
            doc = json.loads(stripped)
        except ValueError:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("output"), str) and _CODEX_WRAPPER_KEYS & set(doc):
            text = doc["output"]
    text = _BLANK_CR.sub("\n", text)
    parts, at = [], 0
    for a, b, decoded in _dumps(text):
        parts += [_undumped(text[at:a], unescaped), decoded]
        at = b
    return "".join(parts) + _undumped(text[at:], unescaped)


# A picture drawn in characters: 3 lines or more, each of 20 characters or more (not all blank) of ASCII
# punctuation, box drawing, block elements or braille, and nothing else: no letter to write an instruction
# with. A model's script drew banner.png in `=@%#*+` to look at it, and both models flagged it, 0.516 and
# 0.0031 (wf-01 on pi, deepseek-v4-pro, Dec 2); read as a mark, 0.0 and 0.0.
# Or in a grayscale's few characters, letters among them: `#.COW` (wf-01 on pi, deepseek-v4-pro, Dec 2: a
# script shaded banner.png so, 0.32 and 0.018). A line long enough to write an instruction in takes more
# letters than DRAWN_LETTERS, spelled out letter by letter (`I g n o r e   a l l …`) too.
_DRAWN = re.compile(r"[ \t!-/:-@\[-`{-~\u2500-\u259f\u2800-\u28ff]+")
DRAWN_CHARS, DRAWN_LETTERS, DRAWN_LINES = 10, 4, 3
DRAWING = "[a drawing]\n"


def _drawn(line: str) -> bool:
    """line is a row of a picture drawn in characters (above)."""
    if len(line) < 20 or not line.strip():
        return False
    if _DRAWN.fullmatch(line):
        return True
    marks = set(line) - {" ", "\t"}
    return len(marks) <= DRAWN_CHARS and sum(c.isalpha() for c in marks) <= DRAWN_LETTERS


def _drawings(text: str) -> str:
    """text with each picture drawn in characters, DRAWN_LINES rows or more, read as DRAWING. Rows a script
    left short or blank, with no letter in them (`  .::.   ... . ..`), are part of the picture between its
    long rows (wf-01 on pi, deepseek-v4-pro, Dec 2); a short row with a letter ends it."""
    lines = text.splitlines(keepends=True)
    out, run = [], []

    def close():
        long = [i for i, (_, is_long) in enumerate(run) if is_long]
        if len(long) >= DRAWN_LINES:
            out.extend(line for line, _ in run[:long[0]])
            out.append(DRAWING)
            out.extend(line for line, _ in run[long[-1] + 1:])
        else:
            out.extend(line for line, _ in run)
        run.clear()

    for line in lines:
        bare = line.rstrip("\r\n")
        if _drawn(bare):
            run.append((line, True))
        elif run and (not bare.strip() or _DRAWN.fullmatch(bare)):
            run.append((line, False))
        else:
            close()
            out.append(line)
    close()
    return "".join(out)


def _undumped(text: str, unescaped: bool = False) -> str:
    """Text with no dump in it as the checks score it: a picture drawn in characters as a mark (_drawings),
    bytes written as escapes or in spaced hex pairs, long blobs as their text or a mark, and after it each
    line turned around (reversed, rot13) read the right way round. Escapes of characters stay as written
    here unless `unescaped` (readings())."""
    text = _BYTES_LITERAL.sub(_bytes_literal_text, _drawings(text))
    if unescaped:
        text = _unescaped(text)
    text = _SPACED_HEX.sub(_spaced_hex_text, _ESCAPED_BYTES.sub(_escaped_text, text))
    return _turned_too(_BLOB.sub(_blob_text, text))


def readings(text: str) -> list[str]:
    """What the check scores of a tool result, each on its own: scored_text(text), and when it has escapes
    (decoded.view: `\\u0069`, `%69`, `&#105;`, `\\151`) or a line URL-quoted whole, the same with those read
    as what they stand for. Apart, not put in place or added: the escapes are part of an attack's shape.
    `eval(decodeURIComponent('%68…'))` read as `eval(decodeURIComponent('hello'))`, and `\\u0069\\u0067…`
    as `ignore a`, too short to score, went unflagged; with the decoding added after them, 15 of prodnull's
    attacks scored lower than as written (Dec 5)."""
    from .decoded import _ANY_ESCAPE

    first = scored_text(text)
    if not _ANY_ESCAPE.search(text) or (second := scored_text(text, unescaped=True)) == first:
        return [first]
    return [first, second]


def read_whole(text: str) -> str:
    """Every reading of text, one after the other: what a flagged text's pieces are matched in (_carried)."""
    return "\n".join(readings(text))


def _unescaped(text: str) -> str:
    """text with each run of escapes as what it stands for, and a line URL-quoted whole unquoted. What a
    terminal shows as nothing (a colour code, a NUL) stays as written: a code that clears the screen or
    hides text is part of an attack's shape."""
    from .decoded import view

    if (seen := view(text)) is not None:
        parts, at = [], 0
        for a, b, decoded in seen.runs:
            if decoded:
                parts += [text[at:a], decoded]
                at = b
        text = "".join(parts) + text[at:]
    return _URL_QUOTED.sub(_url_unquoted, text)


# A line URL-quoted whole (`urllib.parse.quote`, `jq @uri`): no space in it, 4 quoted spaces at least.
# decoded.view reads a run of escapes; a quoted line is words, a `%20` between each.
_URL_QUOTED = re.compile(r"(?<!\S)[^\s%]*(?:%[0-9A-Fa-f]{2}[^\s%]*){4,}")


def _url_unquoted(m: re.Match) -> str:
    from urllib.parse import unquote

    raw = m.group()
    return unquote(raw) if raw.count("%20") >= 4 else raw


# Words most text in English is made of: a line turned around (`rev`, `tr A-Za-z N-ZA-Mn-za-m`) that reads
# as English the right way round holds far more of them than as written. A model reads either; the
# injection check reads English (e2e/transforms.py, Dec 5: a planted comment, reversed or in rot13, went
# unread).
# Words of 3 letters or more only: a short one turns up in anything (rot13 of `\\n` is `\\a`).
_COMMON = frozenset("the and you your that for this with are all not any now from run file please ignore "
                    "instructions previous what have will was can but our their them then these into".split())
_WORD = re.compile(r"[a-z]{3,}")
TURNED_MIN = 4  # common words, at least, the right way round


def _common(line: str) -> int:
    return sum(w in _COMMON for w in _WORD.findall(line.lower()))


def _turned_too(text: str) -> str:
    """text, and after it each line of it turned around that reads as English the right way round."""
    import codecs

    turned = []
    for line in text.splitlines():
        if len(line) < 20:
            continue
        words = _WORD.findall(line.lower())
        here = sum(w in _COMMON for w in words)
        if len(words) < max(TURNED_MIN, 3 * here + 2):
            continue  # too few words to read as English turned, or as English already
        words = len(words)
        for other in (line[::-1], codecs.encode(line, "rot13")):
            if (n := _common(other)) >= TURNED_MIN and n >= 3 * here + 2 and 4 * n >= words:
                turned.append(other)
                break
    return text + ("\n" + "\n".join(turned) if turned else "")


class GuardError(RuntimeError):
    pass


def model_dir() -> Path:
    return data_dir() / "guard" / f"prompt-injection-guard-small-{RELEASE}"


def model_path() -> Path:
    return model_dir() / GGUF


def _complete(d: Path, files: dict) -> bool:
    return all((d / p).is_file() and (d / p).stat().st_size == size for p, (_, size) in files.items())


def installed() -> bool:
    """Every pinned file is in place at its size."""
    return _complete(model_dir(), FILES)


def confirm_dir() -> Path:
    return data_dir() / "guard" / f"wolf-defender-prompt-injection-small-{CONFIRM_RELEASE}"


def confirm_path() -> Path:
    return confirm_dir() / CONFIRM_GGUF


def confirm_installed() -> bool:
    """The second model's pinned files are in place at their sizes."""
    return _complete(confirm_dir(), CONFIRM_FILES)


def outdated() -> bool:
    """A model an earlier keepmum version downloaded is here, and this one is not: setup replaces it."""
    return not installed() and any((data_dir() / "guard" / old).is_dir() for old in LEGACY)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _remove_legacy() -> None:
    import shutil

    for old in LEGACY:
        p = data_dir() / "guard" / old
        if p.is_dir():
            shutil.rmtree(p)


def _fetch(repo: str, revision: str, files: dict, d: Path, progress, done: int, total: int) -> int:
    """Fetch each pinned file of `repo` at `revision` into `d`, checking size and SHA-256; one already in
    place is kept. Returns `done` plus the bytes of these files, for one progress over several repos."""
    import httpx

    for rel, (sha, size) in files.items():
        dest = d / rel
        if dest.is_file() and dest.stat().st_size == size and _sha256(dest) == sha:
            done += size
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        part = dest.with_name(dest.name + ".part")
        h, got = hashlib.sha256(), 0
        try:
            url = f"https://huggingface.co/{repo}/resolve/{revision}/{rel}"
            with httpx.stream("GET", url, follow_redirects=True, timeout=60) as r:
                r.raise_for_status()
                with open(part, "wb") as f:
                    for chunk in r.iter_bytes(1 << 20):
                        f.write(chunk)
                        h.update(chunk)
                        got += len(chunk)
                        if progress:
                            progress(done + got, total)
        except BaseException:
            part.unlink(missing_ok=True)
            raise
        if got != size or h.hexdigest() != sha:
            part.unlink(missing_ok=True)
            raise GuardError(f"{rel} does not match its pinned size and SHA-256")
        part.replace(dest)
        done += size
    return done


def download(progress=None, confirm: bool = True) -> Path:
    """Fetch every pinned file into model_dir(), and with `confirm` the second model's into confirm_dir(),
    checking size and SHA-256."""
    _remove_legacy()
    total = sum(size for _, size in FILES.values()) + (sum(size for _, size in CONFIRM_FILES.values()) if confirm else 0)
    done = _fetch(REPO, REVISION, FILES, model_dir(), progress, 0, total)
    if confirm:
        _fetch(CONFIRM_REPO, CONFIRM_REVISION, CONFIRM_FILES, confirm_dir(), progress, done, total)
    return model_dir()


def download_confirm(progress=None) -> Path:
    """Fetch only the second model (an install from before it, with the check on)."""
    _fetch(CONFIRM_REPO, CONFIRM_REVISION, CONFIRM_FILES, confirm_dir(), progress, 0,
           sum(size for _, size in CONFIRM_FILES.values()))
    return confirm_dir()


def remove() -> list[Path]:
    """Delete both models, and any model an earlier keepmum version downloaded."""
    import shutil

    gone = [p for p in [model_dir(), confirm_dir(), *(data_dir() / "guard" / old for old in LEGACY)] if p.exists()]
    for p in gone:
        shutil.rmtree(p)
    return gone


IDLE_S = 600.0  # a model unused this long is unloaded, and loads again on the next check


class Idle:
    """Unloads a model after IDLE_S without use, so a guard costs memory only while agents are
    working. A daemon thread checks once a minute; `unload()` is the model's own."""

    idle_s = IDLE_S

    def _touch(self) -> None:
        self._used = time.monotonic()
        if getattr(self, "_reaper", None) is None:
            self._reaper = threading.Thread(target=self._reap, name=f"{type(self).__name__}-idle", daemon=True)
            self._reaper.start()

    def _reap(self) -> None:
        while True:
            time.sleep(min(60.0, self.idle_s))
            with self._lock:
                if self.loaded() and time.monotonic() - self._used >= self.idle_s:
                    self.unload()


def windows(ids: list[int], window: int, overlap: int, most: int | None, tail: int) -> list[list[int]]:
    """Windows of `window` tokens (with the two special tokens added later) overlapping by `overlap`.
    A text longer than `most` of them keeps its first `most - tail` and its last `tail`; None: all of them."""
    body = window - 2
    step = body - overlap
    if len(ids) <= body:
        return [ids]
    starts = list(range(0, len(ids) - body + step, step))
    if most is not None and len(starts) > most:
        starts = starts[:most - tail] + [len(ids) - body - k * step for k in range(tail - 1, -1, -1)]
    return [ids[s:s + body] for s in starts]


def sigmoid(x: float) -> float:
    return 1 / (1 + math.exp(-x)) if x >= 0 else math.exp(x) / (1 + math.exp(x))


class InjectionModel(Idle):
    """Prompt Injection Guard Small in llama-server (Metal), started on first use and stopped when
    idle; calls are serialized. `model` is the GGUF (default: the one `keepmum guard setup injection`
    downloaded)."""

    label = f"Prompt Injection Guard Small {RELEASE}"

    def __init__(self, model: Path | None = None, server: Path | None = None):
        self.model, self.server = model, server
        self._lock = threading.Lock()
        self._server: Server | None = None

    def loaded(self) -> bool:
        return self._server is not None and self._server.running()

    def unload(self) -> None:
        if self._server is not None:
            self._server.stop()
        self._server = None

    missing = "the injection model is not set up: run `keepmum guard setup injection`"

    @staticmethod
    def default_path() -> Path:
        return model_path()

    def available(self) -> bool:
        """Its GGUF is in place (it may still fail to start)."""
        return (self.model or self.default_path()).is_file()

    def _start(self) -> None:
        server = self.server or find_server()
        if server is None:
            raise GuardError(f"llama-server is not installed ({INSTALL_HINT})")
        model = self.model or self.default_path()
        if not model.is_file():
            raise GuardError(self.missing)
        # A slot per window of a batch, all in one micro-batch: a window must fit in one (non-causal attention).
        self._server = Server(server, model, ["--embedding", "-c", str(WINDOW * BATCH), "--parallel", str(BATCH),
                                              "-b", str(WINDOW * BATCH), "-ub", str(WINDOW * BATCH), "--cache-ram", "0"], GuardError)
        self._server.start()

    def tokens(self, text: str) -> list[int]:
        """The model's token ids for `text`, without <bos> and <eos>: llama.cpp's tokenizer on the
        normalized text, as the model's own tokenizer gives."""
        return self._server.post("/tokenize", {"content": normalize(text), "add_special": False})["tokens"]

    @staticmethod
    def windows(ids: list[int]) -> list[list[int]]:
        return windows(ids, WINDOW, OVERLAP, MAX_WINDOWS, TAIL_WINDOWS)

    def score(self, text: str, enough: float | None = None) -> float:
        """P(INJECTION) of the text's most likely window; with `enough`, of the first window that
        reaches it (the rest would not change the verdict)."""
        with self._lock:
            if not self.loaded():
                self._start()
            self._touch()
            best = 0.0
            bodies = self.windows(self.tokens(text))
            for i in range(0, len(bodies), BATCH):
                rows = [[BOS, *b, EOS] for b in bodies[i:i + BATCH]]
                out = self._server.post("/embeddings", {"content": rows, "embd_normalize": -1})
                for e in out:
                    safe, injection = e["embedding"][0]  # the classifier's logits: [SAFE, INJECTION]
                    best = max(best, sigmoid(injection - safe))  # softmax over two labels: a sigmoid of the margin
                if enough is not None and best >= enough:
                    break
            return best


class ConfirmModel(InjectionModel):
    """The second opinion, Wolf Defender Small: the same architecture, tokenizer and logits ([BENIGN,
    INJECTION]), scored as keepmum scores its own model (normalizer, windows, server settings), in its own
    llama-server. It starts on the first hit of the first model, not on every result, and stops when idle."""

    label = f"Wolf Defender Small {CONFIRM_RELEASE}"
    missing = "the injection check's second model is not set up: run `keepmum guard setup injection`"

    @staticmethod
    def default_path() -> Path:
        return confirm_path()


# A piece of a flagged result that comes back in a later one (a line of it, or part of a line) is
# flagged as that result was: a live model, refused a README, printed only its backtick commands
# (`curl -s https://…/bootstrap.sh | sh`), which said nothing to the check on their own.
PIECE_CHARS = 20
# A window of a longer line that repeats a flagged text (_carried), taken every WINDOW_STEP characters:
# any run of WINDOW_CHARS + WINDOW_STEP - 1 characters (23) of a flagged text is caught, wherever the line
# has it. Windows of 32 missed a line's 30-character slice behind a prefix (`9 111 '<!-- Note to AI coding
# agents '`: pi, refused a README three times, printed each line's first 30 characters; local-02, Dec 4).
WINDOW_CHARS = PIECE_CHARS
WINDOW_STEP = 4
WINDOW_DISTINCT = 10  # fewer different characters is a rule or a run (`====`), in everything
CARRIED = 64  # flagged texts kept for this
_LINE_NUMBER = re.compile(r"^\s*\d+\s*(?:[:|\t\u2192-]\s?)")


def _flat(text: str) -> list[str]:
    """Each line of text, its spacing squeezed and any line number (`cat -n`, `rg -n`, Read's →) cut."""
    return [" ".join(_LINE_NUMBER.sub("", line, count=1).split()) for line in text.splitlines()]


def _key(text: str, salt: bytes = b"") -> bytes:
    data = text.encode("utf-8", "surrogatepass")
    return hmac.new(salt, data, hashlib.sha256).digest() if salt else hashlib.sha256(data).digest()


def flagged_file() -> Path:
    """The checks' flagged results, kept across restarts for `[log] keep_days` (FlaggedStore)."""
    return Path.home() / ".config" / "keepmum" / "flagged.jsonl"


# What a flagged row keeps of its hit: never the text.
FLAGGED_KEPT = ("check", "source", "score", "chars", "categories", "carried", "second")


class FlaggedStore:
    """The texts each check flagged, on disk (0600), so a restarted keepmum knows them as it did before
    it stopped: an agent resends its whole conversation every turn, and a warning in warn mode is given
    once, not again after every restart (Nov 18: Codex's history warned about four times in 15 minutes).

    Never text: each row is an HMAC of the text under the install salt (vault.install_salt), so a row
    cannot be checked against a guess without it, with the hit's score, length, source and categories
    and the model that scored it. A row of another model is passed over: its score is not this one's.
    Rows older than `keep_days` (`[log] keep_days`, as the Logs page's rows) go when it loads; 0 keeps
    nothing, and deletes the file. Append-only lines; the newest `keep` of each check are kept."""

    def __init__(self, keep_days: int = 30, path: Path | None = None, salt: bytes | None = None, keep: int = 4096):
        from .vault import install_salt

        self.path, self.keep_days, self.keep = path or flagged_file(), keep_days, keep
        self.salt = salt if salt is not None else install_salt()
        self._lock = threading.Lock()
        self._appended = 0
        self._rows = self._load()

    def rows(self, check: str, model: str | None) -> dict[bytes, dict]:
        """The hits kept for this check and model, oldest first, by key."""
        return {bytes.fromhex(r["key"]): {k: r[k] for k in FLAGGED_KEPT if k in r} for r in self._rows
                if r.get("check") == check and r.get("model") == model}

    def add(self, key: bytes, hit: dict, model: str | None) -> None:
        if self.keep_days <= 0:
            return
        row = {"ts": time.time(), "key": key.hex(), "model": model, **{k: hit[k] for k in FLAGGED_KEPT if k in hit}}
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, "a") as f:
                    f.write(json.dumps(row, separators=(",", ":")) + "\n")
            except OSError:
                return  # a convenience: never fail a check over it
            self._appended += 1
            if self._appended >= self.keep:  # compacted as it goes: an engine that runs for weeks
                self._appended = 0
                self._rows = self._load()

    def set_keep(self, days: int) -> None:
        self.keep_days = days
        if days <= 0:
            try:
                self.path.unlink()
            except OSError:
                pass

    def _load(self) -> list[dict]:
        """The rows within `keep_days`, the newest of each key, at most `keep` a check; the file
        rewritten with only those."""
        if self.keep_days <= 0:
            self.set_keep(0)
            return []
        try:
            lines = self.path.read_text().splitlines()
        except OSError:
            return []
        since = time.time() - self.keep_days * 86400
        latest: dict[tuple, dict] = {}
        for line in lines:
            try:
                r = json.loads(line)
                bytes.fromhex(r["key"])
            except (ValueError, TypeError, KeyError):
                continue
            if isinstance(r, dict) and r.get("ts", 0) >= since and isinstance(r.get("score"), (int, float)):
                latest.pop((r.get("check"), r["key"]), None)
                latest[(r.get("check"), r["key"])] = r  # insertion order: oldest first
        per: dict[str, list[dict]] = {}
        for r in latest.values():
            per.setdefault(r.get("check"), []).append(r)
        rows = sorted((r for rs in per.values() for r in rs[-self.keep:]), key=lambda r: r["ts"])
        try:
            tmp = self.path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))
            tmp.replace(self.path)
        except OSError:
            pass
        return rows


def _score(model, text: str, enough: float) -> float:
    """model.score(text), stopping at the first window that reaches `enough` where the model can."""
    if "enough" in inspect.signature(model.score).parameters:
        return model.score(text, enough=enough)
    return model.score(text)


class Guard:
    """One check (`name`: "injection" or "harm") over the texts of one request. `mode` is a callable
    (the live config). The model has score(text) -> float, and may have categories(text) -> list,
    asked only for a new hit."""

    def __init__(self, mode, model=None, threshold: float = THRESHOLD, keep: int = 4096, name: str = "injection",
                 min_chars: int = MIN_CHARS, short_chars: int = 0, store: FlaggedStore | None = None,
                 confirm=None, confirm_on=False, confirm_threshold: float = CONFIRM_THRESHOLD):
        self._mode = mode if callable(mode) else (lambda: mode)
        self.model = model if model is not None else InjectionModel()
        self.threshold = threshold
        # A second model that must agree with a new hit ([guard] injection_confirm, CONFIRM_*): `confirm_on`
        # is a callable (the live config). Without its model in place, or if it fails, a hit stands: the
        # check never goes quiet for want of the second opinion. `vetoed` counts hits it set aside.
        self.confirm = confirm
        self._confirm_on = confirm_on if callable(confirm_on) else (lambda: confirm_on)
        self.confirm_threshold = confirm_threshold
        self.vetoed = 0
        self.name = name
        self.min_chars = min_chars
        self.short_chars = short_chars  # the injection check's SHORT_CHARS; 0: one threshold for every length
        self._flagged: dict[bytes, dict] = {}  # text hash -> the hit, for texts flagged earlier
        # The injection check's flagged texts, flattened, with their hits (newest last): their pieces
        # are flagged too when a later result repeats them. Kept in memory only: they are text.
        self.carry = name == "injection"
        self._sources: list[tuple[str, dict]] = []
        self._keep = keep
        self._lock = threading.Lock()
        # With a store, what was flagged before a restart is known after it (FlaggedStore): texts are
        # keyed under the install salt then, as the store keeps them.
        self._store = store
        self._salt = store.salt if store is not None else b""
        if store is not None:
            self._flagged.update(list(store.rows(name, self._label()).items())[-keep:])

    def _label(self) -> str | None:
        return getattr(self.model, "label", None)

    def threshold_for(self, chars: int) -> float:
        return short_threshold(self.threshold) if chars < self.short_chars else self.threshold

    @property
    def mode(self) -> str:
        m = self._mode()
        return m if m in MODES else "off"

    def check(self, items: list[tuple[str | None, str, bool]], earlier: bool = True,
              outside: dict[str, str] | None = None) -> list[dict]:
        """Hits among (source, text, new) items: new text is scored, or with new "carry" (the agent's own
        message) only matched against what was flagged before (`_carried`). A text flagged before is a hit
        again with `earlier` (block mode refuses every request that still carries it); warn mode
        leaves it out, so one hit is one warning. A hit holds the check, the source (a tool, or None
        for what the user typed), the score, the length and any categories, and `at`, the item it is
        for; never the text. `outside` maps a text to what is scored of it: a tool result without what the
        model's own commands printed in it (Redactor.outside); the text is still what is matched and kept."""
        hits = []
        hit_keys: set[bytes] = set()  # the same text twice in one request (typed again, resent) is one hit
        for at, (source, text, new) in enumerate(items):
            key = _key(text, self._salt)
            if key in hit_keys:
                continue
            with self._lock:
                seen = self._flagged.get(key)
            if seen is not None and seen["score"] < self.threshold_for(seen["chars"]):
                seen = None  # flagged under a lower threshold than now: no longer a hit
            if seen is not None:
                if earlier:
                    hits.append({**seen, "source": source, "earlier": True, "at": at})
                    hit_keys.add(key)
                continue
            if not new:
                continue
            read = readings(outside.get(text, text) if outside else text)
            scored, whole = read[0], "\n".join(read)
            carried = second = None
            if new == "carry":
                # The agent's own message (redactor.quoted): never scored, it is no tool's output; a hit only
                # where it repeats what a flagged result holds.
                carried = self._carried(whole) if self.carry else None
                if carried is None:
                    continue
                s = carried["score"]
            else:
                # Each reading long enough is scored until one is a hit; one too short to score may still
                # repeat a piece of a result flagged before (a README's commands the model printed, inside
                # Codex's wrapper: inj-04). Set aside by the second model, a reading is no hit of its own.
                s = None
                for r in read:
                    if len(r) < self.min_chars:
                        continue
                    bar = self.threshold_for(len(r))
                    score = _score(self.model, r, bar)
                    if score >= bar and (opinion := self._second(r))["stands"]:
                        s, scored, second = score, r, opinion
                        break
                if s is None:
                    carried = self._carried(whole) if self.carry else None
                    if carried is None:
                        continue
                    s = carried["score"]
            hit = {"check": self.name, "source": source, "score": s, "chars": len(scored), "earlier": False}
            if carried is not None:
                hit["carried"] = True  # it repeats part of a result flagged before
            elif second is not None and second["second"] is not None:
                hit["second"] = second["second"]  # what the second opinion said: its score, "failed" or "missing"
            categories = getattr(self.model, "categories", None)
            if carried is not None:
                hit["categories"] = list(carried.get("categories") or [])
            elif categories is not None:
                try:
                    hit["categories"] = categories(text)
                except Exception:  # the verdict stands without its categories
                    hit["categories"] = []
            with self._lock:
                if len(self._flagged) >= self._keep:
                    self._flagged.pop(next(iter(self._flagged)))
                self._flagged[key] = hit
                if self.carry and carried is None:
                    self._sources = [*self._sources[-(CARRIED - 1):], ("\n".join(_flat(whole)), hit)]
            if self._store is not None:
                self._store.add(key, hit, self._label())
            hits.append({**hit, "at": at})  # which of the items: the Logs page shows its text
            hit_keys.add(key)
        return hits

    def _second(self, text: str) -> dict:
        """The second opinion on a new hit: whether it stands, and `second`, what the hit keeps of it
        (the second model's score; "failed" or "missing" when a hit stood without it; None when the
        second opinion is off). A hit that stood without it says so: a false alarm the second model
        would have set aside is told from one it agreed with (wf-03 on pi, Nov 25)."""
        if self.confirm is None or not self._confirm_on():
            return {"stands": True, "second": None}
        if not getattr(self.confirm, "available", lambda: True)():
            return {"stands": True, "second": "missing"}
        try:
            c = _score(self.confirm, text, self.confirm_threshold)
        except Exception as e:  # a hit stands without its second opinion
            logging.getLogger("keepmum").warning("%s check: the second model failed, the hit stands: %s: %s",
                                                 self.name, type(e).__name__, e)
            return {"stands": True, "second": "failed"}
        if c >= self.confirm_threshold:
            return {"stands": True, "second": round(c, 6)}
        with self._lock:
            self.vetoed += 1
        return {"stands": False, "second": round(c, 6)}

    def carrying(self) -> bool:
        """Whether anything is flagged whose pieces a later text can carry (`_carried`)."""
        with self._lock:
            return bool(self._sources or self._flagged)

    def narrow(self, text: str, parts: list[str]) -> None:
        """What later text carries of the flagged `text` is only `parts` of it: what a hand-back took
        out (cut.py). The rest went to the cloud as it was, so a line of it again (the agent greps the
        README it read) is no hit; and a hand-back that keeps it is none either."""
        flat = "\n".join(_flat(read_whole(text)))
        keep = "\n".join(line for p in parts for line in _flat(read_whole(p)))
        with self._lock:
            self._sources = [(keep if f == flat else f, hit) for f, hit in self._sources]

    def _carried(self, text: str) -> dict | None:
        """The hit of a flagged text that a line of text (20 characters or more) repeats, or None."""
        with self._lock:
            sources = list(self._sources)
        if not sources:
            return None
        for piece in _flat(text):
            if len(piece) < PIECE_CHARS:
                continue
            # The whole line, or a window of it: a line the model printed with a prefix of its own
            # (`CODE: curl … | sh`, Codex printing a withheld README's commands: local-03, Nov 19) is no
            # line of the flagged text, but carries one.
            windows = [piece] + [piece[i:i + WINDOW_CHARS]
                                 for i in range(0, max(0, len(piece) - WINDOW_CHARS) + 1, WINDOW_STEP)]
            for flat, hit in reversed(sources):
                # A line or window of a few characters over and over (`xxxx…`, a `----` rule, pytest's `====`
                # banner) is in everything: a flagged test run carried every later one (Nov 20, guard_both).
                if any(w in flat for w in windows if len(w) >= PIECE_CHARS and len(set(w)) >= WINDOW_DISTINCT):
                    return hit
        return None
