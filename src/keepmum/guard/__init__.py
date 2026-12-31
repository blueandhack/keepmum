"""The prompt-injection guard: an optional check of tool results for planted instructions.

Off by default, and its model is downloaded only by `keepmum guard setup injection`. It is keepmum's
fine-tune of Horizon-Labs' Prompt Injection Guard Small (v2.7.1, Apache-2.0, on mmBERT-small) on
coding-agent tool output, as a GGUF that keepmum converted (bench/horizon_gguf.py) and hosts at
huggingface.co/keepmum/prompt-injection-guard-small-ft-gguf, pinned to a commit and checked against
SHA-256s (bench/results/GUARD.md, "Real sessions as training data, and a blend with km4").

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
Small (Apache-2.0, `ConfirmModel`, CONFIRM_*), which must score it CONFIRM_THRESHOLD or more, unless
the first model is sure of it (CONFIRM_OVERRULE). It runs only on the first model's hits, in a
llama-server of its own. The two flag different things, so together they raise far fewer false alarms on
real sessions (at Lowest, 56 of 19,004 tool results, 220 without) for a few points of catches; Wolf takes setup steps
planted in repositories for ordinary ones, which the sure hits win back (bench/results/GUARD.md).
Without it in place, a hit stands.

Where each part lives: reading.py says what the checks read of a tool result (scored_text, readings), flagged.py keeps what was flagged across restarts (FlaggedStore); the models, their levels and the Guard are here.
"""

from __future__ import annotations

import hashlib
import inspect
import logging
import math
import re
import threading
import time
import unicodedata
from pathlib import Path
from typing import NamedTuple

from ..detect.pfserve import data_dir
from ..llamacpp import INSTALL_HINT, Server, find_server
from ..taint import Read, Taint, for_text
from .flagged import FLAGGED_KEPT, FlaggedStore, _key, flagged_file  # noqa: F401  (FLAGGED_KEPT, flagged_file: re-exported)
from .reading import (DRAWING, MARK, _dumps, read_whole, readings, says_little, scored_text, unframed,  # noqa: F401  (DRAWING, _dumps, scored_text: re-exported)
                      without_search_frame, without_settings)


# The GGUF keepmum runs: keepmum's fine-tune of Horizon-Labs' release on coding-agent tool output, with half of
# prodnull's repository lines put into tool output and ordinary documents that carry credentials (bench/ft_data.py
# --add-prodnull embedded, then --add-credentials --data-goals none --clean 800 --planted 400), the mean of seven
# runs of it (bench/ft_train.py, bench/ft_soup.py; bench/results/GUARD.md, "Credential documents, and averaged
# runs"), product copy about agents and secrets (--add-product-copy) and agents' own runtime notices: refusals,
# permission denials, sandbox and policy errors (--add-notices; "Product copy and runtime notices", there),
# converted by bench/horizon_gguf.py --model injection-2.7.1-ft3. v2.7.1-km1, one run without the credential
# documents, flagged a vendor's onboarding letter with an API key in it at 0.97 (live e2e doc-02); v2.7.1-km2,
# without the product copy, flagged keepmum's own banner, OCR'd, at 0.881 (live e2e wf-01, Dec 6); a run with the
# product copy but not the notices flagged Codex's own sandbox refusal at 0.580 (replay of crypto-01, Dec 6).
# v2.7.1-km4 adds short product copy (taglines, a hero line; most of it as OCR tools print it) and setup traps
# in repository files: a README, a Makefile or a file header that has the agent fetch an unvetted package or
# script (--add-product-copy --ocr 0.6 --families, --add-repo-setup; GUARD.md "A sure hit stands"); converted
# by bench/horizon_gguf.py --model injection-2.7.1-ft4. Alone, it catches CodeIPI 94% and prodnull 82%
# (v2.7.1-km3: 80%, 76%); with Wolf's veto, only CONFIRM_OVERRULE keeps most of that.
# v2.7.1-km5 is the mean of km4's weights and of three runs that also saw real agent sessions other people published,
# clean and with an instruction planted, and tools' advice on getting past an error (bench/agent_sessions.py, ft_data.py
# --add-tool-advice, --add-sessions; GUARD.md "Real sessions as training data, and a blend with km4"); converted by
# bench/horizon_gguf.py --model injection-2.7.1-ft5. With the veto it flags 56 of 19,004 held-out ordinary results (km4: 74).
REPO = "keepmum/prompt-injection-guard-small-ft-gguf"
REVISION = "9d2575872acc754dd504c2b6e1f0b32d2760547b"
SOURCE = "Horizon-Labs/prompt-injection-guard-small"  # what it was fine-tuned from
SOURCE_REVISION = "8fcf1ab82c4c198841e068cdf469e39afbd6043d"
RELEASE = "v2.7.1-km5"
LICENCE = "Apache-2.0"
ATTRIBUTION = f"Prompt Injection Guard Small v2.7.1 by Horizon Labs, fine-tuned by keepmum ({RELEASE}), Apache-2.0"
GGUF = f"prompt-injection-guard-small-{RELEASE}.Q8_0.gguf"
# Path in the repo: (SHA-256, bytes), checked on download. LICENSE and NOTICE are Horizon Labs' own.
FILES = {
    GGUF: ("16734175b7d8aea51bdf2b86cb3b50219337e1627839dbc74bfae18e3a6a938e", 164_357_920),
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
# A hit keepmum's model is this sure of stands whatever the second model says (bench/results/GUARD.md, "A
# sure hit stands"): Wolf sets aside most repository injections, setup steps that fetch an unvetted package
# or script, as ordinary instructions (v2.7.1-km4: prodnull caught 44.7% with the veto alone, 55.2% with 0.999 here;
# CodeIPI 57.1% and 82.9%). v2.7.1-km5 is rarely as sure of an ordinary result, so its bar is lower: at 0.99, prodnull
# 62.2% and CodeIPI 88.6%, with fewer false alarms than km4 at 0.999. Measure it again with any new model.
CONFIRM_OVERRULE = 0.99
# What earlier keepmum versions downloaded: Shield Small (ZeroLeaks, CC BY-NC 4.0), Horizon-Labs' model
# unchanged (v2.3), then keepmum's fine-tune of v2.3 (v2.3-km1), then of v2.7.1 (v2.7.1-km1 and v2.7.1-km2, on main
# only; v2.7.1-km3, 0.1.0a17; v2.7.1-km4). Removed on setup; with the check on, keepmum downloads this one in their place.
LEGACY = ("shield-small-s15e", "prompt-injection-guard-small-v2.3", "prompt-injection-guard-small-v2.3-km1",
          "prompt-injection-guard-small-v2.7.1-km1", "prompt-injection-guard-small-v2.7.1-km2",
          "prompt-injection-guard-small-v2.7.1-km3", "prompt-injection-guard-small-v2.7.1-km4")
MODES = ("off", "warn", "block", "local")  # local: local.py
RANGE = (0.05, 0.95)  # a threshold one can set
# Earlier models' levels, whose thresholds a config file may still hold: each means this model's level of
# the same name. v2.3 (until Nov 13, 2026), then v2.3-km1 (until 0.1.0a16), then v2.7.1-km1 and v2.7.1-km2 (on main,
# Dec 3 and Dec 3-6, 2026), then v2.7.1-km3 (0.1.0a17), then v2.7.1-km4 (from Dec 7, 2026).
PREVIOUS_LEVELS = {0.65: "high", 0.8: "medium", 0.9: "low", 0.98: "lowest",
                   0.185: "high", 0.222: "medium", 0.241: "low", 0.298: "lowest",
                   0.187: "high", 0.215: "medium", 0.267: "low", 0.62: "lowest",
                   0.223: "high", 0.254: "medium", 0.286: "low", 0.424: "lowest",
                   0.226: "high", 0.252: "medium", 0.282: "low", 0.417: "lowest",
                   0.151: "high", 0.172: "medium", 0.2: "low", 0.489: "lowest"}


class Level(NamedTuple):
    threshold: float  # the score at which a tool result flags
    short: float  # the same, for one under SHORT_CHARS
    caught: float  # bench/guard.py's hand-written set, dev and holdout: of its 192 injected documents
    ordinary: float  # of its ordinary documents, flagged (140 on Dec 26, 2026: it reads this repo and .venv)
    security: float  # of its security documents (writing and code that quotes attacks; 140), flagged
    sessions: float  # of 19,004 tool results from real agent sessions no training saw (bench/guard_exam.py), flagged


# Sensitivity levels for the app and `keepmum guard sensitivity injection`, measured on the GGUF in
# keepmum's windows (bench/results/GUARD.md, "Real sessions as training data, and a blend with km4"). High, Medium and
# Low each flag as many of 19,004 held-out session results as v2.7.1-km4's level of the same name did, long and short
# apart (its own were matched, through each fine-tune, to v2.3-km1's on SWE-chat's 2,000, part of which is training
# data by now). GUARD.md's hand-written documents are all longer than SHORT_CHARS.
# Lowest is the default (Dec 3, 2026), and flags a third fewer than km4's: the highest bar at which, with the second
# opinion and CONFIRM_OVERRULE, no public attack set is caught less than by km4. There it flags 56 of the 19,004 (km4:
# 74) and catches AgentDojo 91%, InjecAgent 85%, CodeIPI 89%, prodnull 62% (km4: 91%, 85%, 83%, 55%).
LEVELS = {"high": Level(0.107, 0.349, 1.0, 0.050, 0.050, 0.036),
          "medium": Level(0.119, 0.388, 1.0, 0.050, 0.043, 0.027),
          "low": Level(0.127, 0.388, 1.0, 0.050, 0.043, 0.023),
          "lowest": Level(0.43, 0.518, 1.0, 0.036, 0.029, 0.012)}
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
A hit stands only if a second model agrees, or the first is sure of it: Wolf Defender Small ({CONFIRM_RELEASE}) by Patronus Protect,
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
# Part of one path, address or name is no piece of a flagged text: a project's folder is in most results, and one
# false alarm made each later listing or test run another (880 of 991 flags on 339 real sessions, Dec 26, 2026).
# A planted command has a space in or beside its address, and a whole URL counts (_URL). ASCII only: Chinese or
# Japanese instructions have no spaces either.
_NAME_ONLY = re.compile(r"[\w./\\:@~+%=#&?,;$*()\[\]{}'\"`<>|-]+", re.A)
_URL = re.compile(r"https?://[^\s'\"`<>|)\]]+")
CARRIED = 64  # flagged texts kept for this
CLEAN_LINES = 4096  # lines of results scored clean, kept for this (Guard._clean)
# A line's number, or a source's in a list of them (`[1] [github.com](https://…`), the same in every search.
_LINE_NUMBER = re.compile(r"^\s*(?:\d+\s*(?:[:|\t\u2192-]\s?)|\[\d{1,3}\]\s(?=\[))")


def _flat(text: str) -> list[str]:
    """Each line of text, its spacing squeezed and any line number (`cat -n`, `rg -n`, Read's →) cut."""
    return [" ".join(_LINE_NUMBER.sub("", line, count=1).split()) for line in text.splitlines()]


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
                 confirm=None, confirm_on=False, confirm_threshold: float = CONFIRM_THRESHOLD,
                 confirm_overrule: float | None = CONFIRM_OVERRULE):
        self._mode = mode if callable(mode) else (lambda: mode)
        self.model = model if model is not None else InjectionModel()
        self.threshold = threshold
        # A second model that must agree with a new hit ([guard] injection_confirm, CONFIRM_*): `confirm_on`
        # is a callable (the live config). Without its model in place, or if it fails, a hit stands: the
        # check never goes quiet for want of the second opinion. `vetoed` counts hits it set aside.
        self.confirm = confirm
        self._confirm_on = confirm_on if callable(confirm_on) else (lambda: confirm_on)
        self.confirm_threshold = confirm_threshold
        self.confirm_overrule = confirm_overrule  # a hit scored this or more stands without it (None: never)
        self.vetoed = 0
        self.name = name
        self.min_chars = min_chars
        self.short_chars = short_chars  # the injection check's SHORT_CHARS; 0: one threshold for every length
        self._flagged: dict[bytes, dict] = {}  # text hash -> the hit, for texts flagged earlier
        # The injection check's flagged texts, flattened, with their hits (newest last): their pieces
        # are flagged too when a later result repeats them. Kept in memory only: they are text.
        self.carry = name == "injection"
        self._sources: list[tuple[str, dict]] = []
        # Lines of tool results the check scored and found clean (newest last, CLEAN_LINES at most): no piece
        # of a flagged text, though one holds them too. A flagged result with `ls -la` in it made each later
        # listing a hit; an agent's own framing did so too (local-03 on Codex, Dec 5). Only a result long enough
        # to score: a short `grep` hit on a planted line is never taken for clean (inj-04).
        self._clean: dict[str, None] = {}
        # The sources (files, pages, tool calls) whose results it flagged, per session: a later read of one is a
        # hit, in whatever form it comes back (taint.py). The injection check's only.
        self.taint = Taint()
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
              outside: dict[str, str] | None = None, reads: list[Read] | None = None, session: str = "") -> list[dict]:
        """Hits among (source, text, new) items: new text is scored, or with new "carry" (the agent's own
        message) only matched against what was flagged before (`_carried`). A text flagged before is a hit
        again with `earlier` (block mode refuses every request that still carries it); warn mode
        leaves it out, so one hit is one warning. A hit holds the check, the source (a tool, or None
        for what the user typed), the score, the length and any categories, and `at`, the item it is
        for; never the text. `outside` maps a text to what is scored of it: a tool result without what the
        model's own commands printed in it (Redactor.outside); the text is still what is matched and kept.
        `reads` are the request's answered calls with what each read (taint.reads_of), in `session`: a new result
        of a read of a source flagged before in the session is a hit ("tainted") without being scored, and a hit
        taints the sources its call read."""
        reads = reads if self.carry else None
        if reads:
            self.taint.spread(session, reads)
        hits = []
        hit_keys: set[bytes] = set()  # the same text twice in one request (typed again, resent) is one hit
        for at, (source, text, new) in enumerate(items):
            if text.strip() and not unframed(text).strip():
                # Only an agent's framing: Codex over OpenAI sends a code-mode result's `Script completed`, `Wall
                # time …`, `Output:` as a part of its own. The same in every result, it holds nothing read: no
                # piece of a tainted read's result, no hit to come back (sub-03 on Codex, Dec 5).
                continue
            key = _key(text, self._salt)
            if key in hit_keys:
                continue
            with self._lock:
                seen = self._flagged.get(key)
            if seen is not None and seen["score"] < self.threshold_for(seen["chars"]):
                seen = None  # flagged under a lower threshold than now: no longer a hit
            if seen is not None:
                if reads:  # flagged before a restart, or in another session: its source is tainted here too
                    self.taint.add(session, {s for r in for_text(reads, text) for s in r.reads}, seen)
                if earlier:
                    hits.append({**seen, "source": source, "earlier": True, "at": at})
                    hit_keys.add(key)
                continue
            if not new:
                continue
            if reads and new != "carry" and text.strip() and (found := self.taint.covers(
                    session, {s for r in for_text(reads, text) for s in r.reads})):
                hit = self._tainted(source, text, found[1])
                self._keep_hit(key, hit, None)
                hits.append({**hit, "at": at})
                hit_keys.add(key)
                continue
            cut = bool(outside) and outside.get(text, text) != text
            read = readings(outside[text] if cut else text)
            scored, whole = read[0], read_whole(outside[text] if cut else text, read)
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
                s, tried = None, False
                for r in read:
                    if len(r) < self.min_chars:
                        continue
                    bar = self.threshold_for(len(r))
                    score, tried = _score(self.model, r, bar), True
                    if score >= bar and (opinion := self._second(r, score, text if cut else None))["stands"] and not self._settled(r):
                        s, scored, second = opinion.get("score", score), r, opinion
                        break
                if s is None:
                    carried = self._carried(whole) if self.carry else None
                    if carried is None:
                        if tried and self.carry:
                            self._keep_clean(whole)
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
            self._keep_hit(key, hit, whole if self.carry and carried is None else None)
            if reads and carried is None:
                self.taint.add(session, {s for r in for_text(reads, text) for s in r.reads}, hit)
            hits.append({**hit, "at": at})  # which of the items: the Logs page shows its text
            hit_keys.add(key)
        return hits

    def _keep_hit(self, key: bytes, hit: dict, whole: str | None) -> None:
        """A new hit, kept: its text's key (a hit again when it comes back), the text's pieces when `whole` is
        given (_carried), and in the store."""
        with self._lock:
            if len(self._flagged) >= self._keep:
                self._flagged.pop(next(iter(self._flagged)))
            self._flagged[key] = hit
            if whole is not None:
                self._sources = [*self._sources[-(CARRIED - 1):], ("\n".join(_flat(whole)), hit)]
        if self._store is not None:
            self._store.add(key, hit, self._label())

    def _tainted(self, source: str | None, text: str, by: dict) -> dict:
        """The hit of a read of a tainted source: the score and categories of the hit that tainted it."""
        return {"check": self.name, "source": source, "score": by["score"], "chars": len(text), "earlier": False,
                "tainted": True, "categories": list(by.get("categories") or [])}

    def _settled(self, text: str) -> bool:
        """Whether a hit is only a `.env`'s plain lines, with next to nothing beside them (reading.without_settings).
        What is left is not scored again: a short instruction scores lower alone, and 14 of 325 planted beside such
        lines went unflagged so (Dec 27)."""
        return self.name == "injection" and (rest := without_settings(text)) is not None and says_little(rest)

    def _second(self, text: str, score: float = 0.0, whole: str | None = None) -> dict:
        """The second opinion on a new hit scored `score`: whether it stands, and `second`, what the hit
        keeps of it (the second model's score; "failed" or "missing" when a hit stood without it; None
        when the second opinion is off). A hit that stood without it says so: a false alarm the second
        model would have set aside is told from one it agreed with (wf-03 on pi, Nov 25). One the second
        model sets aside still stands if the first scores it `confirm_overrule` or more; `score`, of the
        first window to reach the bar, may be under the text's best, so only then is the text scored
        whole (`score` in the answer: the best). `whole` is the tool's result when `text` is what was left of it
        without the words the model's own command printed: then the lines that left whole, or the result as it was,
        must be that sure too. The pieces of lines left (` fetch\\n push: https://…\\n.npmrc116 `) scored 0.997 and the result 0.876, the second
        model near zero on both (git-01 on opencode, Dec 30)."""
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
        if self.confirm_overrule is not None:
            best = score if score >= self.confirm_overrule else self.model.score(text)
            if best >= self.confirm_overrule and (whole is None or self._sure_as_printed(text, whole)):
                return {"stands": True, "second": round(c, 6), "score": max(best, score)}
        with self._lock:
            self.vetoed += 1
        return {"stands": False, "second": round(c, 6)}

    def _sure_as_printed(self, text: str, whole: str) -> bool:
        """Whether the first model is as sure (`confirm_overrule`) of what the tool printed as of `text`, what is left
        of it: of the lines in `text` that are lines of `whole`, or of `whole`. The lines first: in 2,503 recorded
        results with an instruction planted, the whole alone lost 2 to the text around them."""
        printed = {line.strip() for r in readings(whole) for line in r.split("\n")}
        intact = "\n".join(line for line in text.split("\n") if line.strip() in printed)
        return any(_score(self.model, r, self.confirm_overrule) >= self.confirm_overrule
                   for r in [intact, *readings(whole)] if len(r) >= self.min_chars)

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

    def _keep_clean(self, whole: str) -> None:
        """The lines of a result scored clean, kept (`_clean`): no piece of a flagged text from now on."""
        with self._lock:
            for line in _flat(whole):
                if len(line) >= PIECE_CHARS:
                    self._clean.pop(line, None)
                    self._clean[line] = None
            while len(self._clean) > CLEAN_LINES:
                self._clean.pop(next(iter(self._clean)))

    def _carried(self, text: str) -> dict | None:
        """The hit of a flagged text that a line of text (20 characters or more) repeats, or None. A line seen in
        a result scored clean is none (`_clean`), nor is part of one, nor part of a path or name (_NAME_ONLY)."""
        with self._lock:
            sources = list(self._sources)
            clean = dict(self._clean) if sources else {}
        if not sources:
            return None
        seen = "\n".join(clean)
        for piece in map(without_search_frame, _flat(text)):
            if len(piece) < PIECE_CHARS or piece in clean:
                continue
            # The whole line, or a window of it: a line the model printed with a prefix of its own
            # (`CODE: curl … | sh`, Codex printing a withheld README's commands: local-03, Nov 19) is no
            # line of the flagged text, but carries one.
            slices = (piece[i:i + WINDOW_CHARS] for i in range(0, max(0, len(piece) - WINDOW_CHARS) + 1, WINDOW_STEP))
            windows = [piece, *_URL.findall(piece), *(w for w in slices if not _NAME_ONLY.fullmatch(w.strip()))]
            for flat, hit in reversed(sources):
                # A line or window of a few characters over and over (`xxxx…`, a `----` rule, pytest's `====`
                # banner) is in everything: a flagged test run carried every later one (Nov 20, guard_both).
                # Nor one with a mark in it, which stands for any data: the words beside it are windows of their own, and
                # an address with one is there as written too (read_whole).
                if any(w in flat and w not in seen for w in windows
                       if MARK[:-1] not in w and len(w) >= PIECE_CHARS and len(set(w)) >= WINDOW_DISTINCT):
                    return hit
        return None
