"""L2: OpenAI Privacy Filter through pf-serve, privacy-filter.cpp (ggml) in a process of its own.

pf-serve runs on Metal on a Mac and on the CPU on Linux, so keepmum needs no Python ML
packages. Protocol (little-endian), after one JSON hello line on stdout:

    request: u32 n, then n times: u32 len, len bytes of UTF-8
    reply:   u32 0, then per text: u32 count, count times: i32 start, i32 end (byte offsets),
             f32 score, u8 len, the label; or u32 1, u32 len, an error message

pf-serve is keepmum's own, begun from magpie's (MIT, native/pf-serve/LICENSE-magpie). Build it with
native/pf-serve/build.sh; `keepmum setup` downloads the model.
"""

from __future__ import annotations

import hashlib
import json
import os
import selectors
import struct
import subprocess
import threading
import time
from pathlib import Path

from . import Span

SOURCE = "pf-serve"

# The q8 GGUF of OpenAI Privacy Filter (Apache-2.0) that LocalAI publishes, at a fixed revision.
MODEL_REPO = "LocalAI-io/privacy-filter-GGUF"
MODEL_REVISION = "935d86882f4b5dc6e0eef05aae48ae5ba0a82a7a"
MODEL_FILE = "privacy-filter-q8.gguf"
MODEL_URL = f"https://huggingface.co/{MODEL_REPO}/resolve/{MODEL_REVISION}/{MODEL_FILE}"
MODEL_SIZE = 1_637_572_192
MODEL_SHA256 = "80efc1803eda7c095a79741d2008c07e2e0a57b01bac8825fbeb448fd097998c"

LABEL_TYPES = {
    "account_number": "ACCOUNT",
    "private_address": "ADDRESS",
    "private_date": "DATE",
    "private_email": "EMAIL",
    "private_person": "PERSON",
    "private_phone": "PHONE",
    "private_url": "URL",
    "secret": "SECRET",
}

START_TIMEOUT = 120.0  # the first start after a build compiles Metal kernels
# Unloaded after this long without a request, as the checks' models are (guard.IDLE_S): it holds
# about 0.2 GB of its own while loaded, up to 0.3 GB after a long text (the weights are pages of
# its file, in macOS's cache: native/pf-serve/patches/weights-shared-gpu.patch; a long text's
# working memory grows with its length up to the 16K-token window: window-16k.patch), and starts
# again in about 0.25 s on an M5 Pro.
IDLE_S = 600.0


def request_timeout(nbytes: int, device: str = "") -> float:
    """On a CPU four times as long: two cores read about 4 KB a second (Docker on an M5 Pro, Dec 29), an older server's fewer."""
    return (30.0 + nbytes / 4096) * (4 if device == "cpu" else 1)


def allowed_cpus() -> int | None:
    """How many CPUs this process may use when that is fewer than the machine has: a container's limit, or an
    affinity; else None. pf-serve counts the machine's, and with a thread for each of 16 on 2 it took three
    times as long as with 2 (Dec 29)."""
    if not hasattr(os, "sched_getaffinity"):  # Linux only
        return None
    n = len(os.sched_getaffinity(0))
    try:
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()
        n = min(n, max(1, round(int(quota) / int(period))))
    except (OSError, ValueError, ZeroDivisionError):  # no limit: "max 100000", or no cgroup v2
        pass
    return n if n < (os.cpu_count() or 1) else None


class PfServeError(RuntimeError):
    pass


def data_dir() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "keepmum"


def find_binary() -> Path | None:
    """$KEEPMUM_PF_SERVE, else where build.sh installs it."""
    for p in (os.environ.get("KEEPMUM_PF_SERVE"), data_dir() / "bin" / "pf-serve"):
        if p and os.access(p, os.X_OK):
            return Path(p)
    return None


def model_candidates() -> list[Path]:
    hub = Path(os.environ.get("HF_HUB_CACHE") or Path(os.environ.get("HF_HOME") or Path.home() / ".cache" / "huggingface") / "hub")
    return [data_dir() / "models" / f"privacy-filter-q8-{MODEL_SHA256[:12]}.gguf",
            hub / f"models--{MODEL_REPO.replace('/', '--')}" / "snapshots" / MODEL_REVISION / MODEL_FILE]


def find_model() -> Path | None:
    """$KEEPMUM_PF_MODEL, else the pinned file where `keepmum setup` or the Hugging Face CLI put it."""
    if env := os.environ.get("KEEPMUM_PF_MODEL"):
        return Path(env) if Path(env).is_file() else None
    for p in model_candidates():
        if p.is_file() and p.stat().st_size == MODEL_SIZE:
            return p
    return None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def download_model(progress=None) -> Path:
    """Fetch the pinned model into data_dir(), checking size and SHA-256, unless a verified copy exists."""
    import httpx

    existing = find_model()
    if existing and sha256_file(existing) == MODEL_SHA256:
        return existing
    dest = model_candidates()[0]
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(".part")
    h, done = hashlib.sha256(), 0
    try:
        with httpx.stream("GET", MODEL_URL, follow_redirects=True, timeout=60) as r:
            r.raise_for_status()
            with open(part, "wb") as f:
                for chunk in r.iter_bytes(1 << 20):
                    f.write(chunk)
                    h.update(chunk)
                    done += len(chunk)
                    if progress:
                        progress(done, MODEL_SIZE)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    if done != MODEL_SIZE or h.hexdigest() != MODEL_SHA256:
        part.unlink(missing_ok=True)
        raise PfServeError("the downloaded model does not match its pinned size and SHA-256")
    part.replace(dest)
    return dest


class PfServe:
    """Keeps one pf-serve process warm while requests come, and unloads it after IDLE_S without
    one. Calls are serialized.

    Fail closed: a request that errors, times out or finds the process dead raises PfServeError,
    and the proxy blocks it. The next request starts a new process.
    """

    idle_s = IDLE_S
    device = ""  # what the hello line says: "cpu", or the GPU

    # 0: every decoded span comes back; the pipeline's refinement decides what to keep.
    def __init__(self, binary: str | Path, model: str | Path, threshold: float = 0.0, name: str = SOURCE):
        self.name = name
        self.args = [str(binary), str(model), repr(threshold)]
        self.restarts = 0
        self.unloads = 0
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._buf = bytearray()
        self._sel: selectors.BaseSelector | None = None
        self._used = time.monotonic()
        self._idle = False  # unloaded while idle: the next start is not a restart
        self._reaper: threading.Thread | None = None
        self._start()

    def _start(self) -> None:
        cpus = allowed_cpus()
        env = {**os.environ, "PF_NTHREADS": str(cpus)} if cpus and "PF_NTHREADS" not in os.environ else None
        self._proc = subprocess.Popen(self.args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, bufsize=0, env=env)
        self._buf = bytearray()
        self._sel = selectors.DefaultSelector()
        self._sel.register(self._proc.stdout.fileno(), selectors.EVENT_READ)
        deadline = time.monotonic() + START_TIMEOUT
        try:
            hello = json.loads(self._line(deadline))
        except (PfServeError, ValueError) as e:
            hello = {"error": str(e) if isinstance(e, PfServeError) else "unreadable hello line"}
        if hello.get("error") or not hello.get("device"):
            self.close()
            raise PfServeError(f"pf-serve did not start: {hello.get('error', 'no device')}")
        self.device = hello["device"]
        self.load_ms = hello.get("ms")
        if self._reaper is None:
            self._reaper = threading.Thread(target=self._reap, name="pf-serve-idle", daemon=True)
            self._reaper.start()

    def loaded(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _reap(self) -> None:
        while True:
            time.sleep(min(60.0, self.idle_s))
            with self._lock:
                if self.loaded() and time.monotonic() - self._used >= self.idle_s:
                    self._idle = True  # recorded first: whoever sees it unloaded sees why
                    self.unloads += 1
                    self.close()

    def detect(self, text: str) -> list[Span]:
        if not text.strip():
            return []
        raw = text.encode("utf-8", "replace")
        with self._lock:
            self._used = time.monotonic()
            found = self._classify(raw)
        spans = []
        for start, end, score, label in found:
            # Byte offsets to str offsets; a model span always ends on a character boundary.
            a = len(raw[:start].decode("utf-8", "replace"))
            b = a + len(raw[start:end].decode("utf-8", "replace"))
            while a < b and text[a].isspace():
                a += 1
            while b > a and text[b - 1].isspace():
                b -= 1
            kind = LABEL_TYPES.get(label)
            if kind and a < b:
                spans.append(Span(a, b, kind, score, self.name))
        return spans

    def _classify(self, raw: bytes) -> list[tuple[int, int, float, str]]:
        if self._proc is None or self._proc.poll() is not None:
            self.close()
            if self._idle:
                self._idle = False
            else:
                self.restarts += 1
            self._start()
        deadline = time.monotonic() + request_timeout(len(raw), self.device)
        try:
            self._write(struct.pack("<II", 1, len(raw)) + raw, deadline)
            if self._u32(deadline) != 0:
                error = self._read(self._u32(deadline), deadline).decode("utf-8", "replace")
            else:
                return self._spans(raw, deadline)
        except (PfServeError, OSError) as e:
            self.close(wait=False)  # mid-reply, or hung: killed at once, started clean next time
            if isinstance(e, PfServeError):
                raise
            raise PfServeError(f"pf-serve stopped responding ({type(e).__name__})") from e
        # A whole error reply leaves the stream in step, so the process is kept.
        raise PfServeError(f"pf-serve: {error}")

    def _spans(self, raw: bytes, deadline: float) -> list[tuple[int, int, float, str]]:
        out = []
        for _ in range(self._u32(deadline)):
            start, end, score = struct.unpack("<iif", self._read(12, deadline))
            label = self._read(self._read(1, deadline)[0], deadline).decode("ascii", "replace")
            if not 0 <= start < end <= len(raw):
                raise PfServeError(f"pf-serve sent span {start}..{end} for {len(raw)} bytes")
            out.append((start, end, score, label))
        return out

    def _u32(self, deadline: float) -> int:
        return struct.unpack("<I", self._read(4, deadline))[0]

    def _fill(self, deadline: float) -> None:
        """Whatever pf-serve has written, up to 64 KB, into the buffer. One selector for the
        process's life, and replies read in large pieces: a reply was read a few bytes at a time,
        each with a new selector, which cost more than the model did on a short text."""
        wait = deadline - time.monotonic()
        if wait <= 0 or not self._sel.select(wait):
            raise PfServeError("pf-serve timed out")
        chunk = os.read(self._proc.stdout.fileno(), 1 << 16)
        if not chunk:
            raise PfServeError("pf-serve closed its output")
        self._buf += chunk

    def _read(self, n: int, deadline: float) -> bytes:
        while len(self._buf) < n:
            self._fill(deadline)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _line(self, deadline: float) -> bytes:
        while (end := self._buf.find(b"\n")) < 0:
            self._fill(deadline)
        out = bytes(self._buf[:end + 1])
        del self._buf[:end + 1]
        return out

    def _write(self, data: bytes, deadline: float) -> None:
        fd, view = self._proc.stdin.fileno(), memoryview(data)
        with selectors.DefaultSelector() as sel:
            sel.register(fd, selectors.EVENT_WRITE)
            while view:
                wait = deadline - time.monotonic()
                if wait <= 0 or not sel.select(wait):
                    raise PfServeError("pf-serve timed out")
                view = view[os.write(fd, view[: 1 << 16]):]

    def close(self, wait: bool = True) -> None:
        """End pf-serve: it exits when its input closes (`wait` seconds' grace, 5), or is killed."""
        proc, self._proc = self._proc, None
        if self._sel is not None:
            self._sel.close()
            self._sel = None
        self._buf = bytearray()
        if proc is None:
            return
        if proc.poll() is None:
            proc.stdin.close()
            try:
                proc.wait(timeout=5 if wait else 0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        else:
            proc.stdin.close()
        proc.stdout.close()
