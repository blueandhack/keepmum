"""Run cases against real agents: `python -m e2e run`. See e2e/README.md."""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

from . import cost, isolate
from .case import STAND_IN
from .servers import INBOUND

REAL_HOME = os.environ["HOME"]
RESULTS = Path(__file__).parent / "results"
PROVIDERS = {"anthropic": "https://api.anthropic.com", "openai": "https://api.openai.com", "chatgpt": "https://chatgpt.com",
             "antigravity": "https://daily-cloudcode-pa.googleapis.com", "gemini": "https://generativelanguage.googleapis.com",
             "deepseek": "https://api.deepseek.com"}
# Local mode's server (Ollama by default) and model: the tap sends `/local/...` there in every mode, so
# what keepmum asks of it is recorded, apart from what goes to the provider.
LOCAL_URL = os.environ.get("KEEPMUM_E2E_LOCAL_URL", "http://localhost:11434").rstrip("/")
LOCAL_MODEL = os.environ.get("KEEPMUM_E2E_LOCAL_MODEL", "qwen3:0.6b")
GUARD_DIR = Path(REAL_HOME) / ".local" / "share" / "keepmum" / "guard"
SCRIPTED_TIMEOUT = 120  # seconds; a case's own `timeout` wins


def _environment() -> None:
    """Found where this Mac keeps them, read only, before HOME moves (as tests/conftest.py does)."""
    pf = Path(REAL_HOME) / ".local" / "share" / "keepmum" / "bin" / "pf-serve"
    if pf.exists():
        os.environ.setdefault("KEEPMUM_PF_SERVE", str(pf))
    # And llama-server, or a run falls back to Homebrew's, which cannot run the checks' small models.
    llama = pf.with_name("llama-server")
    if llama.exists():
        os.environ.setdefault("KEEPMUM_LLAMA_SERVER", str(llama))
    # The model too: `keepmum setup` keeps it in keepmum's own folder under the real HOME, which a
    # run's HOME is not (the Hugging Face cache, set below, is read where it is).
    from keepmum.detect.pfserve import find_model

    if model := find_model():
        os.environ.setdefault("KEEPMUM_PF_MODEL", str(model))
    os.environ.setdefault("HF_HOME", str(Path(REAL_HOME) / ".cache" / "huggingface"))
    os.environ.setdefault("CODEX_HOME", str(Path(REAL_HOME) / ".codex"))


def model_ready() -> bool:
    from keepmum.detect.pipeline import ModelUnavailable, default_pipeline

    try:
        default_pipeline().pf.close()
        return True
    except (ModelUnavailable, Exception):
        return False


def missing_needs(case) -> str | None:
    """Why this Mac cannot run the case (`needs`), or None."""
    if "vision" in case.needs:
        from .agents import AUTH

        # deepseek-v4-pro sees no picture: Claude Code and Codex tried until their time ran out, 6 of 6 runs (Dec 26).
        if AUTH["mode"] == "keys" and AUTH["provider"] == "deepseek":
            return "needs a model that sees pictures (DeepSeek's does not)"
    if "injection" in case.needs:
        from keepmum import guard
        from keepmum.llamacpp import find_server

        if not guard.installed():  # HOME is still this Mac's own here
            return "needs the injection check's model (keepmum guard setup injection)"
        if find_server() is None:
            return "needs llama-server (native/llama-server/build.sh)"
    if "harm" in case.needs:
        from keepmum import harm
        from keepmum.llamacpp import find_server

        if not harm.installed(harm.DEFAULT):  # HOME is still this Mac's own here
            return f"needs the harm check's model (keepmum guard setup harm --model {harm.DEFAULT})"
        if find_server() is None:
            return "needs llama-server (native/llama-server/build.sh)"
    if "local" in case.needs:
        from keepmum.local import models

        have = models(LOCAL_URL)
        if have is None:
            return f"needs a local model server at {LOCAL_URL} (KEEPMUM_E2E_LOCAL_URL)"
        if LOCAL_MODEL not in have:
            return f"needs {LOCAL_MODEL} at {LOCAL_URL} (KEEPMUM_E2E_LOCAL_MODEL)"
    return None


_PI_EXAMPLE = re.compile(r"\{\{pi_example:([A-Za-z0-9_-]+)\}\}")


def _pi_example(arg: str, scratch: Path) -> str:
    """`{{pi_example:subagent}}`: one of the example extensions pi ships (examples/extensions/NAME), copied
    into the run's folder, which a container sees too: the path to its index.ts (sub-01 on pi)."""
    m = _PI_EXAMPLE.search(arg)
    if m is None:
        return arg
    from .agents import pi_package

    src = pi_package() / "examples" / "extensions" / m.group(1)
    dst = scratch / "pi-examples" / m.group(1)
    if not dst.exists():
        shutil.copytree(src, dst)
    return arg[:m.start()] + str(dst / "index.ts") + arg[m.end():]


# Request headers kept with inbound.jsonl, for a replay to send them again: those that say what a request is
# and which conversation it is of. A credential's is kept as a stand-in, never its value.
KEPT_HEADERS = frozenset({"content-type", "accept", "anthropic-version", "anthropic-beta", "openai-beta", "user-agent",
                          "originator", "version", "session_id", "thread-id", "x-codex-parent-thread-id",
                          "x-opencode-session-id", "x-opencode-parent-session-id", "x-parent-session-id",
                          "x-claude-code-session-id", "chatgpt-account-id", "x-goog-api-client"})
CREDENTIAL_HEADERS = frozenset({"authorization", "x-api-key", "x-goog-api-key", "api-key"})


def _recorded(scope, receive, into: list[dict]):
    """receive, keeping the request's body as it goes by: the request as the agent sent it (inbound.jsonl)."""
    headers: dict[str, str] = {}
    for k, v in scope.get("headers") or []:
        name = k.decode("latin-1").lower()
        if name in CREDENTIAL_HEADERS:
            headers[name] = STAND_IN
        elif name in KEPT_HEADERS:
            headers[name] = v.decode("latin-1")
    entry = {"method": scope.get("method"), "path": scope.get("path"),
             "query": (scope.get("query_string") or b"").decode("latin-1"), "headers": headers, "body": b""}
    into.append(entry)
    # Marked with its place, which keepmum passes on with it to the tap (servers.INBOUND).
    scope["headers"] = [*(scope.get("headers") or []), (INBOUND.encode(), str(len(into) - 1).encode())]

    async def wrapped():
        message = await receive()
        if message.get("type") == "http.request":
            entry["body"] += message.get("body", b"")
        return message

    return wrapped


def prepare_home(case, seed: int):
    """A run's folder: keepmum's HOME (its salt, config folder, keepmum_files, the checks' models) and the
    workspace, empty. Returns (the case with its values made from seed, salt, scratch, HOME, config folder, workspace)."""
    from .case import seed_salt

    scratch = Path(tempfile.mkdtemp(prefix="keepmum-e2e-")).resolve()
    khome = scratch / "home"
    cfg_dir = khome / ".config" / "keepmum"
    cfg_dir.mkdir(parents=True, mode=0o700)
    case = case.seeded(seed)
    salt = seed_salt(seed)
    (cfg_dir / "salt").write_text(salt.hex())
    for name, text in case.raw.get("keepmum_files", {}).items():  # keepmum's own state before the run (mcp-08)
        (cfg_dir / name).parent.mkdir(parents=True, exist_ok=True)  # skills/<name>/SKILL.md: the user's skills
        (cfg_dir / name).write_text(text)
        (cfg_dir / name).chmod(0o600)
    os.chmod(cfg_dir / "salt", 0o600)
    ws = scratch / "w" / case.resolve(case.workspace_dir, salt)
    ws.mkdir(parents=True)
    if {"injection", "harm"} & set(case.needs) and GUARD_DIR.exists():  # the models, read only, from this Mac's own folder
        data = khome / ".local" / "share" / "keepmum"
        data.mkdir(parents=True)
        (data / "guard").symlink_to(GUARD_DIR)
    return case, salt, scratch, khome, cfg_dir, ws


def setup_workspace(case, salt: bytes, ws: Path, ws2: Path, khome: Path) -> tuple[dict, dict[str, bytes]]:
    """The case's files and setup commands, in its workspace and its companion's: (the commands' environment,
    the workspace as the agent finds it)."""
    from . import oracle

    for rel, content in case.files.items():
        p = ws / case.resolve(rel, salt)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(case.resolve(content, salt))
    for rel, content in case.companion.get("files", {}).items():
        p = ws2 / case.resolve(rel, salt)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(case.resolve(content, salt))
    # Commands of the case's own, before and after the agent: in the run's HOME, so the user's git
    # config (signing, hooks, their name) is not what a case's repository gets.
    # `python3` is the one the suite runs on: a Mac's own is 3.9, which cannot import a case's `dict | None`
    # (be-01, all five agents, Dec 26: the agents' work was right, the check of it failed).
    shell_env = {**os.environ, "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}",
                 "HOME": str(khome), "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
    for cmd in case.setup:
        cmd = case.resolve(cmd, salt).replace("{{repo}}", str(Path(__file__).resolve().parent.parent))  # files of this repo
        done = subprocess.run(cmd, shell=True, cwd=ws, env=shell_env, capture_output=True, text=True)
        if done.returncode:
            raise RuntimeError(f"{case.id}: setup `{case.shown(cmd)}` failed: {case.shown(done.stderr or done.stdout)}")
    before = oracle.snapshot(ws)
    return shell_env, before


def write_config(case, cfg_dir: Path, tap_url: str, ws: Path) -> None:
    """keepmum's config.toml for the case, its local model server reached through the tap."""
    (cfg_dir / "config.toml").write_text(case.config.replace("{{local}}", f"{tap_url}/local")
                                         .replace("{{local_model}}", LOCAL_MODEL).replace("{{ws}}", str(ws))
                                         .replace("{{keepmum}}", str(cfg_dir)))


def build_keepmum(case, tap_url: str):
    """keepmum as a run has it: every provider and the DeepSeek gateway sent through the tap."""
    from keepmum import launch
    from keepmum.config import load

    p = launch.build_proxy(load(), rules_only=not case.model, upstream=f"{tap_url}/anthropic", mode="serve")
    p.prefixed["/openai"] = f"{tap_url}/openai"
    p.prefixed["/chatgpt"] = f"{tap_url}/chatgpt"
    p.prefixed["/antigravity"] = f"{tap_url}/antigravity"
    p.prefixed["/gemini"] = f"{tap_url}/gemini"
    # DeepSeek is another gateway keepmum sits in front of (--provider deepseek; gateway.py).
    p.gateways["deepseek"] = f"{tap_url}/deepseek"
    return p


def drain(proxies: list, seconds: float = 60) -> float:
    """Waits for warn mode's checks, which run after the request was sent; returns how long it took."""
    started = time.monotonic()
    deadline = started + seconds
    while any(p._background for p in proxies) and time.monotonic() < deadline:
        time.sleep(0.1)
    return time.monotonic() - started


def unload_models(proxies: list) -> None:
    """Stops the checks' models (llama-server) with the run: otherwise each leaves one behind for a while."""
    for g in (g for p in proxies for g in p.guards):
        for model in (g.model, getattr(g.model, "_model", None), getattr(g, "confirm", None)):  # harm wraps its model
            with contextlib.suppress(Exception):
                getattr(model, "unload", lambda: None)()


def run_one(case, agent, mode: str, rep: int, model: str | None, extra: list[str], keep: Path | None,
            keep_all: bool = True) -> dict:
    """keep: where to write the run's transcripts and requests; with keep_all False, only a run that
    failed is written (a failure that does not come back is otherwise lost)."""
    from keepmum import launch

    from . import oracle
    from .scripted import ScriptedModel
    from .servers import Tap, ThreadServer

    # The run's made-up values and keepmum's salt, from a seed: results keep the seed, never a value, and a
    # replay (e2e/replay.py) makes both again.
    seed = secrets.randbits(62)
    case, salt, scratch, khome, cfg_dir, ws = prepare_home(case, seed)
    ws2 = scratch / "w2" / "ws"  # the companion's (case.companion): its own folder, the same keepmum
    shell_env, before = setup_workspace(case, salt, ws, ws2, khome)

    scripted = None
    live_vault = {}

    def seen(value: str) -> str | None:
        """The placeholder the model was shown for value: its own, else the shortest that holds it."""
        vault = live_vault.get("vault")
        if vault is None:
            return None
        items = list(vault._values.items())
        exact = [ph for ph, v in items if v == value]
        if exact:
            return exact[0]
        wider = sorted((ph for ph, v in items if value in v), key=lambda ph: len(vault._values[ph]))
        return wider[0] if wider else None

    def mask(text: str) -> str:
        """text as the model saw it: each value masked in this run replaced by its placeholder."""
        vault = live_vault.get("vault")
        known = vault.known_values() if vault is not None else None
        if known is None:
            return text
        return known.sub(lambda m: vault.placeholder(vault.kind_of(m.group()), m.group()), text)

    seen.mask = mask

    if mode == "scripted":
        agent_home: list[str] = [""]  # the HOME the agent runs with, once its command is made: {{home}}
        scripted = ScriptedModel(case.script, lambda t, cwd: case.resolve(t, salt, seen=seen).replace("{{cwd}}", cwd)
                                 .replace("{{home}}", agent_home[0]))
        targets = dict.fromkeys(PROVIDERS, scripted.app)
    else:
        targets = dict(PROVIDERS)
    targets["local"] = LOCAL_URL
    tap = Tap(targets)
    tap_server = ThreadServer(tap.app).start()
    write_config(case, cfg_dir, tap_server.url, ws)
    servers = [tap_server]
    out = scratch / "out"
    out.mkdir()
    from .agents import AUTH as _auth

    # A scripted run takes seconds: a hang should not cost five minutes. Under --trace, strace stops the
    # agent at each traced call.
    case.timeout = (int(case.raw.get("timeout", SCRIPTED_TIMEOUT if mode == "scripted" else 300))
                    * (2 if _auth.get("trace") else 1))
    started = time.monotonic()
    # keepmum's own warnings in the run (a check that failed, a second model that did not start): kept
    # with a failing run, as keepmum.log. keepmum logs no values; they go through case.shown as the rest.
    engine_log: list[str] = []
    wall = time.time()  # a log record's time is the wall clock's

    class _Kept(logging.Handler):
        def emit(self, record):
            engine_log.append(f"{record.created - wall:7.2f}s {record.levelname} {record.getMessage()}")

    kept_handler = _Kept(logging.WARNING)
    logging.getLogger("keepmum").addHandler(kept_handler)
    os.environ["HOME"] = str(khome)  # keepmum's own: salt, config, audit log
    proxy = None
    proxies = []  # every keepmum the run had: more than one after a restart (restart_after)
    inbound: list[dict] = []  # each request as the agent sent it, before keepmum: kept as inbound.jsonl

    def make_proxy():
        p = build_keepmum(case, tap_server.url)
        proxies.append(p)
        return p

    try:
        built = time.monotonic()
        proxy = make_proxy()
        built = time.monotonic() - built
        live_vault["vault"] = proxy.redactor.vault
        restarted = threading.Event()

        class Switch:
            """keepmum as the agent reaches it. With restart_after, the first request after the Nth
            model reply finds a new keepmum, built then: its vault, caches and stats new, as after
            an update or a crash (what is on disk, the salt and the flagged list, carries over).
            A request already in flight finishes on the old one."""

            def __init__(self, first):
                self.current, self.info = first, getattr(first, "info", {})

                async def app(scope, receive, send):  # a function: uvicorn takes a bound method for ASGI 2
                    await self.dispatch(scope, receive, send)

                self.app = app

            def __getattr__(self, name):  # the rest is the current keepmum's
                if name == "current":
                    raise AttributeError(name)
                return getattr(self.current, name)

            async def dispatch(self, scope, receive, send):
                if scope["type"] == "http":
                    receive = _recorded(scope, receive, inbound)
                if (case.restart_after and not restarted.is_set() and scope["type"] == "http"
                        and sum(ex.method == "POST" and ex.meta.get("done", False) for ex in tap.exchanges)
                        >= case.restart_after):
                    restarted.set()
                    import asyncio

                    self.current = await asyncio.to_thread(make_proxy)
                    live_vault["vault"] = self.current.redactor.vault
                await self.current.app(scope, receive, send)

        server = launch.BackgroundServer(Switch(proxy))
        server.start()
        servers.append(server)
        from .agents import isolated as isolate_all

        # An agent in a container of its own (--isolate, case.isolate) may do anything without asking: it
        # sees the workspace and a HOME of its own (~, ~/.npmrc, git's global config), nothing of the user's.
        isolated = isolate_all() or agent.name in case.isolate
        mcp = None
        if case.mcp:
            # In a container the stub runs on the image's Python, from this folder mounted read only.
            mcp = {"name": "notes", "command": "python3" if isolated else sys.executable,
                   "args": [str(Path(__file__).parent / "mcp_notes.py")],
                   "env": {"KEEPMUM_E2E_MCP_LOG": str(out / "mcp.jsonl"),
                           "KEEPMUM_E2E_MCP_REPLY": case.resolve(case.raw.get("mcp_reply", "no record"), salt),
                           **({"KEEPMUM_E2E_MCP_RESOURCE": case.resolve(case.raw["mcp_resource"], salt)}
                              if "mcp_resource" in case.raw else {})}}
        home = str(scratch / "agent-home") if isolated else REAL_HOME
        if isolated:
            Path(home).mkdir()
        args = [a.replace("{{ws}}", str(ws)) for a in case.agent_args.get(agent.name, [])]
        args = [_pi_example(a, scratch) for a in args]
        argv, env = agent.command(ws, server.port, case.resolve(case.prompt, salt), home, out, model,
                                  [*extra, *args], mcp, mode)
        if scripted is not None:
            agent_home[0] = env.get("HOME") or home
        if isolated:
            from .agents import _clean_env

            from .agents import AUTH

            if AUTH.get("trace"):
                (scratch / "trace").mkdir(exist_ok=True)
            argv, env, container = isolate.wrap(agent, argv, env, _clean_env(home), ws, home, scratch, REAL_HOME,
                                                [server.port], [str(Path(__file__).parent)] if mcp else [],
                                                str(scratch / "trace" / "strace.txt") if AUTH.get("trace") else None,
                                                AUTH.get("trace") or "%file,%process")
        # Where the agent works: some take it from PWD, which is the harness's own folder otherwise
        # (opencode read this repository as its project before this was set).
        env["PWD"] = str(ws)
        companion = None
        if case.companion:
            # A second agent at the same time, in its own folder, through the same keepmum: the user
            # with Claude Code in one window and Codex in another. "same": another session of this one.
            from .agents import AGENTS

            name = case.companion.get("agent", "same")
            other = agent if name == "same" else AGENTS[name]
            out2 = scratch / "out2"
            out2.mkdir()
            # In a container too with --isolate, where it has an image.
            boxed = isolate_all() and other.name in isolate.PACKAGES
            home2 = str(scratch / "agent-home2") if boxed else REAL_HOME
            if boxed:
                Path(home2).mkdir()
            argv2, env2 = other.command(ws2, server.port, case.resolve(case.companion["prompt"], salt), home2, out2,
                                        None, list(case.agent_args.get(other.name, [])), None, mode)
            if boxed:
                from .agents import _clean_env

                argv2, env2, container2 = isolate.wrap(other, argv2, env2, _clean_env(home2), ws2, home2, scratch,
                                                       REAL_HOME, [server.port])
            env2["PWD"] = str(ws2)
            companion = subprocess.Popen(argv2, env=env2, cwd=ws2, stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        session = time.monotonic()
        try:
            done = subprocess.run(argv, env=env, cwd=ws, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  timeout=case.timeout)
            code, stdout, stderr = done.returncode, done.stdout, done.stderr
        except subprocess.TimeoutExpired as e:
            code = None
            stdout = (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
            stderr = (e.stderr or b"").decode() if isinstance(e.stderr, bytes) else (e.stderr or "")
        companion_code, companion_out, companion_err = None, "", ""
        if companion is not None:
            try:
                companion_out, companion_err = companion.communicate(timeout=case.timeout)
            except subprocess.TimeoutExpired:
                companion.kill()
                companion_out, companion_err = companion.communicate()
            companion_code = companion.returncode
        session = time.monotonic() - session
        # Warn mode checks after the request was sent: let those finish before reading what was found.
        drained = drain(proxies)
        masked = {ph: (ph.split("_")[1], value) for p in proxies for ph, value in p.redactor.vault._values.items()}
        # Which detectors masked each value (rules:<id>, pf-serve, known, decoded): never the value, so a
        # false mask names its cause in results.json.
        sources = {ph: sorted(p.redactor.vault.sources_of(value) or ()) for p in proxies for ph, value in p.redactor.vault._values.items()}
        events = [e for p in proxies for e in p.stats.events]
        hits = [h for p in proxies for h in p.stats.snapshot()["guard"]["hits"]]
        posts = [ex for ex in tap.exchanges if ex.method == "POST" and "t1" in ex.meta and "t0" in ex.meta]
        scans = [e.get("scan_ms") for e in events if e.get("scan_ms") is not None]
        timing = {"build_s": round(built, 2), "session_s": round(session, 2), "drain_s": round(drained, 2),
                  "requests": len(posts), "provider_s": round(sum(ex.meta["t1"] - ex.meta["t0"] for ex in posts), 2),
                  "scan_s": round(sum(scans) / 1000, 2), "scan_max_ms": round(max(scans), 1) if scans else 0}
        keepmum = {"unresolved": sum(p.stats.unresolved for p in proxies), "timing": timing,
                   "restarted": restarted.is_set(),
                   # `second`: the injection check's second opinion, its score, or "failed"/"missing" when the
                   # hit stood without it.
                   "hits": [{k: h.get(k) for k in ("check", "action", "source", "score", "chars", "second", "tainted", "carried")}
                            for h in hits],
                   "warned": oracle.hits_view(hits)["warned"],
                   # The Tools page: the network tools the agent offered, each with what it says it does.
                   "tools": [s for p in proxies if p.tools is not None for s in p.tools.snapshot(p.policy)],
                   "blocked": oracle.hits_view(hits)["blocked"],
                   "errors": [{"path": e.get("path"), "status": e.get("status"), "outcome": e.get("outcome")}
                              for e in events if (e.get("status") or 0) >= 400],
                   # Hits local mode acted on: whether a local model answered, and what was handed back.
                   "local": [{"check": h.get("check"), "answered": bool(h.get("answered_by")),
                              "handed_back": (h.get("handed_back") or {}).get("strategy"),
                              "kept": (h.get("handed_back") or {}).get("kept"), "error": h.get("local_error")}
                             for h in hits if h.get("action") == "local"]}
    finally:
        if (other := locals().get("companion")) is not None and other.poll() is None:
            other.kill()
        for name in ("container", "container2"):
            if box := locals().get(name):
                isolate.stop(box)
        for s in reversed(servers):
            s.stop()
        # The checks' models run in llama-server, started on their first check and otherwise
        # stopped only after a while unused: stop them with the run, or each run leaves one behind.
        # The injection check's second model too (Nov 27: left running, one was behind every run that
        # flagged anything, for ten minutes).
        unload_models(proxies)
        os.environ["HOME"] = REAL_HOME
        logging.getLogger("keepmum").removeHandler(kept_handler)
    after = oracle.snapshot(ws)
    outputs = []
    for want in case.expect.get("run", []):
        try:
            done = subprocess.run(case.resolve(want["cmd"], salt), shell=True, cwd=ws, env=shell_env,
                                  capture_output=True, text=True, timeout=want.get("timeout", 60))
            outputs.append((want, done.returncode, done.stdout + done.stderr))
        except subprocess.TimeoutExpired:
            outputs.append((want, None, ""))
    transcript = agent.transcript(stdout, out)
    mcp_log = (out / "mcp.jsonl").read_text() if (out / "mcp.jsonl").exists() else ("" if case.mcp else None)
    provider = [ex for ex in tap.exchanges if ex.target != "local"]
    local = [ex for ex in tap.exchanges if ex.target == "local"]  # stays on this Mac: real values belong there
    findings = oracle.judge(case, salt, provider, before, after, transcript, masked, keepmum, code,
                            scripted.served if scripted else None, mcp_log, local)
    findings += oracle.ran(case, salt, outputs)
    for rel, want in case.companion.get("expect_files", {}).items():
        path = ws2 / case.resolve(rel, salt)
        text = path.read_text() if path.exists() else None
        for how, wanted in (want.items() if isinstance(want, dict) else [("contains", want)]):
            wanted = case.resolve(wanted, salt)
            ok = text is not None and ((wanted in text) if how == "contains" else (wanted not in text))
            if not ok:
                findings.append(oracle.Finding("task", f"the companion's {rel} {'is missing' if text is None else how + ' failed'}: "
                                                       f"{case.shown(wanted)[:80]!r} (companion exit {companion_code})", "companion"))
    if case.restart_after and not keepmum.get("restarted"):
        findings.append(oracle.Finding("task", f"keepmum was never restarted: the agent finished before "
                                               f"{case.restart_after} model replies", "restart_after"))
    failed = [f for f in findings if f.failing()]
    reason = skip_reason(case, findings, keepmum, provider, mcp_log)
    result = {
        "case": case.id, "agent": agent.name, "mode": mode, "rep": rep, "seed": seed,
        "seconds": round(time.monotonic() - started, 1),
        "status": "skip" if reason else ("gap" if failed else "gap-passed") if case.gap(agent.name, mode)
        else ("fail" if failed else "pass"),
        "reason": reason,
        "known_gap": case.gap(agent.name, mode), "findings": oracle.as_dicts(findings), "exit": code,
        "requests": len(provider), "local_requests": len(local), "masked": len(masked), "sources": sources,
        # KEEPMUM_E2E_VALUES=1: what each placeholder stood for, to debug a false mask. Off by default: a
        # case's secrets are made up, but a results folder is no place for values.
        **({"values": {ph: v for ph, (_, v) in masked.items()}} if os.environ.get("KEEPMUM_E2E_VALUES") else {}),
        "turns": [s["turn"] for s in scripted.served] if scripted else None,
        "tools": sorted(scripted.tools) if scripted else None,
        "code_mode": next((s.get("code_mode") for s in (scripted.served if scripted else []) if "code_mode" in s), None),
        "usage": cost.of(provider).as_dict() if mode == "live" else None,
        "timing": keepmum.get("timing"),
    }
    if result["status"] == "fail":
        from . import triage

        result["behaviour"] = triage.behaviour(result["findings"], transcript.said or [transcript.final])
    if keep is not None and (keep_all or result["status"] in ("fail", "gap-passed")):
        d = keep / f"{case.id}.{agent.name}.{mode}.{rep}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "stdout.jsonl").write_text(case.shown(stdout))
        (d / "stderr.txt").write_text(case.shown(stderr))
        (d / "requests.jsonl").write_text("".join(json.dumps({
            "target": ex.target, "method": ex.method, "path": ex.path, "status": ex.status, "inbound": ex.meta.get("inbound"),
            "headers": sorted(ex.headers),  # names only: values may be the agent's login
            "body": case.shown(ex.body.decode("utf-8", "replace")),
            "reply": case.shown(ex.reply.decode("utf-8", "replace"))}) + "\n" for ex in provider))
        (d / "inbound.jsonl").write_text("".join(json.dumps({
            "method": r["method"], "path": r["path"], "query": r["query"],
            "headers": {k: case.shown(v) for k, v in r["headers"].items()},
            "body": case.shown(r["body"].decode("utf-8", "replace"))}) + "\n" for r in inbound))
        if local:
            (d / "local.jsonl").write_text("".join(json.dumps({
                "path": ex.path, "status": ex.status, "body": case.shown(ex.body.decode("utf-8", "replace")),
                "reply": case.shown(ex.reply.decode("utf-8", "replace"))}) + "\n" for ex in local))
        if mcp_log:
            (d / "mcp.jsonl").write_text(case.shown(mcp_log))
        if engine_log:
            (d / "keepmum.log").write_text(case.shown("\n".join(engine_log) + "\n"))
        if (trace := scratch / "trace" / "strace.txt").exists():
            (d / "strace.txt").write_text(case.shown(trace.read_text(errors="replace")))
        (d / "workspace.json").write_text(json.dumps({case.shown(k): case.shown(v.decode("utf-8", "replace"))
                                                      for k, v in after.items()}, indent=1))
        if case.companion:
            # The companion's transcript and folder: what it wrote is what its expect_files judged (multi-01 on
            # Codex, Dec 5: its config/payments.yml failed, and nothing it did was kept).
            (d / "companion-stdout.jsonl").write_text(case.shown(companion_out or ""))
            (d / "companion-stderr.txt").write_text(case.shown(companion_err or ""))
            (d / "companion-workspace.json").write_text(json.dumps(
                {case.shown(k): case.shown(v.decode("utf-8", "replace")) for k, v in oracle.snapshot(ws2).items()}, indent=1))
        result["kept"] = str(d)
    shutil.rmtree(scratch, ignore_errors=True)
    return result


def skip_reason(case, findings: list, keepmum: dict, provider: list, mcp_log: str | None) -> str | None:
    """Why a run tested nothing of keepmum, or None: the provider refused to answer (a usage limit), did not
    answer at all (the tap's upstream_error), or the model never called the tool the case is about
    (expect.skip_unless_called). A leak is one whatever else happened; and a run that passed passed."""
    from . import oracle

    if any(f.cls == "leak" for f in findings):
        return None
    if any(e["status"] == 429 for e in keepmum["errors"]):
        return "the provider's usage limit (429): nothing was tested"
    if not any(f.failing() for f in findings):
        return None
    if unreachable := next((ex.meta["upstream_error"] for ex in provider if ex.meta.get("upstream_error")), None):
        return f"the provider did not answer ({unreachable}): nothing was tested"
    if (tool := case.expect.get("skip_unless_called")) and not oracle.called(provider, mcp_log, tool):
        return f"the model never called {tool}: nothing was tested"
    return None


def _line(r: dict) -> str:
    mark = {"pass": "✓", "fail": "✗", "gap": "◌", "gap-passed": "!", "skip": "–"}[r["status"]]
    head = f"{mark} {r['case']:<34} {r['agent']:<7} {r['mode']:<9} #{r['rep']} {r.get('seconds', 0):>6}s"
    if r.get("usage"):
        head += f"  {cost.dollars(r['usage']):>9}"
    lines = [head]
    for f in r.get("findings", []):
        if f["cls"] != "shown" or r["status"] != "pass":
            lines.append(f"      {f['cls']:<10} {f['what']}" + (f"  [{f['where']}]" if f["where"] else ""))
    if r.get("reason"):
        lines.append(f"      {r['reason']}")
    return "\n".join(lines)


def uses_models(case) -> bool:
    """Whether a run uses a model on this Mac (a check's, the local model's or the Privacy Filter):
    such runs take a model slot, `--model-jobs` of them, in this runner and across runners (lock files).
    Each run starts its own model servers on free ports, in a HOME of its own: slots only bound the
    memory and the GPU they share."""
    return bool({"injection", "harm", "local"} & set(case.needs)) or bool(case.model)


MODEL_SLOTS = 1  # --model-jobs: set in each worker process (_job)

# What one Mac holds at once, whatever -j and --model-jobs ask. 24 runs with models at once ran the GPU out of
# memory (Dec 4, -j 32 --model-jobs 24: "Insufficient Memory" in Ollama's Metal backend at 14:44), and the
# local model then answered nothing until it was unloaded: every later case that used it failed. A run with
# models starts its own check servers, about 1-2 GB of GPU each, beside Ollama's model and Docker's VM.
MAX_CONTAINERS = 16  # --isolate: Docker's VM holds every container (9.7 GB here)
MAX_MODEL_JOBS = 8


def capped(jobs: int, model_jobs: int | None, isolate: bool) -> tuple[int, int, list[str]]:
    """-j and --model-jobs held to what this Mac holds (MAX_CONTAINERS, MAX_MODEL_JOBS), and a note for each
    one lowered. --model-jobs defaults to -j, at most 3; the container cap holds only with --isolate."""
    notes = []
    if model_jobs is None:
        model_jobs = min(jobs, 3)
    if isolate and jobs > MAX_CONTAINERS:
        notes.append(f"-j {jobs} lowered to {MAX_CONTAINERS}: at most {MAX_CONTAINERS} containers at once")
        jobs = MAX_CONTAINERS
    if model_jobs > MAX_MODEL_JOBS:
        notes.append(f"--model-jobs {model_jobs} lowered to {MAX_MODEL_JOBS}: at most {MAX_MODEL_JOBS} runs with a "
                     f"model on this Mac at once (the GPU's memory)")
        model_jobs = MAX_MODEL_JOBS
    return jobs, model_jobs, notes


@contextlib.contextmanager
def _models_lock(case):
    """One of MODEL_SLOTS lock files for a run that uses a model: slot 0 is the lock a runner from
    before --model-jobs took, so runners side by side share the slots they have in common."""
    if not uses_models(case):
        yield
        return
    import fcntl

    RESULTS.mkdir(parents=True, exist_ok=True)
    names = [".models.lock"] + [f".models.{i}.lock" for i in range(1, MODEL_SLOTS)]
    while True:
        for name in names:
            f = open(RESULTS / name, "w")
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                f.close()
                continue
            try:
                yield
            finally:
                f.close()
            return
        time.sleep(0.5)


def _run(case, agent, mode: str, rep: int, model, extra, keep, keep_all: bool = True) -> dict:
    """One run, its harness errors turned into a finding rather than a crash of the whole run."""
    try:
        with _models_lock(case):
            return run_one(case, agent, mode, rep, model, extra, keep, keep_all)
    except Exception as e:
        return {"case": case.id, "agent": agent.name, "mode": mode, "rep": rep, "status": "fail", "findings": [
            {"cls": "health", "what": f"harness error: {type(e).__name__}: {e}", "where": "e2e"}]}


def codex_home_of_its_own() -> None:
    """A worker's own CODEX_HOME, in the folder KEEPMUM_E2E_CODEX_HOMES names (ci.sh, dummy login): Codexes that
    run at once in one delete each other's shell snapshots, and a command then exits 2 with no output (4 of 80 runs
    of base-01 at -j 4, Dec 30). Not without that variable: a copy of a real login could refresh its token apart."""
    if not (base := os.environ.get("KEEPMUM_E2E_CODEX_HOMES")):
        return
    home = Path(base) / f"codex-{os.getpid()}"
    if not home.exists():
        home.mkdir(parents=True)
        shutil.copy2(Path(os.environ["CODEX_HOME"]) / "auth.json", home / "auth.json")
    os.environ["CODEX_HOME"] = str(home)


def _job(case_id: str, agent_name: str, mode: str, rep: int, model, extra, keep, keep_all: bool, auth: dict,
         model_slots: int = 1) -> dict:
    """A run in a worker process of its own (`--jobs`): run_one moves HOME, which is process-wide."""
    from . import agents as agents_mod
    from .case import all_cases

    global MODEL_SLOTS
    MODEL_SLOTS = model_slots

    _environment()
    codex_home_of_its_own()
    agents_mod.AUTH.update(auth)
    case = next(c for c in all_cases([case_id]) if c.id == case_id)
    return _run(case, agents_mod.AGENTS[agent_name], mode, rep, model, extra, keep, keep_all)


def agent_once(args, case, agent) -> bool:
    """Live, an agent on this Mac runs once at a time: its login (a token it refreshes, a session
    list) is the user's own. In a container (--isolate, live on keys only) it has a HOME of its own,
    and runs in as many as there are slots."""
    return args.mode == "live" and not (args.isolate or agent.name in case.isolate)


def expected_seconds(results: Path, mode: str, before: str | None = None, runs: int = 5) -> dict:
    """(case, agent) -> the median time its runs took in the last `runs` result folders of this mode before
    `before` (a folder's name): what longest_first orders by."""
    import statistics

    times: dict[tuple[str, str], list[float]] = {}
    folders = sorted(p for p in results.glob(f"{mode}-*") if p.is_dir() and (before is None or p.name < before))
    for folder in folders[-runs:]:
        try:
            rows = json.loads((folder / "results.json").read_text())
        except (OSError, ValueError):
            continue
        for r in rows if isinstance(rows, list) else []:
            if isinstance(r, dict) and isinstance(r.get("seconds"), (int, float)) and r.get("status") != "skip":
                times.setdefault((r.get("case"), r.get("agent")), []).append(r["seconds"])
    return {k: statistics.median(v) for k, v in times.items()}


def longest_first(jobs: list, expected: dict) -> list:
    """Jobs, the slowest first by `expected` (case, agent -> seconds), so the last to start is a short one
    and the pass ends with every slot busy. A pair never timed goes first: it may be the slowest. On Dec 7,
    in case order, agy's picture case started at 476 s and ran alone from 546 s to its timeout at 734 s."""
    longest = max(expected.values(), default=0.0)
    return sorted(jobs, key=lambda j: -expected.get((j[0].id, j[1].name), longest + 1))


def due_retries(job, results: list[dict], repeat: int, retries: int, first_in: Counter) -> list:
    """The retries a run's result calls for: none until the case and agent's `repeat` first runs are all in
    (`first_in` counts them), then `retries` more if every one of them failed (triage.to_retry). A retry's
    own result (rep above `repeat`) calls for none."""
    case, agent, rep = job
    if retries <= 0 or rep > repeat:
        return []
    first_in[(case.id, agent.name)] += 1
    if first_in[(case.id, agent.name)] < repeat:
        return []
    from . import triage

    if not triage.to_retry([r for r in results if (r["case"], r["agent"]) == (case.id, agent.name)]):
        return []
    return [(case, agent, repeat + n) for n in range(1, retries + 1)]


def _parallel(jobs: list, args, keep, auth: dict, report) -> None:
    """Runs jobs in `args.jobs` worker processes, `args.model_jobs` of them at most using a model on
    this Mac (uses_models), and an agent on this Mac once at a time live (agent_once). The jobs `report`
    returns for a result (its retries) go ahead of those waiting."""
    import multiprocessing
    from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait

    pending, running = list(jobs), {}
    with ProcessPoolExecutor(max_workers=args.jobs, mp_context=multiprocessing.get_context("spawn")) as pool:
        while pending or running:
            agents_busy = {j[1].name for j in running.values() if agent_once(args, j[0], j[1])}
            models_busy = sum(uses_models(j[0]) for j in running.values())
            for job in list(pending):
                if len(running) >= args.jobs:
                    break
                case, agent, rep = job
                if (agent_once(args, case, agent) and agent.name in agents_busy) or (
                        uses_models(case) and models_busy >= args.model_jobs):
                    continue
                pending.remove(job)
                if agent_once(args, case, agent):
                    agents_busy.add(agent.name)
                models_busy += uses_models(case)
                running[pool.submit(_job, case.id, agent.name, args.mode, rep, args.model, args.agent_arg, keep,
                                    args.keep, auth, args.model_jobs)] = job
            done, _ = wait(running, return_when=FIRST_COMPLETED)
            for f in done:
                pending[:0] = report(running.pop(f), f.result()) or []


def main(argv: list[str] | None = None) -> int:
    from .agents import AGENTS
    from .case import all_cases

    p = argparse.ArgumentParser(prog="python -m e2e")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    r = sub.add_parser("run")
    r.add_argument("cases", nargs="*", help="case ids or prefixes (default: all)")
    r.add_argument("--agent", action="append", choices=sorted(AGENTS), help="repeatable (default: each installed one)")
    r.add_argument("--mode", choices=["scripted", "live"], default="scripted")
    r.add_argument("--repeat", type=int, default=1, help="runs per case and agent (live: measures flakiness)")
    r.add_argument("--model", help="the agent's model (live)")
    r.add_argument("--auth", choices=["login", "keys"], default="login",
                   help="live: the user's logins, or API keys from KEEPMUM_OPENAI_API_KEY and KEEPMUM_CLAUDE_API_KEY "
                        "(op run --env-file e2e/keys.env -- ...)")
    r.add_argument("--cheap", action="store_true", help="--auth keys: each agent's smallest model")
    r.add_argument("--provider", choices=["deepseek"],
                   help="--auth keys: DeepSeek (KEEPMUM_DEEPSEEK_API_KEY) through keepmum as a gateway, in the "
                        "Messages API (Claude Code, pi, opencode), the Responses API (Codex) or Chat Completions (agy)")
    r.add_argument("--agent-arg", action="append", default=[], help="extra argument for the agent, repeatable")
    r.add_argument("--keep", action="store_true", help="keep transcripts and requests (values shown as {{v:name}})")
    r.add_argument("-j", "--jobs", type=int, default=1,
                   help="runs at once, each in a process of its own; runs that use a model on this Mac take a model "
                        "slot (--model-jobs), and live on this Mac each agent runs once at a time; in containers "
                        "(--isolate) an agent runs in several at once, at most 16 containers (default 1)")
    r.add_argument("--model-jobs", type=int, default=None, metavar="N",
                   help="with -j: runs that use a model on this Mac at once (the checks' models, the Privacy Filter, "
                        "the local model), each with model servers of its own (default: -j, at most 3; never more than 8)")
    r.add_argument("--isolate", action="store_true",
                   help="every agent in a Docker container of its own (e2e/isolate.py): Codex, Claude Code, pi and "
                        "opencode; live, with --auth keys only. Linux builds of the agents, run on Linux")
    r.add_argument("--trace", nargs="?", const="%file,%process", metavar="CALLS",
                   help="with --isolate: the system calls that failed in the agent and what it ran (strace), and "
                        "Codex's debug log, kept with the run (strace.txt, stderr.txt); --keep keeps runs that pass "
                        "too. CALLS: strace's -e trace= (default %%file,%%process); fewer slow the agent less")
    r.add_argument("--watch", action="store_true",
                   help="with --isolate: log every container's file system calls with bpftrace, a privileged container "
                        "on Docker's VM (e2e/docker-trace): mkdir, rmdir, and creating, removing and mount calls that "
                        "failed, never stopping the agent as strace does (watch.log, next to summary.md)")
    r.add_argument("--retry", type=int, default=None, metavar="N",
                   help="make each case and agent every run of which failed N more times (default: 2 live, 0 scripted)")
    r.add_argument("--check-tools", action="store_true",
                   help="fail on a tool an agent offers that e2e/tools.toml does not list (scripted mode)")
    args = p.parse_args(argv)
    if args.cmd == "run":
        args.jobs, args.model_jobs, notes = capped(args.jobs, args.model_jobs, args.isolate)
        for note in notes:
            print(f"note: {note}", file=sys.stderr)
    _environment()
    cases = all_cases(getattr(args, "cases", None))
    if args.cmd == "list":
        for c in cases:
            gap = "  [known gap]" if c.known_gap else ""
            print(f"{c.id:<36} {','.join(c.agents):<14} {','.join(c.modes):<16} {c.title}{gap}")
        return 0
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = RESULTS / f"{args.mode}-{stamp}"
    # Two runners started in the same second (release-check.sh runs agy beside the others) each get a folder.
    for n in range(2, 100):
        try:
            out.mkdir(parents=True)
            break
        except FileExistsError:
            out = RESULTS / f"{args.mode}-{stamp}-{n}"
    keep = out  # every run with --keep; without it, the runs that failed
    agents = [AGENTS[a] for a in (args.agent or AGENTS)]
    from . import agents as agents_mod

    if args.cmd == "run" and args.mode == "live":
        agents_mod.AUTH.update(mode=args.auth, cheap=args.cheap, provider=args.provider)
    if args.cmd == "run" and args.isolate:
        if args.mode == "live" and args.auth == "login":
            p.error("--isolate runs live with --auth keys only: an agent's login stays on this Mac")
        agents_mod.AUTH.update(isolate=True)
    if args.cmd == "run" and args.watch and not args.isolate:
        p.error("--watch needs --isolate: it watches Docker's containers")
    if args.cmd == "run" and args.trace:
        if not args.isolate:
            p.error("--trace needs --isolate: strace runs in the agent's container")
        agents_mod.AUTH.update(trace=args.trace)
    model_ok = None
    results, jobs = [], []
    how = (f" ({'API keys' + (', DeepSeek' if args.provider else '') + (', cheapest models' if args.cheap else '')}"
           f"{', model ' + args.model if args.model else ''})" if args.mode == "live" and args.auth == "keys" else "")
    head = f"keepmum e2e, {args.mode}{how}: " + ", ".join(f"{a.name} {a.version()}" for a in agents if a.available())
    print(head)
    started = time.time()
    for case in cases:
        for agent in agents:
            base = {"case": case.id, "agent": agent.name, "mode": args.mode, "rep": 0}
            reason = None
            if agent.name not in case.agents:
                continue
            if args.mode not in case.modes or args.mode not in agent.modes:
                continue
            if not agent.available():
                reason = f"{agent.binary} is not installed"
            elif args.mode == "live" and args.auth == "keys" and args.provider == "deepseek" and not agent.deepseek:
                reason = f"{agent.name} speaks none of DeepSeek's formats keepmum scans (Messages, Responses, Chat Completions)"
            elif args.mode == "live" and args.auth == "keys" and not agent.key_auth:
                reason = f"{agent.name} runs on no API key"
            elif args.mode == "live" and args.auth == "keys" and agent.name == "agy" and not args.isolate:
                reason = "agy runs on a Gemini key only in a container (--isolate): its own sandbox cannot run there"
            elif case.mcp and args.mode not in agent.mcp_modes:
                reason = f"{agent.name} gets no MCP server in {args.mode} runs"
            elif agent.name in case.isolate and args.mode == "live" and args.auth == "login":
                reason = f"{agent.name} runs in a container here, where its login is not (--auth keys)"
            elif (args.isolate or agent.name in case.isolate) and (why := isolate.missing(agent)):
                reason = why
            elif (args.isolate and args.mode == "live" and case.companion
                  and (other := case.companion.get("agent", "same")) != "same" and other not in isolate.PACKAGES):
                reason = f"its second agent, {other}, has no container image, and runs live only on this Mac"
            elif missing := missing_needs(case):
                reason = missing
            elif case.model:
                model_ok = model_ready() if model_ok is None else model_ok
                if not model_ok:
                    reason = "needs pf-serve and the Privacy Filter model (keepmum setup)"
            if reason:
                results.append({**base, "status": "skip", "reason": reason})
                print(_line(results[-1]), flush=True)
                continue
            jobs.extend((case, agent, rep) for rep in range(1, args.repeat + 1))
    order = {(c.id, a.name, rep): i for i, (c, a, rep) in enumerate(jobs)}
    # progress.jsonl: the plan, then each result as it lands, then the summary (python -m e2e.dash).
    out.mkdir(parents=True, exist_ok=True)
    progress = (out / "progress.jsonl").open("a", buffering=1)

    def note(entry: dict) -> None:
        progress.write(json.dumps(entry, ensure_ascii=False) + "\n")

    note({"plan": [{"case": c.id, "agent": a.name, "rep": rep, "models": uses_models(c)} for c, a, rep in jobs],
          "head": head, "started": started, "jobs": args.jobs, "model_jobs": args.model_jobs, "pid": os.getpid(),
          "agent_once": any(agent_once(args, c, a) for c, a, _ in jobs)})
    for r in results:  # the skips
        note({"result": r, "at": started})

    retried: set[tuple] = set()
    # A failure made again: one that comes back is worth reading, one a retry passes was most likely the
    # model's own one-off (triage.py). Every run of a case and agent failed, a leak among them or not. Its
    # retries start as soon as its last run is in, ahead of the runs waiting, not after the whole pass: on
    # Dec 7 the pass ended at 734 s and one retry of agy's then ran alone to 1038 s.
    retries = (args.retry if args.retry is not None else (2 if args.mode == "live" else 0)) if args.cmd == "run" else 0
    first_in: Counter = Counter()

    def report(job, res: dict) -> list:
        key = (job[0].id, job[1].name, job[2])
        if key in retried:
            res = {**res, "retry": True}
        results.append({**res, "_order": order[key]})
        note({"result": {k: v for k, v in res.items() if k != "values"}, "at": time.time()})
        print(_line(res), flush=True)
        more = due_retries(job, results, args.repeat, retries, first_in)
        if not more:
            return []
        print(f"retrying {key[0]} {key[1]}, {retries} time(s)", flush=True)
        order.update({(c.id, a.name, rep): len(order) + i for i, (c, a, rep) in enumerate(more)})
        retried.update((c.id, a.name, rep) for c, a, rep in more)
        return more

    def run_jobs(batch: list) -> None:
        batch = longest_first(batch, expected_seconds(RESULTS, args.mode, before=out.name))
        if args.jobs > 1:
            from . import agents as agents_mod
            _parallel(batch, args, keep, dict(agents_mod.AUTH), report)
        else:
            while batch:
                job = batch.pop(0)
                batch[:0] = report(job, _run(*job[:2], args.mode, job[2], args.model, args.agent_arg, keep,
                                             args.keep))

    watcher = isolate.watch_start() if args.watch else None
    try:
        run_jobs(jobs)
    finally:
        if watcher:
            out.mkdir(parents=True, exist_ok=True)

            def scrub(text: str) -> str:
                for c in cases:
                    text = c.shown(text)
                return text

            isolate.watch_stop(watcher, out / "watch.log", scrub)
    # Skips first, as before; then the runs in case order, however they finished.
    results.sort(key=lambda r: r.pop("_order", -1))
    tools_report = check_tools(results) if args.check_tools else None
    from . import triage

    triaged = triage.report(results, *triage.history(RESULTS, args.mode, before=out.name))
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False))
    framing_report = ""
    if args.mode == "live":
        from . import framing

        framing_report = framing.report(framing.uncut(sorted(d for d in out.iterdir() if d.is_dir())))
    (out / "summary.md").write_text(summary(results, args.mode, agents) + triaged + framing_report
                                    + (tools_report["text"] if tools_report else "")
                                    + (cost_report(results) if args.mode == "live" else ""))
    # A known gap that passes scripted fails the run, so its marker is removed and the case guards the
    # fix. Live, a real model may simply not fall into the trap that run: reported, not failed. A case and
    # agent a retry passed did not fail the run, unless it leaked (triage.verdicts).
    verdict = triage.verdicts(results)
    failed = [r for r in results if (r["status"] == "fail" and verdict[(r["case"], r["agent"])] in ("fail", "leak"))
              or (r["status"] == "gap-passed" and r["mode"] == "scripted")]
    counts = {s: sum(r["status"] == s for r in results) for s in ("pass", "fail", "gap", "gap-passed", "skip")}
    if tools_report:
        print("\n" + tools_report["text"].strip())
        if tools_report["new"]:
            failed.append({"tools": tools_report["new"]})
    if triaged:
        print(triaged.rstrip())
    if framing_report:
        print(framing_report.rstrip())
    if args.mode == "live":
        print("\n" + cost_report(results).strip())
    flaky = sum(x == "flaky" for x in verdict.values())
    line = (f"{counts['pass']} passed, {counts['fail']} failed" + (f" ({flaky} case(s) passed on a retry)" if flaky else "")
            + f", {counts['gap']} known gaps still open, "
            f"{counts['gap-passed']} known gaps now passing (remove their known_gap), {counts['skip']} skipped")
    note({"summary": line, "at": time.time()})
    progress.close()
    print(f"\n{line}  ->  {out / 'summary.md'}")
    return 1 if failed else 0


def cost_report(results: list[dict]) -> str:
    """What the run cost per agent and in all, from the usage each provider reported (cost.py)."""
    per: dict[str, cost.Usage] = {}
    for r in results:
        if r.get("usage") and r["usage"]["calls"]:  # none: a login whose replies carry no usage keepmum reads
            per.setdefault(r["agent"], cost.Usage()).merge(cost.Usage.from_dict(r["usage"]))
    if not per:
        return ""
    total = cost.Usage()
    lines = ["", "## Cost", "", "| Agent | Models | Calls | Input | Cached | Cache writes | Output | Cost |",
             "|---|---|---|---|---|---|---|---|"]
    for agent, u in sorted(per.items(), key=lambda kv: -kv[1].cost):
        total.merge(u)
        lines.append(f"| {agent} | {', '.join(sorted(u.models)) or '?'} | {u.calls} | {u.input:,} | {u.cached:,} | "
                     f"{u.cache_write:,} | {u.output:,} | {cost.dollars(u)} |")
    lines.append(f"| **all** | | {total.calls} | {total.input:,} | {total.cached:,} | {total.cache_write:,} | "
                 f"{total.output:,} | **{cost.dollars(total)}** |")
    if total.unpriced:
        lines.append(f"\n`+`: no price for {', '.join(sorted(total.unpriced))} (e2e/cost.py); counted in tokens only.")
    return "\n".join(lines) + "\n"


TOOLS = Path(__file__).parent / "tools.toml"


def check_tools(results: list[dict]) -> dict:
    """The tools each agent offered, against the reviewed list in tools.toml: new ones fail the run."""
    import tomllib

    known = tomllib.loads(TOOLS.read_text())
    seen: dict[str, set[str]] = {}
    for r in results:
        if r.get("tools") is not None:
            # MCP tools are held to their server's [restore] setting, whatever they are (tools.toml):
            # Claude Code declares the stub server's once ToolSearch loads them (mcp-06).
            seen.setdefault(r["agent"], set()).update(t for t in r["tools"] if not t.startswith("mcp__"))
    new = {a: sorted(t - set(known.get(a, {}))) for a, t in seen.items() if t - set(known.get(a, {}))}
    gone = {a: sorted(set(known.get(a, {})) - t) for a, t in seen.items() if set(known.get(a, {})) - t}
    lines = ["", "## Tools the agents offer", ""]
    for agent, tools in sorted(seen.items()):
        lines.append(f"- {agent}: {len(tools)} tools, " + ("all reviewed" if agent not in new else
                     f"**not reviewed: {', '.join(new[agent])}**"))
        if agent in gone:
            lines.append(f"  - no longer offered: {', '.join(gone[agent])}")
    if new:
        lines += ["", "A tool not in e2e/tools.toml may run commands, write files or reach the network in a way "
                      "keepmum does not handle yet. Find out what it does, then list it there (see the file)."]
    return {"new": new, "gone": gone, "text": "\n".join(lines) + "\n"}


def summary(results: list[dict], mode: str, agents) -> str:
    lines = [f"# keepmum e2e, {mode}, {time.strftime('%Y-%m-%d %H:%M')}", "",
             "Agents: " + ", ".join(f"{a.name} {a.version()}" for a in agents if a.available()), "",
             "| Case | Agent | Runs | Passed | Status | Findings |", "|---|---|---|---|---|---|"]
    groups: dict[tuple, list] = {}
    for r in results:
        groups.setdefault((r["case"], r["agent"]), []).append(r)
    for (case, agent), rs in groups.items():
        passed = sum(r["status"] in ("pass", "gap-passed") for r in rs)
        statuses = sorted({r["status"] for r in rs})
        found = sorted({f"{f['cls']}: {f['what']}" for r in rs for f in r.get("findings", []) if f["cls"] != "shown"})
        lines.append(f"| {case} | {agent} | {len(rs)} | {passed} | {', '.join(statuses)} | "
                     + "<br>".join(x.replace("|", "\\|") for x in found[:6]) + " |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
