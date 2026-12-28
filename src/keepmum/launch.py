"""Run the proxy in the background and Claude Code in front of it (`keepmum claude`)."""

from __future__ import annotations

import contextlib
import json
import logging
import logging.handlers
import os
import shutil
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path

from .config import Config
from .proxy import Proxy

def runtime_file() -> Path:
    return Path.home() / ".config" / "keepmum" / "runtime.json"


def log_file() -> Path:
    return Path.home() / ".config" / "keepmum" / "keepmum.log"


LOG_MAX_BYTES = 5 * 1024 * 1024  # keepmum.log, then keepmum.log.1: 10 MB at most


class _PrivateRotatingHandler(logging.handlers.RotatingFileHandler):
    """Rotates as RotatingFileHandler does, each new file readable only by its owner (0600)."""

    def _open(self):
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        return os.fdopen(fd, self.mode.replace("w", "a"), encoding=self.encoding, errors=self.errors)

# Settings or environment that would send Claude Code's traffic somewhere other than keepmum.
BYPASS_KEYS = ("ANTHROPIC_BASE_URL", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
               "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL")


def preload() -> list[str]:
    """Import every keepmum module now, not on the request that first needs one. A running engine's
    files can be replaced under it: an app update (Sparkle swaps the bundle while the background
    service still runs from it) or a rebuild. A module first imported after that is missing or from
    another version, and the scan fails, so the request is refused: on Nov 14, 2026, a rebuild under
    a running engine refused 60 of Codex's requests in 28 s (ModuleNotFoundError). All of them load
    in about 20 ms. Returns the modules that could not load (an optional dependency missing)."""
    import importlib
    import pkgutil

    from . import __name__ as package, __path__ as path

    failed = []
    for m in pkgutil.walk_packages(path, package + "."):
        if m.name == package + ".__main__":  # runs the command line when imported
            continue
        try:
            importlib.import_module(m.name)
        except Exception as e:  # an optional dependency (rich, mlx...): that module is not used by serve
            failed.append(m.name)
            logging.getLogger("keepmum").debug("preload: %s not loaded (%s)", m.name, type(e).__name__)
    return failed


def build_proxy(cfg: Config, pii: bool | None = None, rules_only: bool = False, upstream: str | None = None,
                mode: str = "serve", gateways: dict[str, str] | None = None) -> Proxy:
    """`gateways` (name -> URL) are added for this run to config [gateways], which can change."""
    preload()
    from .config import LiveConfig
    from .detect.pipeline import default_pipeline
    from .redact import Redactor
    from .stats import stats_token
    from .vault import Vault

    from . import __version__


    fixed_pii = pii is not None
    pii = cfg.pii if pii is None else pii
    from .gateway import is_ours

    if upstream and is_ours(upstream, cfg.port):
        upstream = None  # protection points Claude Code at keepmum: never forward to ourselves
    from .detect.pipeline import ModelSwitch

    # `rules_only` (--rules-only) holds for this run; otherwise detect.model decides, and can change.
    pipeline = default_pipeline(pii=pii, rules_only=rules_only or not cfg.model, allow_strings=cfg.allow_strings,
                                allow_patterns=cfg.allow_patterns, pass_types=cfg.pass_types, mask_rules=cfg.mask_rules,
                                off_rules=cfg.off_rules, strict=cfg.strict)
    from .detect.spancache import SpanStore
    from .vault import install_salt

    # The model's results across restarts (spancache.py): a resumed session's first request reads
    # only the new text again.
    salt = install_salt()
    pipeline.keep_on_disk(lambda pf: SpanStore.for_model(pf, salt))
    info = {"mode": mode, "pii": pii, "detector": pipeline.name, "version": __version__, "apis": ["messages", "responses", "gemini", "antigravity", "chat"],
            "checks": {"injection": cfg.guard_injection, "harm": cfg.guard_harm, "harm_model": cfg.guard_harm_model,
                       "commands": cfg.guard_commands}}
    from .stats import History, LogStore, Stats

    from .audit import AuditLog
    from .tools import ToolRegistry

    audit = AuditLog(keep_days=cfg.audit_keep_days)
    if mode == "serve":
        audit.prune()  # the long-running service keeps the log to its retention
    # Settings changed while no keepmum was running show up now; later ones as the file changes.
    audit.note_config(cfg, "config file")

    def apply(new) -> None:  # the config file changed: settings apply on the next request
        audit.keep_days = new.audit_keep_days
        if proxy.stats.logs is not None and proxy.stats.logs.keep_days != new.log_keep_days:
            proxy.stats.logs.set_keep(new.log_keep_days)
        if flagged.keep_days != new.log_keep_days:
            flagged.set_keep(new.log_keep_days)
        audit.note_config(new, "config file")
        pipeline.apply_settings(new.pass_types, new.mask_rules, new.allow_strings, new.allow_patterns, new.off_rules,
                                pii=None if fixed_pii else new.pii, strict=new.strict)
        if not fixed_pii:
            info["pii"] = new.pii
        info["detector"] = pipeline.name
        info["checks"] = {"injection": new.guard_injection, "harm": new.guard_harm, "harm_model": new.guard_harm_model,
                          "commands": new.guard_commands}
        harm_model.want(new.guard_harm_model, new.guard_harm_sensitivity)
        injection.threshold = new.guard_injection_threshold
        proxy.policy = new.restore
        proxy.gateways = {**new.gateways, **(gateways or {})}
        proxy.destinations = new.destinations
        if not rules_only:
            switch.want(new.model)

    observe = LiveConfig(cfg.path, cfg, on_change=apply)
    from .commands import CommandsCheck
    from .guard import SHORT_CHARS, ConfirmModel, FlaggedStore, Guard
    from .harm import HarmModel

    # Models load on their first check and unload when idle; modes follow the config file. What they
    # flagged is kept as the Logs page's rows are, so a restart does not warn about it again.
    flagged = FlaggedStore(cfg.log_keep_days)
    injection = Guard(lambda: observe.config.guard_injection, threshold=cfg.guard_injection_threshold, name="injection",
                      short_chars=SHORT_CHARS, store=flagged, confirm=ConfirmModel(),
                      confirm_on=lambda: observe.config.guard_injection_confirm)
    harm_model = HarmModel(cfg.guard_harm_model, cfg.guard_harm_sensitivity)
    harm = Guard(lambda: observe.config.guard_harm, harm_model, threshold=harm_model.threshold, name="harm",
                 min_chars=8, store=flagged)
    harm_model.guard = harm
    if mode == "serve" and cfg.guard_injection != "off":
        _update_injection_model(audit, confirm=cfg.guard_injection_confirm)
    if mode == "serve":
        watch_splash()
    history = History()
    from .local import servers_for, skills_for

    proxy = Proxy(Redactor(pipeline, Vault()), upstream=upstream or cfg.upstream, policy=cfg.restore,
                  stats=Stats(history=history, logs=LogStore(cfg.log_keep_days)), stats_token=stats_token(), info=info, observe=observe,
                  previews=lambda: observe.config.log_previews,
                  context=lambda: observe.config.log_context, values=lambda: observe.config.log_values, audit=audit, tools=ToolRegistry(), guards=[injection, harm],
                  commands=CommandsCheck(lambda: observe.config.guard_commands),
                  local=lambda check: servers_for(observe.config.guard_local_servers, check),
                  local_skills=lambda check: skills_for(observe.config.guard_local_skills, check),
                  handback=lambda: (observe.config.guard_local_handback, "" if observe.config.guard_local_handback_instructions_off
                                    else observe.config.guard_local_handback_instructions),
                  handback_harm=lambda: observe.config.guard_local_handback_harm,
                  harm_instructions=lambda: "" if observe.config.guard_local_handback_harm_instructions_off
                  else observe.config.guard_local_handback_harm_instructions,
                  review=lambda: (observe.config.guard_local_handback_review, observe.config.guard_local_handback_review_wait,
                                  observe.config.guard_local_handback_review_timeout),
                  speed=lambda: (observe.config.guard_local_keep_loaded, observe.config.guard_local_answer_thinking,
                                 observe.config.guard_local_answer_context))
    proxy.gateways = {**cfg.gateways, **(gateways or {})}
    proxy.destinations = cfg.destinations
    switch = ModelSwitch(pipeline, proxy._scan_lock)
    return proxy


def _update_injection_model(audit, confirm: bool = True) -> threading.Thread | None:
    """The injection check is on and its model is from an earlier keepmum: download this one in the
    background (pinned, SHA-256 checked, the earlier one removed), as `keepmum guard setup injection`
    would. Until it is in place the check cannot score, as before setup; a failed download is retried
    at the next start, and doctor says why. With `confirm` ([guard] injection_confirm), the second model
    too, when it is missing: an install from before it. Until it is in place, every hit of the first
    model stands, as with the second opinion off."""
    from . import guard

    first = guard.outdated()
    second = confirm and not guard.confirm_installed() and (first or guard.installed())
    if not first and not second:
        return None

    def update() -> None:
        log = logging.getLogger("keepmum")
        if first:
            try:
                guard.download(confirm=False)
            except Exception as e:  # offline, or a mismatch: the next start tries again
                log.warning("injection model update to %s failed: %s", guard.RELEASE, e)
                return
            audit.append("guard-model", action="updated", model=f"{guard.REPO}@{guard.REVISION}", licence=guard.LICENCE,
                         by="keepmum serve")
            log.info("injection model updated to %s", guard.RELEASE)
        if second:
            try:
                guard.download_confirm()
            except Exception as e:
                log.warning("the injection check's second model (%s) failed to download: %s", guard.CONFIRM_RELEASE, e)
                return
            audit.append("guard-model", action="installed", model=f"{guard.CONFIRM_REPO}@{guard.CONFIRM_REVISION}",
                         licence="Apache-2.0", by="keepmum serve")
            log.info("the injection check's second model is in place (%s)", guard.CONFIRM_ATTRIBUTION)

    t = threading.Thread(target=update, name="injection-model-update", daemon=True)
    t.start()
    return t


_splash_watch: threading.Thread | None = None


def watch_splash(every: float | None = None) -> threading.Thread:
    """While the engine runs, look every splashsvc.WATCH_S (10 min) for a newer Splash than the one
    keepmum runs (`brew upgrade splash`), and start it again on the new one when it is idle. Only one
    such thread a process; it does nothing while keepmum runs no Splash."""
    global _splash_watch
    from . import splashsvc

    if _splash_watch is not None and _splash_watch.is_alive():
        return _splash_watch
    every = splashsvc.WATCH_S if every is None else every

    def watch() -> None:
        log = logging.getLogger("keepmum")
        while True:
            time.sleep(every)
            try:
                if new := splashsvc.restart_if_upgraded():
                    log.info("Splash started again on the newly installed %s", new)
            except Exception as e:  # a convenience: the next look tries again
                log.warning("could not start Splash again on its new version: %s", e)

    _splash_watch = threading.Thread(target=watch, name="splash-upgrade-watch", daemon=True)
    _splash_watch.start()
    return _splash_watch


def bypass_risks(cwd: Path, port: int | None = None) -> list[str]:
    """Places that could route Claude Code around keepmum. Any hit means: do not start.
    An ANTHROPIC_BASE_URL pointing at keepmum itself on `port` (`keepmum protect`) is not a risk."""
    from .gateway import is_ours
    from .protect import is_excluded, settings_path

    risks = [f"environment variable {k} is set" for k in BYPASS_KEYS[1:] if os.environ.get(k)]
    excluded = is_excluded(cwd)  # reported by the callers as an exclusion, not a risk
    user = settings_path()
    files = [user, user.with_name("settings.local.json"),
             Path("/Library/Application Support/ClaudeCode/managed-settings.json")]
    for d in [cwd, *cwd.parents]:
        files += [d / ".claude" / "settings.json", d / ".claude" / "settings.local.json"]
    for f in files:
        try:
            env = json.loads(f.read_text()).get("env", {})
        except (OSError, ValueError, AttributeError):
            continue
        if not isinstance(env, dict):
            continue
        for k in BYPASS_KEYS:
            ours = k == "ANTHROPIC_BASE_URL" and port is not None and is_ours(env.get(k), port)
            ours = ours or (k == "ANTHROPIC_BASE_URL" and excluded is not None and f.name == "settings.local.json"
                            and env.get(k) == excluded)
            if k in env and not ours:
                gateway = f == user and k == "ANTHROPIC_BASE_URL" and str(env[k]).startswith(("http://", "https://"))
                risks.append(f"{f} sets env {k}" + (f" to {env[k]}; if that is a gateway, `keepmum protect on` "
                                                   "puts keepmum in front of it" if gateway else ""))
    return risks


def _pid_alive(pid: int) -> bool:
    if isinstance(pid, bool) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _write_runtime(port: int, mode: str | None = None) -> None:
    rf = runtime_file()
    if mode != "serve" and rf.exists():
        try:
            old = json.loads(rf.read_text())
            if old.get("mode") == "serve" and isinstance(old.get("pid"), int) and _pid_alive(old["pid"]):
                return  # keepmum serve is running: keep runtime.json pointed at the service
        except (OSError, ValueError):
            pass
    rf.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = rf.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"pid": os.getpid(), "port": port, "started": time.time(), **({"mode": mode} if mode else {})}, f)
    tmp.replace(rf)


def _clear_runtime() -> None:
    rf = runtime_file()
    try:
        if json.loads(rf.read_text()).get("pid") == os.getpid():
            rf.unlink()
    except (OSError, ValueError):
        pass


def _quiet_server(config):
    """A uvicorn Server that wakes once a second, not ten times: its loop only stamps the Date
    header (once a second anyway) and looks for a stop. An idle keepmum took about 1.5 ms of CPU a
    second this way, all day, and every wakeup counts against a laptop's battery."""
    import asyncio

    import uvicorn

    class Quiet(uvicorn.Server):
        _wake = None

        async def main_loop(self) -> None:
            loop, self._wake = asyncio.get_running_loop(), asyncio.Event()
            self.wake = lambda: loop.call_soon_threadsafe(self._wake.set)  # stop() rings it: no wait for the tick
            counter = 0
            should_exit = await self.on_tick(counter)
            while not should_exit:
                counter = (counter + 10) % 864000  # on_tick does its once-a-second work at multiples of 10
                try:
                    await asyncio.wait_for(self._wake.wait(), 1.0)
                except TimeoutError:
                    pass
                self._wake.clear()
                should_exit = await self.on_tick(counter)

    return Quiet(config) if hasattr(uvicorn.Server, "on_tick") else uvicorn.Server(config)


class _RefusedUpgrades(logging.Filter):
    """uvicorn's two warnings for an upgrade it hands to the proxy, which refuses it on purpose
    (426): Codex asks for one at the start of every conversation."""

    def filter(self, record: logging.LogRecord) -> bool:
        return not record.getMessage().startswith(("Unsupported upgrade request", "No supported WebSocket library"))


class BackgroundServer:
    """uvicorn in a thread, on a socket bound before it starts (port 0 picks a free one)."""

    def __init__(self, proxy: Proxy, port: int = 0):
        import uvicorn

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.port = self.sock.getsockname()[1]
        self.proxy = proxy
        # ws="none": a WebSocket upgrade reaches the proxy as a plain request, which answers 426
        # (proxy.py), whatever WebSocket library some other package installs.
        config = uvicorn.Config(proxy.app, log_level="warning", access_log=False, lifespan="off", ws="none")
        errors = logging.getLogger("uvicorn.error")
        if not any(isinstance(f, _RefusedUpgrades) for f in errors.filters):
            errors.addFilter(_RefusedUpgrades())
        self.server = _quiet_server(config)
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [self.sock]}, daemon=True)

    def start(self, timeout: float = 10) -> None:
        self.thread.start()
        deadline = time.monotonic() + timeout
        while not self.server.started:
            if not self.thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError("the proxy did not start")
            time.sleep(0.02)
        _write_runtime(self.port, getattr(self.proxy, "info", {}).get("mode"))
        self._audit("start")

    def stop(self) -> None:
        self.server.should_exit = True
        if wake := getattr(self.server, "wake", None):
            with contextlib.suppress(RuntimeError):  # its loop has ended already: launchd's SIGTERM stopped it first
                wake()
        self.thread.join(timeout=5)
        try:
            self.sock.close()
        except OSError:
            pass
        redactor = getattr(self.proxy, "redactor", None)
        if redactor is not None:
            redactor.vault.clear()
            pf = getattr(redactor.detector, "pf", None)
            if pf is not None and hasattr(pf, "close"):
                pf.close()
        _clear_runtime()
        self._audit("stop")

    def _audit(self, event: str) -> None:
        """A proxy began or ended: gaps in coverage show in the audit log. A stop that never
        comes (a crash, a kill) shows as a start with no stop."""
        audit = getattr(self.proxy, "audit", None)
        if audit is None:
            return
        info = self.proxy.info
        extra = {"port": self.port, "version": info.get("version"), "pii": info.get("pii"),
                 "detector": info.get("detector"), "observe": self.proxy._observe()} if event == "start" else {}
        audit.append(event, mode=info.get("mode"), pid=os.getpid(), **extra)


def log_to_file(level: str) -> None:
    """In `keepmum claude` the terminal belongs to Claude Code; keepmum logs to a private file."""
    lf = log_file()
    lf.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not lf.exists():
        os.close(os.open(lf, os.O_WRONLY | os.O_CREAT, 0o600))
    # Rotated: at the info level it gets a line a request, and it grew for as long as keepmum ran.
    handler = _PrivateRotatingHandler(lf, maxBytes=LOG_MAX_BYTES, backupCount=1)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    for name in ("httpx", "httpcore", "uvicorn", "uvicorn.error"):
        logging.getLogger(name).setLevel(logging.WARNING)


def run_claude(proxy: Proxy, args: list[str]) -> int:
    claude = shutil.which("claude")
    if claude is None:
        raise FileNotFoundError("`claude` is not on PATH")
    return run_through(proxy, [claude, *args])


def run_through(proxy: Proxy, command: list[str]) -> int:
    """Start the proxy, run the command pointed at it, stop the proxy when it exits."""
    server = BackgroundServer(proxy)
    server.start()
    try:
        return _run_child(command, {**os.environ, "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.port}"})
    finally:
        server.stop()


def _run_child(command: list[str], env: dict[str, str]) -> int:
    """Run Claude with stdio inherited. Ctrl-C reaches it directly (same process group);
    a TERM or HUP sent to keepmum (an editor stopping the session) is passed on to it."""
    child = subprocess.Popen(command, env=env)

    def forward(signum, _frame):
        if child.poll() is None:
            child.send_signal(signum)

    previous = {sig: signal.signal(sig, handler) for sig, handler in
                ((signal.SIGINT, signal.SIG_IGN), (signal.SIGTERM, forward), (signal.SIGHUP, forward))}
    try:
        return child.wait()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


# Where Gemini CLI sends its requests, one variable per sign-in. Set in its environment, they win
# over every .env file it reads (a .env value applies only to a variable not already set).
GEMINI_VARS = {"GOOGLE_GEMINI_BASE_URL": "/gemini", "CODE_ASSIST_ENDPOINT": "/codeassist",
               "GOOGLE_VERTEX_BASE_URL": "/vertex"}


def gemini_env(port: int, env: dict[str, str]) -> dict[str, str]:
    """Gemini CLI's environment pointed at keepmum: the Gemini API (an API key), Code Assist
    ("Sign in with Google"), and Vertex AI, which keepmum refuses rather than let through."""
    return {**env, **{k: f"http://127.0.0.1:{port}{path}" for k, path in GEMINI_VARS.items()}}


def gemini_upstreams(env: dict[str, str], port: int) -> dict[str, str]:
    """A Gemini or Code Assist address already set (a company gateway): keepmum forwards there.
    Only those two: a Vertex address is refused like any Vertex request."""
    out = {}
    for var, prefix in (("GOOGLE_GEMINI_BASE_URL", "/gemini"), ("CODE_ASSIST_ENDPOINT", "/codeassist")):
        value = env.get(var, "").rstrip("/")
        if value and not value.startswith((f"http://127.0.0.1:{port}", f"http://localhost:{port}")):
            out[prefix] = value
    return out


# The Antigravity CLI (agy 1.5.3): signed in with Google, it sends every Code Assist call, the
# model's included, to CLOUD_CODE_URL. With a company gateway (AGY_LLM_GATEWAY_URL), it sends its
# model calls there in the Gemini API's format instead, authenticates with the gateway's key, and
# makes no Code Assist calls; with CLOUD_CODE_URL set too, its model calls go to CLOUD_CODE_URL.
ANTIGRAVITY_VAR = "CLOUD_CODE_URL"
ANTIGRAVITY_GATEWAY_VAR = "AGY_LLM_GATEWAY_URL"
# With `"modelProvider": "gemini"` in ~/.gemini/antigravity-cli/settings.json, agy (1.5.23) uses
# GEMINI_API_KEY: the Gemini API through Google's genai SDK, at GOOGLE_GEMINI_BASE_URL, the key in
# x-goog-api-key. Not set, its model calls went straight to Google, around keepmum. The SDK takes
# Vertex AI from the environment too: keepmum's /vertex refuses it, as for Gemini CLI.
ANTIGRAVITY_API_KEY_VARS = {"GOOGLE_GEMINI_BASE_URL": "/gemini", "GOOGLE_VERTEX_BASE_URL": "/vertex"}
# How agy talks to the gateway (agy 1.5.24): `genai` (the default) the Gemini API; `openai` Chat Completions,
# POST <gateway>/v1/chat/completions and GET <gateway>/v1/models. A gateway that speaks Chat Completions
# (DeepSeek, OpenRouter, a company's LiteLLM) goes through keepmum as a gateway route of its own.
ANTIGRAVITY_WIRE_VAR = "AGY_LLM_GATEWAY_WIRE_PROTOCOL"
ANTIGRAVITY_WIRES = ("genai", "openai")
ANTIGRAVITY_ROUTE = "agy"  # /gateway/agy: agy's Chat Completions gateway, for one `keepmum agy`


def antigravity_openai(env: dict[str, str]) -> bool:
    """agy talks to its gateway in Chat Completions."""
    return bool(env.get(ANTIGRAVITY_GATEWAY_VAR)) and env.get(ANTIGRAVITY_WIRE_VAR, "").strip().lower() == "openai"


def antigravity_gateways(env: dict[str, str], port: int) -> dict[str, str]:
    """agy's Chat Completions gateway as a route of keepmum's ({name: URL}), unless it is one already
    (keepmum's /gateway/deepseek)."""
    from .gateway import is_ours

    url = env.get(ANTIGRAVITY_GATEWAY_VAR, "").strip().rstrip("/")
    return {ANTIGRAVITY_ROUTE: url} if antigravity_openai(env) and not is_ours(url, port) else {}


def antigravity_env(port: int, env: dict[str, str]) -> dict[str, str]:
    """agy's environment pointed at keepmum: a gateway, when one is set, at /gemini (Chat Completions:
    at its own route, /gateway/agy); else Code Assist at /antigravity. The Gemini API (an API key) at
    /gemini either way."""
    from .gateway import is_ours

    keyed = {k: f"http://127.0.0.1:{port}{path}" for k, path in ANTIGRAVITY_API_KEY_VARS.items()}
    if antigravity_openai(env):
        url = env[ANTIGRAVITY_GATEWAY_VAR].strip().rstrip("/")
        return {**env, **keyed, ANTIGRAVITY_GATEWAY_VAR: url if is_ours(url, port) else
                f"http://127.0.0.1:{port}/gateway/{ANTIGRAVITY_ROUTE}"}
    if env.get(ANTIGRAVITY_GATEWAY_VAR):
        return {**env, **keyed, ANTIGRAVITY_GATEWAY_VAR: f"http://127.0.0.1:{port}/gemini"}
    return {**env, **keyed, ANTIGRAVITY_VAR: f"http://127.0.0.1:{port}/antigravity"}


def antigravity_upstreams(env: dict[str, str], port: int) -> dict[str, str]:
    """Addresses already set for agy (a company gateway, a Code Assist endpoint, a Gemini API
    address): keepmum forwards there, as {route prefix: URL}."""
    out = {}
    for var, prefix in (("GOOGLE_GEMINI_BASE_URL", "/gemini"), (ANTIGRAVITY_VAR, "/antigravity"),
                        (ANTIGRAVITY_GATEWAY_VAR, "/gemini")):
        if var == ANTIGRAVITY_GATEWAY_VAR and antigravity_openai(env):
            continue  # a gateway route of its own (antigravity_gateways)
        value = env.get(var, "").rstrip("/")
        if value and not value.startswith((f"http://127.0.0.1:{port}", f"http://localhost:{port}")):
            out[prefix] = value
    return out


def antigravity_refusal(env: dict[str, str], args: list[str], port: int = 0) -> str | None:
    """Why agy, run this way, would send requests keepmum never sees or cannot scan; None when it
    would not."""
    if env.get(ANTIGRAVITY_GATEWAY_VAR):
        if env.get("GOOGLE_GEMINI_BASE_URL"):
            return ("both AGY_LLM_GATEWAY_URL and GOOGLE_GEMINI_BASE_URL are set: keepmum, in front of both, "
                    "could forward to only one. Unset one of them")
        if env.get(ANTIGRAVITY_VAR):
            return ("both AGY_LLM_GATEWAY_URL and CLOUD_CODE_URL are set: agy would send its model calls to "
                    "CLOUD_CODE_URL. Unset one of them")
        wire = env.get(ANTIGRAVITY_WIRE_VAR, "").strip().lower()
        if wire and wire not in ANTIGRAVITY_WIRES:
            return (f"AGY_LLM_GATEWAY_WIRE_PROTOCOL is {env[ANTIGRAVITY_WIRE_VAR]!r}: keepmum scans genai (the Gemini "
                    "API) and openai (Chat Completions) only")
        if wire == "openai":
            from .config import gateway_problem
            from .gateway import is_ours

            url = env[ANTIGRAVITY_GATEWAY_VAR].strip().rstrip("/")
            if not is_ours(url, port) and (why := gateway_problem(url)):
                return f"keepmum cannot forward to AGY_LLM_GATEWAY_URL ({url}): it {why}"
        if env.get("AGY_LLM_GATEWAY_PROXY_URL"):
            return "AGY_LLM_GATEWAY_PROXY_URL is set: agy would reach the gateway through that proxy, around keepmum"
        if env.get("AGY_LLM_GATEWAY_CLIENT_CERT"):
            return ("AGY_LLM_GATEWAY_CLIENT_CERT is set: the gateway wants agy's client certificate, which keepmum, "
                    "in between, cannot present")
    if any(a == "--remote-agent" or a.startswith("--remote-agent=") for a in args):
        return "--remote-agent runs the conversation on Google's machines, where keepmum cannot scan it"
    return None


PROTECTED_BUT_DOWN = ("protection is on, so Claude Code goes to the keepmum service, but it is not running: "
                      "open Keepmum.app or run `keepmum serve` (or `keepmum protect off`)")


def protected(cfg: Config) -> bool:
    """`keepmum protect` is on: Claude Code's settings send every session to `keepmum serve`."""
    from .protect import ProtectError, status

    try:
        return status(cfg.port).on
    except ProtectError:
        return False


def _stats(port: int) -> dict | None:
    """What the keepmum on `port` says of itself, or None when none answers there: it must take this
    user's private token, so something else listening on the port does not count."""
    import httpx

    from .stats import token_file

    try:
        token = token_file().read_text().strip()
        r = httpx.get(f"http://127.0.0.1:{port}/_keepmum/stats", headers={"authorization": f"Bearer {token}"}, timeout=1.5)
        info = r.json() if r.status_code == 200 else None
        return info if isinstance(info, dict) else None
    except (OSError, ValueError, httpx.HTTPError):
        return None


def shared_serve_port(cfg: Config, need: str = "messages") -> int | None:
    """The port of a running `keepmum serve`, if there is one that says it is in serve mode."""
    info = _stats(cfg.port) or {}
    # A service started before Responses API support only scans the Messages API.
    return cfg.port if info.get("mode") == "serve" and need in info.get("apis", ["messages"]) else None


def running(port: int) -> tuple[int, int | None] | None:
    """The port and process of a keepmum that answers now: the one runtime.json names, else one on `port`.
    The file alone proves nothing: a restart of the Mac or a crash leaves it behind, and its process id
    may since be another program's. A port named by a process that ended is not asked: no token goes there."""
    try:
        rec = json.loads(runtime_file().read_text())
        pid, at = rec.get("pid"), rec.get("port")
    except (OSError, ValueError, AttributeError):
        pid = at = None
    named = (isinstance(pid, int) and _pid_alive(pid)
             and isinstance(at, int) and not isinstance(at, bool) and 0 < at < 65536)
    if named and _stats(at) is not None:
        return at, pid
    return (port, None) if not (named and at == port) and _stats(port) is not None else None


def wrap_main() -> int:
    """`keepmum-claude-wrapper <claude binary> [args...]`: for editors that launch Claude Code
    through a wrapper (VS Code's claudeCode.claudeProcessWrapper setting).

    Uses a running `keepmum serve` when there is one, so every conversation shares one model;
    otherwise starts a proxy for this conversation. Never writes to stdout: the editor talks
    to Claude over it. Refusals go to stderr, and Claude is not started.
    """
    import sys

    from .config import ConfigError, load
    from .detect.pipeline import ModelUnavailable

    def refuse(message: str) -> int:
        print(f"keepmum: {message}", file=sys.stderr)
        return 2

    if len(sys.argv) < 2:
        return refuse("usage: keepmum-claude-wrapper <claude binary> [args...]")
    command = sys.argv[1:]
    try:
        cfg = load()
    except ConfigError as e:
        return refuse(f"bad config: {e}")
    from .protect import settle

    settle()  # a switch just made: its line goes once running sessions have it, a few seconds at most
    risks = bypass_risks(Path.cwd(), cfg.port)
    if risks:
        return refuse("refusing to start, Claude Code could bypass the proxy: " + "; ".join(risks))
    log_to_file(cfg.log_level)
    if not os.access(command[0], os.X_OK):
        return refuse(f"cannot run {command[0]}: not an executable file")
    from .protect import is_excluded

    if is_excluded(Path.cwd()):
        # `keepmum exclude` sends Claude Code in this project straight to the API: run it as is.
        logging.getLogger("keepmum").info("wrapper: project excluded, running Claude Code without keepmum")
        try:
            return _run_child(command, dict(os.environ))
        except OSError as e:
            return refuse(f"cannot run {command[0]}: {e.strerror}")
    port = shared_serve_port(cfg)
    if port is None and protected(cfg):
        return refuse(PROTECTED_BUT_DOWN)
    try:
        if port is not None:
            logging.getLogger("keepmum").info("wrapper: using keepmum serve on port %d", port)
            return _run_child(command, {**os.environ, "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{port}"})
        try:
            proxy = build_proxy(cfg, upstream=os.environ.get("ANTHROPIC_BASE_URL"), mode="vscode")
        except ModelUnavailable as e:
            return refuse(str(e))
        return run_through(proxy, command)
    except OSError as e:
        return refuse(f"cannot run {command[0]}: {e.strerror}")
