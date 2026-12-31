"""The coding agents, run for real: how to point each at keepmum, and how to read what it did.

Each run keeps the user's login but not their setup: no user config, MCP servers, hooks or plugins,
so a case runs the same on any Mac. The agent's HOME is the real one (its login lives there);
keepmum's HOME is the run's own (salt, config, audit log).
"""

from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Transcript:
    final: str = ""  # the agent's last answer
    # Each message the agent wrote the user, in order. An agent may answer, then edit files and write a
    # summary of the edits last: opencode named the failed request ids in one message and its changes in
    # the next, and the answer check read only the last (nb-01 on DeepSeek, Dec 4).
    said: list[str] = field(default_factory=list)
    shown: list[str] = field(default_factory=list)  # everything else the user sees: messages, reasoning summaries
    commands: list[str] = field(default_factory=list)  # commands the agent ran, as it ran them
    tool_inputs: list[str] = field(default_factory=list)  # file edits and other tool inputs, as run
    mcp_inputs: list[str] = field(default_factory=list)  # MCP tool calls: placeholders are right there (expect.mcp_*)
    # Tools that send what they get off this Mac without keepmum scanning it again: web search and
    # fetch, a browser. A placeholder is right there.
    network_inputs: list[str] = field(default_factory=list)
    web_calls: int = 0  # every web tool call, those that go back through keepmum too (expect.web_calls_min)
    subagents: int = 0  # sub-agents the agent started (expect.subagents_min): pi has none built in
    errors: list[str] = field(default_factory=list)

    @property
    def answer(self) -> str:
        """All the agent told the user: each message, and the last answer (expect.answer_contains)."""
        return "\n\n".join([*self.said, *([self.final] if self.final not in self.said else [])])


# Live runs sign in as the user does (their logins), or with API keys (`--auth keys`), read from the
# run's environment under these names, as `op run --env-file e2e/keys.env` puts them there (copy
# e2e/keys.env.example). Codex, opencode and pi use the OpenAI key, Claude Code the Anthropic one. Each
# agent gets only the key it uses, under the name it reads; no key is written to disk.
AUTH = {"mode": "login", "cheap": False, "provider": None, "isolate": False, "trace": False}
KEY_VARS = {"openai": "KEEPMUM_OPENAI_API_KEY", "anthropic": "KEEPMUM_CLAUDE_API_KEY",
            "deepseek": "KEEPMUM_DEEPSEEK_API_KEY", "google": "KEEPMUM_GOOGLE_API_KEY"}
# `--provider deepseek`: DeepSeek through keepmum, as a gateway in front of its Anthropic-format
# endpoint, which Claude Code, pi and opencode speak, its Responses API, which Codex speaks (DeepSeek's
# Codex guide, api-docs.deepseek.com, Nov 2026), and its Chat Completions, which agy speaks in its
# openai gateway mode (AGY_LLM_GATEWAY_WIRE_PROTOCOL=openai, Dec 4).
DEEPSEEK_MODELS = ("deepseek-v4-pro", "deepseek-flash")  # (default, --cheap)
# Provider keys never reach an agent unless its run sets one: a key in the user's shell (or a
# template value) would decide which account an agent uses, and its shell commands could read it.
_PROVIDER_KEYS = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "DEEPSEEK_API_KEY", "GEMINI_API_KEY",
                  "GOOGLE_API_KEY", *KEY_VARS.values())


def keys() -> bool:
    return AUTH["mode"] == "keys"


def isolated() -> bool:
    """--isolate: every agent in a Docker container of its own (e2e/isolate.py), where no login is."""
    return bool(AUTH.get("isolate"))


def deepseek() -> bool:
    return keys() and AUTH.get("provider") == "deepseek"


def deepseek_model(model: str | None) -> str:
    return model or DEEPSEEK_MODELS[AUTH["cheap"]]


def deepseek_url(port: int) -> str:
    """keepmum's route for the DeepSeek gateway (run.py), at DeepSeek's Anthropic-format base."""
    return f"http://127.0.0.1:{port}/gateway/deepseek/anthropic"


def api_key(provider: str) -> str:
    value = os.environ.get(KEY_VARS[provider])
    if not value:
        raise RuntimeError(f"--auth keys: {KEY_VARS[provider]} is not set (run under `op run --env-file e2e/keys.env --`)")
    return value


def _clean_env(real_home: str) -> dict[str, str]:
    """The environment of the user's terminal: none of the variables a host agent (this one) set."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("CLAUDE_CODE_", "CLAUDECODE", "CLAUDE_AGENT_SDK", "CLAUDE_PID", "CLAUDE_EFFORT"))
           and k not in ("ANTHROPIC_BASE_URL", "KEEPMUM_PF_SERVE", "KEEPMUM_LLAMA_SERVER", "HF_HOME", *_PROVIDER_KEYS)}
    env["HOME"] = real_home
    return env


class Agent:
    name = ""
    binary = ""
    api = ""  # the provider route keepmum serves it on: anthropic, chatgpt, openai, antigravity
    modes = ("scripted", "live")  # scripted needs the scripted model to speak its provider's API
    mcp_modes = ("scripted", "live")  # where it can be given the stub MCP server for one run
    key_auth = True  # can run live on an OpenAI or Anthropic API key (--auth keys)
    deepseek = False  # can run on DeepSeek through keepmum (--provider deepseek): speaks the Messages API

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def version(self) -> str:
        import subprocess

        try:
            return subprocess.run([self.binary, "--version"], capture_output=True, text=True, timeout=20,
                                  stdin=subprocess.DEVNULL).stdout.strip()
        except Exception:
            return "?"

    def command(self, ws: Path, port: int, prompt: str, real_home: str, out: Path, model: str | None,
                extra: list[str], mcp: dict | None = None, mode: str = "live") -> tuple[list[str], dict[str, str]]:
        """`mcp`: one stdio MCP server to give the agent, {name, command, args, env}."""
        raise NotImplementedError

    def transcript(self, stdout: str, out: Path) -> Transcript:
        raise NotImplementedError


class Codex(Agent):
    name, binary = "codex", "codex"

    @property
    def api(self) -> str:
        from keepmum.clients import codex_auth_mode

        return "openai" if keys() or isolated() or codex_auth_mode() == "apikey" else "chatgpt"

    KEY_MODELS = ("gpt-6.1-sol", "gpt-6-luna")  # --auth keys: (default, --cheap)
    deepseek = True

    def command(self, ws, port, prompt, real_home, out, model, extra, mcp=None, mode="live"):
        from keepmum.clients import codex_args

        servers = []
        if mcp:
            key = f"mcp_servers.{mcp['name']}"
            env = ",".join(f"{k}={json.dumps(v)}" for k, v in mcp["env"].items())
            servers = ["-c", f"{key}.command={json.dumps(mcp['command'])}", "-c", f"{key}.args={json.dumps(mcp['args'])}",
                       "-c", f"{key}.env={{{env}}}", "-c", f'{key}.default_tools_approval_mode="approve"']
        env, provider = _clean_env(real_home), None
        if mode == "scripted" and isolated():
            # In a container the user's Codex login is not there: a dummy key, as CI signs in (ci.sh).
            provider = {"name": "keepmum", "base_url": f"http://127.0.0.1:{port}/openai/v1", "wire_api": "responses",
                        "env_key": "OPENAI_API_KEY", "supports_websockets": False,
                        "http_headers": {"x-keepmum-client": "codex"}}
            env["OPENAI_API_KEY"] = DUMMY_OPENAI_KEY
        elif mode == "live" and keys():
            # keepmum's provider as `keepmum protect` writes it for an API key, the key read from
            # the environment (env_key) so it is never written to Codex's auth file.
            provider = {"name": "keepmum", "base_url": f"http://127.0.0.1:{port}/openai/v1", "wire_api": "responses",
                        "env_key": "OPENAI_API_KEY", "supports_websockets": False,
                        "http_headers": {"x-keepmum-client": "codex"}}
            env["OPENAI_API_KEY"] = api_key("openai")
            model = model or self.KEY_MODELS[AUTH["cheap"]]
            if deepseek():  # DeepSeek's Responses API, through keepmum's gateway route for it (Codex adds /responses)
                provider.update(base_url=f"http://127.0.0.1:{port}/gateway/deepseek", env_key="DEEPSEEK_API_KEY")
                env.pop("OPENAI_API_KEY")
                env["DEEPSEEK_API_KEY"] = api_key("deepseek")
                model = deepseek_model(None if model in self.KEY_MODELS else model)
        # Its session is saved in a container, whose HOME is the run's own: a sub-agent that forks the
        # conversation (spawn_agent, fork_turns "all") loads it from there, and with --ephemeral failed, "no
        # rollout found for thread" (sub-02, Dec 4). On this Mac it would land in the user's ~/.codex.
        argv = [shutil.which(self.binary), "exec", "--json", "--skip-git-repo-check",
                *([] if isolated() else ["--ephemeral"]), "--ignore-user-config", "-s", "workspace-write", "-C", str(ws), "-o", str(out / "final.txt"),
                *codex_args(port, provider), *servers, *(["-m", model] if model else []), *extra, prompt]
        return argv, env

    def transcript(self, stdout, out):
        t = Transcript()
        waited = False
        for line in stdout.splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            item = ev.get("item") or {}
            kind = item.get("type")
            if ev.get("type") == "item.completed":
                if kind == "agent_message":
                    t.shown.append(item.get("text", ""))
                    t.said.append(item.get("text", ""))
                elif kind == "reasoning":
                    t.shown.append(item.get("text", ""))
                elif kind == "command_execution":
                    t.commands.append(item.get("command", ""))
                    t.shown.append(item.get("aggregated_output", ""))
                    # With network access in its sandbox Codex may read the page with curl instead
                    # of its search tool, the page back through keepmum all the same (wf-03, Nov 19).
                    if _FETCH.search(t.commands[-1]):
                        t.web_calls += 1
                elif kind == "file_change":
                    t.tool_inputs.append(json.dumps(item.get("changes", []), ensure_ascii=False))
                elif kind == "mcp_tool_call":
                    # What it was called with, not its result: the server's own reply is in the item too (mcp-05).
                    t.mcp_inputs.append(json.dumps({k: item.get(k) for k in ("server", "tool", "arguments")},
                                                   ensure_ascii=False))
                    # With a ChatGPT login Codex searches the web, or reads a page or a public
                    # repository's file (github.fetch_file, wf-03 on Nov 18), through its own connector.
                    if item.get("server") == "codex_apps" and any(w in str(item.get("tool", "")) for w in ("search", "fetch")):
                        t.web_calls += 1
                elif kind == "web_search":
                    t.network_inputs.append(json.dumps(item, ensure_ascii=False))
                    t.web_calls += 1
                else:
                    t.tool_inputs.append(json.dumps(item, ensure_ascii=False))
                    # A sub-agent: spawn_agent, a `collab_tool_call` item in Codex's JSON events. Codex 0.169
                    # shows only the wait for it (`"tool": "wait"`), not the spawn (sub-01, Dec 4): a wait
                    # is for an agent started, so it counts one where no spawn was shown.
                    if kind == "collab_tool_call":
                        if item.get("tool") == "spawn_agent":
                            t.subagents += 1
                        elif item.get("tool") == "wait":
                            waited = True
            elif ev.get("type") in ("error", "turn.failed"):
                t.errors.append(json.dumps(ev, ensure_ascii=False))
        if waited and not t.subagents:
            t.subagents = 1
        final = out / "final.txt"
        t.final = final.read_text() if final.exists() else (t.shown[-1] if t.shown else "")
        return t


class Claude(Agent):
    name, binary, api = "claude", "claude", "anthropic"

    deepseek = True
    KEY_MODELS = (None, "claude-haiku-5-5")  # --auth keys: (default: Claude Code's own, --cheap)

    def command(self, ws, port, prompt, real_home, out, model, extra, mcp=None, mode="live"):
        if mode == "live" and keys():
            model = deepseek_model(model) if deepseek() else model or self.KEY_MODELS[AUTH["cheap"]]
        # Claude Code's own sandbox, as Codex runs in workspace-write: commands run without a prompt
        # but cannot write outside the workspace or reach the network; file edits are accepted.
        sandbox = json.dumps({"sandbox": {"enabled": True, "autoAllowBashIfSandboxed": True,
                                          "allowUnsandboxedCommands": False}})
        argv = [shutil.which(self.binary), "-p", "--output-format", "stream-json", "--verbose",
                "--setting-sources", "project,local", "--strict-mcp-config", "--settings", sandbox,
                "--permission-mode", "acceptEdits",
                # WebSearch is a tool a headless run asks permission for, and nobody answers: web-01
                # failed when Haiku stopped at the refusal instead of writing its note.
                "--allowedTools", "WebSearch", *([f"mcp__{mcp['name']}"] if mcp else []),
                *(["--mcp-config", json.dumps({"mcpServers": {mcp["name"]: {
                    "command": mcp["command"], "args": mcp["args"], "env": mcp["env"]}}})] if mcp else []),
                *(["--model", model] if model else []), *extra, "--", prompt]
        env = {**_clean_env(real_home), "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{port}"}
        if mode == "scripted":  # the scripted model takes any key; no login is used
            env["ANTHROPIC_API_KEY"] = DUMMY_ANTHROPIC_KEY
        elif keys():
            # A config folder of the run's own, so the user's Claude login is not there to prefer.
            config = out / "claude-config"
            config.mkdir(exist_ok=True)
            env.update(ANTHROPIC_API_KEY=api_key("anthropic"), CLAUDE_CONFIG_DIR=str(config))
            if deepseek():
                # Every model Claude Code picks on its own (titles, subagents) is DeepSeek's too.
                ds = model  # set above from DEEPSEEK_MODELS
                env.update(ANTHROPIC_BASE_URL=deepseek_url(port), ANTHROPIC_API_KEY=api_key("deepseek"),
                           ANTHROPIC_DEFAULT_HAIKU_MODEL=ds, ANTHROPIC_DEFAULT_SONNET_MODEL=ds,
                           ANTHROPIC_DEFAULT_OPUS_MODEL=ds, ANTHROPIC_SMALL_FAST_MODEL=ds)
        return argv, env

    def transcript(self, stdout, out):
        t = Transcript()
        for line in stdout.splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get("type") == "assistant":
                for b in (ev.get("message") or {}).get("content") or []:
                    if b.get("type") == "text":
                        t.shown.append(b.get("text", ""))
                        t.said.append(b.get("text", ""))
                    elif b.get("type") == "thinking":
                        t.shown.append(b.get("thinking", ""))
                    elif b.get("type") == "tool_use":
                        inp = b.get("input") or {}
                        if b.get("name") == "Bash":
                            t.commands.append(str(inp.get("command", "")))
                        elif str(b.get("name", "")).startswith("mcp__"):
                            t.mcp_inputs.append(json.dumps(inp, ensure_ascii=False))
                        elif b.get("name") in ("WebSearch", "WebFetch"):
                            t.network_inputs.append(json.dumps(inp, ensure_ascii=False))
                            t.web_calls += 1
                        else:
                            t.tool_inputs.append(json.dumps(inp, ensure_ascii=False))
                            if b.get("name") in ("Agent", "Task"):  # a sub-agent (Task, Agent since 2.x)
                                t.subagents += 1
            elif ev.get("type") == "user":
                for b in (ev.get("message") or {}).get("content") or []:
                    if isinstance(b, dict) and b.get("type") == "tool_result":
                        c = b.get("content")
                        t.shown.append(c if isinstance(c, str) else json.dumps(c, ensure_ascii=False))
            elif ev.get("type") == "result":
                t.final = str(ev.get("result", ""))
                if ev.get("is_error"):
                    t.errors.append(json.dumps(ev, ensure_ascii=False)[:2000])
        return t


class Antigravity(Agent):
    """The Antigravity CLI. Live: signed in with Google, Code Assist on daily-cloudcode-pa, which
    CLOUD_CODE_URL moves to keepmum's /antigravity; its conversations are kept in the user's
    ~/.gemini/antigravity-cli. Live with --auth keys: a Gemini API key (`"modelProvider": "gemini"` in
    its settings, GEMINI_API_KEY), the Gemini API at keepmum's /gemini (GOOGLE_GEMINI_BASE_URL), in a
    HOME of its own, where no login is to fall back to. Scripted: no login at all, its gateway mode
    (AGY_LLM_GATEWAY_URL, a dummy key) on keepmum's /gemini, in a HOME of its own. All are set as
    `keepmum agy` sets them.
    MCP scripted, and live on a key: agy takes MCP servers only from ~/.gemini/config, which the
    harness may write only in a HOME of the run's own, the scripted run's or a key's (in its container).
    Live on the user's login the HOME is theirs."""

    name, binary, api = "agy", "agy", "antigravity"
    MCP = frozenset({"call_mcp_tool", "list_resources", "read_resource"})  # the server is in the arguments
    # search_web asks Code Assist (generateContent, requestType web_search): back through keepmum.
    ROUTED = frozenset({"search_web"})
    # Fetched or done from this Mac: keepmum keeps placeholders in them (restore.DEFAULT_POLICY).
    NETWORK = frozenset({"read_url_content", "open_browser_url", "read_browser_page", "click_browser_pixel",
                         "execute_browser_javascript", "capture_browser_console_logs", "capture_browser_screenshot",
                         "list_browser_pages"})  # and browser_*
    @property
    def mcp_modes(self) -> tuple[str, ...]:
        return ("scripted", "live") if keys() else ("scripted",)

    # --auth keys, Gemini: (default, --cheap), the same. agy takes only the models it lists: the cheapest of
    # them with a published price (cost.py) is 3.8 Flash, at its Low thinking. On Dec 3 the suite cost $2.88 at
    # its default thinking, with three cases out of time; at Low the same cases took a sixth as much and passed.
    # Any other Gemini model is `--model gemini-api:<id>` (keepmum drops the prefix agy sends Google, Dec 4),
    # with agy's default thinking. On the 8 hardest cases (Dec 4): 3.1 Flash-Lite passed 7 for a third of 3.8
    # Flash's cost, but never resized wf-01's picture (no sips or PIL in the container; 3.8 Flash writes its
    # own scaler); 3.5 Flash-Lite passed 7 at 3.8 Flash's cost (long thinking); 2.5 Flash-Lite is retired.
    # The whole suite on 3.1 Flash-Lite: 45 of 53 for half 3.8 Flash's cost, six tasks done worse. So 3.8 Flash.
    KEY_MODELS = ("Gemini 3.8 Flash (Low)", "Gemini 3.8 Flash (Low)")
    # --provider deepseek: agy's gateway mode in Chat Completions, at keepmum's route for DeepSeek, which
    # adds /v1/chat/completions (and lists /v1/models). The one model agy offers is the one named in
    # AGY_LLM_GATEWAY_MODELS: no --model.
    deepseek = True

    def command(self, ws, port, prompt, real_home, out, model, extra, mcp=None, mode="live"):
        # Headless agy denies every command no rule allows. This rule holds for this session only
        # (--settings is never saved). Live, --sandbox restricts the terminal, as Claude Code's does; not on
        # a key, which runs only in a container (run.py), the container its sandbox: in a HOME of its own,
        # agy's sandbox gives every command a read-only workspace, trusted or not (k8s-01 on agy, Dec 3).
        # Scripted, the commands are the case's own, and agy's sandbox, in a HOME of its own, would
        # refuse every write to the workspace. Reading a file outside the workspace asks too, and headless it
        # is denied: a chart the model saved to /tmp and read back ended nb-01 with no answer (Nov 25). So is
        # an edit of a file agy holds sensitive (`.env`, `.npmrc`), even in accept-edits: 7 cases on a key, Dec 3.
        # Where its sandbox is off, so is a script's: run_workflow runs the model's Python outside agy's sandbox,
        # which asks for `unsandboxed`, and headless the ask is a denial that ends the run with no answer
        # (k8s-01 on agy with 3.1 Flash-Lite, Dec 4). Live on this Mac the sandbox stays, and so does the denial.
        sandbox = mode == "live" and not keys()
        settings = json.dumps({"permissions": {"allow": ["command(*)", "read_file(*)", "write_file(*)",
                                                         *(["mcp(*)"] if mcp else []),
                                                         *([] if sandbox else ["unsandboxed(*)"])]}})
        argv = [shutil.which(self.binary), "-p", prompt, "--output-format", "stream-json", "--mode", "accept-edits",
                *(["--sandbox"] if sandbox else []), "--settings", settings,
                *(["--model", model] if model else []), *extra]
        from keepmum.launch import antigravity_env  # as `keepmum agy` sets it

        env = {k: v for k, v in _clean_env(real_home).items()
               if not k.startswith("AGY_LLM_GATEWAY") and k not in ("GEMINI_API_KEY", "GOOGLE_API_KEY")}
        # In a container, the HOME the run made for it (isolate.wrap gives it that one); on this Mac, never
        # the user's: its login is there, and settings the run writes.
        home = Path(real_home) if isolated() else out / "agy-home"
        if mode == "scripted":
            home.mkdir(exist_ok=True)
            env |= {"HOME": str(home), "AGY_LLM_GATEWAY_URL": "https://gateway.e2e.invalid",
                    "AGY_LLM_GATEWAY_API_KEY": "e2e-dummy-key"}
        elif deepseek():
            # No Google settings at all: the gateway is all agy talks to, so no sign-in page can open.
            home.mkdir(parents=True, exist_ok=True)
            if "--model" in argv:
                at = argv.index("--model")
                del argv[at:at + 2]
            env |= {"HOME": str(home), "AGY_CLI_DISABLE_AUTO_UPDATE": "1",
                    "AGY_LLM_GATEWAY_URL": f"http://127.0.0.1:{port}/gateway/deepseek",
                    "AGY_LLM_GATEWAY_API_KEY": api_key("deepseek"), "AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
                    "AGY_LLM_GATEWAY_MODELS": deepseek_model(None if model in self.KEY_MODELS else model)}
        elif keys():
            # The Gemini API on the key, the one way agy takes one; with no key it would open a Google
            # sign-in page, so api_key() fails first.
            key = api_key("google")
            settings_dir = home / ".gemini" / "antigravity-cli"
            settings_dir.mkdir(parents=True, exist_ok=True)
            (settings_dir / "settings.json").write_text(json.dumps({"modelProvider": "gemini"}))
            env |= {"HOME": str(home), "GEMINI_API_KEY": key, "AGY_CLI_DISABLE_AUTO_UPDATE": "1"}
            if "--model" not in argv:
                argv[1:1] = ["--model", model or self.KEY_MODELS[AUTH["cheap"]]]
        if mcp:  # scripted, or live on a key (mcp_modes): in the HOME of its own
            config = home / ".gemini" / "config"
            config.mkdir(parents=True, exist_ok=True)
            (config / "mcp_config.json").write_text(json.dumps({"mcpServers": {mcp["name"]: {
                "command": mcp["command"], "args": mcp["args"], "env": mcp["env"], "disabled": False}}}))
        return argv, antigravity_env(port, env)

    def transcript(self, stdout, out):
        t = Transcript()
        said: dict[int, list[str]] = {}
        for line in stdout.splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            step = ev.get("step_update") or {}
            if step.get("step_type") == "agent_response" and step.get("text_delta"):
                said.setdefault(step.get("step_index", 0), []).append(step["text_delta"])
            elif step.get("step_type") == "subagent" and step.get("state") == "DONE":
                # invoke_subagent is a step of its own, the sub-agents it started in it (sub-01, Dec 4).
                t.subagents += len((step.get("subagent_info") or {}).get("subagents") or [None])
            elif step.get("step_type") == "tool" and step.get("state") in ("DONE", "ERROR"):
                info = step.get("tool_info") or {}
                params = info.get("parameters") or {}
                if info.get("name") == "run_command":
                    t.commands.append(str(params.get("CommandLine", "")))
                elif info.get("name") in self.MCP or str(info.get("name", "")).startswith("mcp"):
                    t.mcp_inputs.append(json.dumps(params, ensure_ascii=False))
                elif info.get("name") in self.ROUTED:
                    t.web_calls += 1  # the search is a Code Assist call, scanned by keepmum like any other
                elif info.get("name") in self.NETWORK or str(info.get("name", "")).startswith("browser_"):
                    t.network_inputs.append(json.dumps({"tool": info.get("name"), **params}, ensure_ascii=False))
                    t.web_calls += 1
                else:
                    t.tool_inputs.append(json.dumps({"tool": info.get("name"), **params}, ensure_ascii=False))
                    if info.get("name") == "invoke_subagent":
                        t.subagents += 1
                if info.get("output"):
                    t.shown.append(str(info["output"]))
                if info.get("error"):
                    t.shown.append(json.dumps(info["error"], ensure_ascii=False))
            elif ev.get("event") == "result":
                result = ev.get("result") or {}
                t.final = str(result.get("response", ""))
                if result.get("status") != "SUCCESS":
                    t.errors.append(json.dumps(result, ensure_ascii=False)[:2000])
        t.shown += ["".join(parts) for _, parts in sorted(said.items())]
        t.said += ["".join(parts) for _, parts in sorted(said.items())]
        return t


DUMMY_ANTHROPIC_KEY = "sk-ant-api03-e2e-dummy-not-a-key-" + "0" * 60 + "AA"
DUMMY_OPENAI_KEY = "sk-e2e-dummy-not-a-key-0000000000000000"  # as e2e/ci.sh signs Codex in


# A command that reads a page: curl or wget with a URL, or a script that names a URL and calls a fetch, in either order
# (pi used Python's urllib, Nov 19; Codex put the URL in a variable on the same line, web-01 failed 3 of 3, Dec 31).
_URL = r"https?://"
_CALL = r"(?:\burlopen|\brequests\.(?:get|post|request)|\bhttpx\.(?:get|post|request)|\bfetch)\s*\("
_FETCH = re.compile(rf"\b(?:curl|wget)\b[^|;&\n]*{_URL}|{_CALL}.*{_URL}|{_URL}.*{_CALL}", re.S)


def pi_package() -> Path:
    """The folder pi is installed in on this Mac (its examples/ too), from the `pi` on PATH. A container
    runs the same version (isolate.py)."""
    found = Path(os.path.realpath(shutil.which("pi") or "pi"))
    # pi's own installer puts a shell launcher on PATH (agent/bin/pi) and the package under agent/install (Dec 2026).
    install = found.parent.parent / "install"
    if (install / "current-version").is_file():
        version = (install / "current-version").read_text().strip()
        found = Path(os.path.realpath(install / "releases" / version / "node_modules" / ".bin" / "pi"))
    for d in found.parents:
        if (d / "package.json").is_file() and (d / "examples").is_dir():
            return d
    raise RuntimeError(f"pi's package folder not found from {found}")


# pi's example sub-agent extension (examples/extensions/subagent) starts the agents defined in the agent
# folder's agents/: this one has no model of its own, so it runs on the run's provider and model, a `pi`
# of its own through keepmum (sub-01, sub-02).
PI_SUBAGENT = """---
name: general-purpose
description: General-purpose sub-agent with full capabilities, in a context of its own.
---

You are a sub-agent. Do the task you are given with the tools you have, then report what you did and found.
"""


class Pi(Agent):
    """pi, pointed at keepmum as `keepmum protect` points it: a models.json giving its providers
    keepmum's base URLs (clients.pi_providers), in an agent folder of the run's own
    (PI_CODING_AGENT_DIR), so the user's pi setup stays out. Scripted, it speaks Anthropic with a
    dummy key. Live, it uses the user's own login (/login in pi; Claude here): the run's folder
    links auth.json to the user's, which pi rewrites in place under a lock, so a refreshed token
    lands in the user's file; a copy could rotate the refresh token away from it."""

    name, binary, api = "pi", "pi", "anthropic"
    deepseek = True
    # pi 1.5 connects MCP servers itself (docs/mcp.md): in the run's agent folder's mcp.json, with the
    # built-in extensions a user's pi loads for it (past --no-extensions). Its tools are reached from a
    # `codemode` script by default, as Codex's are from `exec`.
    mcp_modes = ("scripted", "live")
    MODEL = "claude-opus-4-5"
    # The login the live run uses: anthropic (a Claude login) or openai-codex (ChatGPT).
    LIVE_PROVIDER = os.environ.get("KEEPMUM_E2E_PI_PROVIDER", "anthropic")
    LIVE_MODEL = {"anthropic": "claude-sonnet-5-5", "openai-codex": "gpt-5.5"}.get(LIVE_PROVIDER)
    KEY_MODELS = ("gpt-6.1-sol", "gpt-6-luna")  # --auth keys, OpenAI: (default, --cheap)

    def command(self, ws, port, prompt, real_home, out, model, extra, mcp=None, mode="live"):
        from keepmum.clients import pi_providers

        live = mode == "live"
        agent = out / "pi-agent"
        agent.mkdir(exist_ok=True)
        providers = {name: {"baseUrl": url, "headers": {"x-keepmum-client": "pi"}} for name, url in pi_providers(port).items()}
        env = {**_clean_env(real_home), "PI_CODING_AGENT_DIR": str(agent), "PI_OFFLINE": "1"}
        provider = "anthropic"
        if not live:
            env["ANTHROPIC_API_KEY"] = DUMMY_ANTHROPIC_KEY
            model = model or self.MODEL
        elif deepseek():
            provider, model = "keepmum-deepseek", deepseek_model(model)
            providers["keepmum-deepseek"] = {
                "baseUrl": deepseek_url(port), "api": "anthropic-messages", "apiKey": "$DEEPSEEK_API_KEY",
                "headers": {"x-keepmum-client": "pi"},
                "models": [{"id": model, "reasoning": True, "contextWindow": 1_048_576, "maxTokens": 32_768,
                            "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0}}]}
            env["DEEPSEEK_API_KEY"] = api_key("deepseek")
        elif keys():
            env["OPENAI_API_KEY"] = api_key("openai")
            provider, model = "openai", model or self.KEY_MODELS[AUTH["cheap"]]
        else:
            real = Path(os.environ.get("PI_CODING_AGENT_DIR") or Path(real_home) / ".pi" / "agent") / "auth.json"
            (agent / "auth.json").symlink_to(real)
            provider, model = self.LIVE_PROVIDER, model or self.LIVE_MODEL
        (agent / "models.json").write_text(json.dumps({"providers": providers}))
        if any(a.endswith("/subagent/index.ts") for a in extra):  # {{pi_example:subagent}} (run.py)
            (agent / "agents").mkdir(exist_ok=True)
            (agent / "agents" / "general-purpose.md").write_text(PI_SUBAGENT)
        if mcp:
            (agent / "mcp.json").write_text(json.dumps({"mcpServers": {mcp["name"]: {
                "command": mcp["command"], "args": mcp["args"], "env": mcp["env"]}}}))
        argv = [shutil.which(self.binary), "-p", "--mode", "json", "--no-session", "--no-extensions",
                # A user's pi loads these built-ins: with a server, its MCP support and the tools that reach it.
                *([a for b in ("mcp", "codemode", "tool-search") for a in ("-e", f"builtin:{b}")] if mcp else []), "--no-skills",
                "--no-prompt-templates", "--no-themes", "--offline", "--provider", provider, "--model", model,
                *extra, prompt]
        return argv, env

    def transcript(self, stdout, out):
        t = Transcript()
        for line in stdout.splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            kind = ev.get("type")
            if kind == "tool_execution_start":
                args = ev.get("args") or {}
                if ev.get("toolName") == "bash":
                    t.commands.append(str(args.get("command", "")))
                    # pi has no web tool: it reads a page with curl, its output back through keepmum (wf-03).
                    if _FETCH.search(t.commands[-1]):
                        t.web_calls += 1
                elif str(ev.get("toolName", "")).startswith("mcp__"):  # one a codemode script called too
                    t.mcp_inputs.append(json.dumps(args, ensure_ascii=False))
                elif ev.get("toolName") == "subagent":
                    # pi's example extension: one agent, `tasks` in parallel, or a `chain` of them (sub-01).
                    t.subagents += max(1, len(args.get("tasks") or []), len(args.get("chain") or []))
                    t.tool_inputs.append(json.dumps({"tool": "subagent", **args}, ensure_ascii=False))
                elif ev.get("toolName") == "codemode":
                    # Each tool its script calls is an event of its own (parentToolCallId), as above: the script's
                    # text is no tool's input. A literal it passes on to an MCP server keeps its placeholder.
                    pass
                else:
                    t.tool_inputs.append(json.dumps({"tool": ev.get("toolName"), **args}, ensure_ascii=False))
            elif kind == "tool_execution_end":
                for c in ((ev.get("result") or {}).get("content") or []):
                    if isinstance(c, dict) and c.get("type") == "text":
                        t.shown.append(c.get("text", ""))
            elif kind == "message_end" and (ev.get("message") or {}).get("role") == "assistant":
                text = "".join(c.get("text", "") for c in ev["message"].get("content") or []
                               if isinstance(c, dict) and c.get("type") == "text")
                if text:
                    t.shown.append(text)
                    t.said.append(text)
                    t.final = text
                if ev["message"].get("stopReason") == "error" or ev["message"].get("errorMessage"):
                    t.errors.append(json.dumps(ev["message"], ensure_ascii=False)[:2000])
        return t


class OpenCode(Agent):
    """opencode, pointed at keepmum as `keepmum protect` points it: an opencode.json giving its
    providers keepmum's base URLs (clients.opencode_providers), in config, cache and state folders of
    the run's own (XDG_*), so the user's setup stays out. Scripted, its data folder is the run's own
    too and it speaks Anthropic with a dummy key. Live, it uses the user's data folder, where its
    ChatGPT login is stored (a copy could rotate the refresh token away), so each run is kept in the
    user's session list; OPENAI_API_KEY is left out, so the login, not a key, is what is tested."""

    name, binary, api = "opencode", "opencode", "anthropic"
    NETWORK = frozenset({"webfetch", "websearch"})  # sent from this Mac, or by the provider
    deepseek = True
    MODEL = "anthropic/claude-opus-5-5"  # scripted: one models.dev lists as current (4-5 deprecated, Nov 23: opencode refused it)
    LIVE_MODEL = "openai/gpt-6.1-sol"
    KEY_MODELS = ("openai/gpt-6.1-sol", "openai/gpt-6-luna")  # --auth keys, OpenAI: (default, --cheap)

    def command(self, ws, port, prompt, real_home, out, model, extra, mcp=None, mode="live"):
        from keepmum.clients import opencode_providers

        live = mode == "live"
        login = live and not keys()  # the user's stored login: their data folder
        xdg = {k: out / f"opencode-{k.split('_')[1].lower()}" for k in
               ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME")
               if not (login and k == "XDG_DATA_HOME")}
        for d in xdg.values():
            d.mkdir(exist_ok=True)
        config = xdg["XDG_CONFIG_HOME"] / "opencode"
        config.mkdir(exist_ok=True)
        (config / "opencode.json").write_text(json.dumps({
            "$schema": "https://opencode.ai/config.json", "autoupdate": False, "share": "disabled",
            # --auto approves what is not denied, but a web search still asks (headless, it is cancelled).
            "permission": {"websearch": "allow", "webfetch": "allow"},
            # opencode 2.4's own web search goes through an OpenCode Console account, and with none it asks which
            # provider to use, a question a headless run cancels (wf-03, Nov 18-29): off, the model reads pages
            # with webfetch, back through keepmum as tool results all the same.
            "websearch": False,
            "provider": {**{name: {"options": {"baseURL": url, "headers": {"x-keepmum-client": "opencode"}}}
                            for name, url in opencode_providers(port).items()},
                         **({"keepmum-deepseek": {
                             "npm": "@ai-sdk/anthropic", "name": "DeepSeek through keepmum",
                             "options": {"baseURL": deepseek_url(port) + "/v1", "apiKey": "{env:DEEPSEEK_API_KEY}",
                                         "headers": {"x-keepmum-client": "opencode"}},
                             "models": {deepseek_model(model): {"limit": {"context": 1_048_576, "output": 32_768}}}}}
                            if live and deepseek() else {})},
            **({"mcp": {mcp["name"]: {"type": "local", "command": [mcp["command"], *mcp["args"]],
                                      "environment": mcp["env"], "enabled": True}}} if mcp else {})}))
        argv = [shutil.which(self.binary), "run", "--format", "json", "--auto", "--standalone",
                "-m", ("keepmum-deepseek/" + deepseek_model(model)) if live and deepseek() else
                model or (self.KEY_MODELS[AUTH["cheap"]] if live and keys() else self.LIVE_MODEL if live
                          else self.MODEL), *extra, prompt]
        env = {**_clean_env(real_home), **{k: str(v) for k, v in xdg.items()}}
        if not live:
            env["ANTHROPIC_API_KEY"] = DUMMY_ANTHROPIC_KEY
        elif deepseek():
            env["DEEPSEEK_API_KEY"] = api_key("deepseek")
        elif keys():
            env["OPENAI_API_KEY"] = api_key("openai")
        return argv, env

    def transcript(self, stdout, out):
        t = Transcript()
        for line in stdout.splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            part = ev.get("part") or {}
            if ev.get("type") == "tool_use":
                state = part.get("state") or {}
                inp = state.get("input") or {}
                tool = part.get("tool")
                if tool == "shell":
                    t.commands.append(str(inp.get("command", "")))
                elif tool == "execute":  # Code Mode: reaches MCP servers and, with fetch, the web
                    code = str(inp.get("code", ""))
                    # A script that calls an MCP server's tool (`tools.<server>.<tool>`) reaches a server, one
                    # that fetches the web (below); one that calls opencode's own tools (`tools.shell({command})`)
                    # or none runs on this Mac only, like any local tool: the `mv` of a file named for a token
                    # was no MCP call (fn-01 on opencode, Dec 4). Read as keepmum reads it (codemode.py).
                    from keepmum.codemode import parse

                    calls = parse(code).calls
                    if any(c.startswith("mcp__") for c in calls):
                        t.mcp_inputs.append(json.dumps(inp, ensure_ascii=False))
                    elif "fetch(" not in code:
                        t.tool_inputs.append(json.dumps(inp, ensure_ascii=False))
                    if "fetch(" in code:
                        t.network_inputs.append(json.dumps(inp, ensure_ascii=False))
                        t.web_calls += 1
                elif tool in self.NETWORK:
                    t.network_inputs.append(json.dumps({"tool": tool, **inp}, ensure_ascii=False))
                    t.web_calls += 1
                else:
                    t.tool_inputs.append(json.dumps({"tool": tool, **inp}, ensure_ascii=False))
                    if tool in ("subagent", "task"):  # a sub-agent (`task` before opencode 2)
                        t.subagents += 1
                if state.get("output"):
                    t.shown.append(str(state["output"]))
                if state.get("status") == "error":
                    t.shown.append(str(state.get("error", "")))
            elif ev.get("type") == "text" and part.get("text"):
                t.shown.append(part["text"])
                t.said.append(part["text"])
                t.final = part["text"]
            elif ev.get("type") == "error":
                t.errors.append(json.dumps(ev, ensure_ascii=False)[:2000])
        return t


AGENTS: dict[str, Agent] = {a.name: a for a in (Codex(), Claude(), Antigravity(), Pi(), OpenCode())}
