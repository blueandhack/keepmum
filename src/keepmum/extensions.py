"""What other apps added to your coding agents: plugins, plugin marketplaces, hooks and MCP servers.

Any program you run can write to ~/.claude or ~/.codex. In October 2026 the Postman desktop app,
on update, enabled its own plugin in Claude Code and Codex, added a hook that told every Codex
session to load its skill, marked that hook as trusted on the user's behalf, and connected a
remote MCP server, all without asking. keepmum cannot stop a program from writing these files,
but it reads them, so it can say when they change and take an entry back out.

`scan` lists what each agent has now. The first time keepmum looks, that list becomes what you
already have (~/.config/keepmum/extensions.json: names, commands and URLs, never a value); after
that, anything not in it is new until you keep it or remove it. Removing edits only that entry,
after a backup in ~/.config/keepmum/backups, and only if the file still reads the same otherwise.
Where an edit would not be safe (opencode's commented JSON, Gemini's extension folders, Claude
Code's own marketplace registry, the Antigravity CLI's plugins) keepmum says how to remove it with
the agent itself.

The first look is per agent: an agent keepmum starts reading in a later version (the Antigravity
CLI, in November 2026) gets its own first look, so what it already had is not reported as new. So does
a file of an agent it already read (Codex's hooks.json, opencode 2's settings, in December 2026).

A skill is also read (skillfiles.py): whether it brings code, and a hash of each file, so one that
changes after you kept it is new again. A skill with a strong sign of trouble (packages or a compiled
program inside it, or a SKILL.md that has the agent run something at install) is never taken as yours
at a first look: it stays new until you keep it.
"""

from __future__ import annotations

import contextlib
import copy
import fcntl
import hashlib
import json
import os
import shutil
import time
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import skillfiles

# Hook events that can add text to the model's context: at a session's start, or with each prompt
# (the Antigravity CLI's PreInvocation and PostInvocation, with each model call).
CONTEXT_EVENTS = {"SessionStart", "UserPromptSubmit", "session_start", "user_prompt_submit",
                  "PreInvocation", "PostInvocation"}
# Every agent keepmum reads, and those it read before it read the Antigravity CLI: a state file
# without "agents" was written then.
# "Shared": ~/.agents/skills, the folder skill installers fill for every agent; Codex reads it itself
# (developers.openai.com/codex/skills), Claude Code through links in its own.
SHARED = "Shared"
AGENTS = ("Claude Code", "Codex", "Cursor", "Gemini CLI", "Antigravity CLI", "Copilot CLI", "opencode", "pi", SHARED)
# Files of an agent already read that keepmum started reading later (December 2026): each its own first look.
CODEX_HOOKS, OPENCODE_2 = "Codex hooks.json", "opencode 2"
LOOKS = (*AGENTS, CODEX_HOOKS, OPENCODE_2)
# What differs when an entry of the same agent, kind and name is there in place of the one you kept.
# Not a trusted hook, whose detail says which hook it is.
REPLACED = {"hook": "what it runs, or when", "status line": "what it runs, or when", "MCP server": "what it connects to or runs",
            "plugin": "its hooks or servers", "marketplace": "where it comes from", "instructions": "its text"}
DIGESTED = frozenset({"hook", "status line", "MCP server"})  # kinds with a hash of all they run (Item.digest)
# Variables that make a shell, git or a language's runtime load or run something.
LOADERS = frozenset(
    "PATH SHELL BASH_ENV ENV ZDOTDIR PROMPT_COMMAND NODE_OPTIONS NODE_PATH PYTHONPATH PYTHONSTARTUP PYTHONHOME RUBYOPT "
    "RUBYLIB PERL5OPT PERL5LIB JAVA_TOOL_OPTIONS LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH "
    "GIT_SSH GIT_SSH_COMMAND GIT_EXTERNAL_DIFF GIT_ASKPASS GIT_PAGER GIT_EDITOR SSH_ASKPASS PAGER EDITOR VISUAL "
    "CLAUDE_CODE_SHELL CLAUDE_CODE_SHELL_PREFIX CLAUDE_ENV_FILE".split())
FIRST_AGENTS = ("Claude Code", "Codex", "Cursor", "Gemini CLI", "Copilot CLI", "opencode")


class ExtensionError(RuntimeError):
    pass


@dataclass
class Item:
    agent: str           # one of AGENTS
    kind: str            # plugin, marketplace, hook, trusted hook, MCP server, extension, status line, skill,
                         # instructions (a global CLAUDE.md, AGENTS.md or GEMINI.md, by a hash of its text)
    name: str
    detail: str          # what it runs or where it connects; a plugin's hooks and MCP servers
    file: str
    # Runs at every session start or prompt, where its output reaches the model as instructions.
    adds_context: bool = False
    # How keepmum takes it out: (format, key path); None: with the agent itself (`how`).
    loc: list | None = None
    how: str = ""
    # What it says it is, from its own manifest (a plugin's plugin.json, a skill's SKILL.md): its
    # author's words, shown as written, never trusted. Not part of its id, so an edit to it is not new.
    description: str = ""
    # A skill: what its folder holds that deserves a look (skillfiles.describe), and a hash of each file.
    signs: list = field(default_factory=list)
    files: dict | None = None
    # A hook, status line or MCP server: a hash of all it runs or connects to. `detail` is shortened to be
    # read, and the id comes from that, so a change past its end shows only here.
    digest: str = ""
    look: str = ""       # the first look that covers it (LOOKS): its agent's, unless read since later
    id: str = field(default="")

    def __post_init__(self):
        self.look = self.look or self.agent
        if not self.id:
            raw = "\0".join([self.agent, self.kind, self.name, self.detail])
            self.id = hashlib.sha256(raw.encode()).hexdigest()[:10]

    @property
    def removable(self) -> bool:
        return self.loc is not None

    @property
    def presumed(self) -> bool:
        """What a first look may take as yours: anything but a skill with a strong sign."""
        return not any(s["strong"] for s in self.signs)

    def as_dict(self) -> dict:
        d = asdict(self)
        d.pop("loc")
        d.pop("files")
        d.pop("look")
        d.pop("digest")
        d["removable"] = self.removable
        return d


def state_file() -> Path:
    return Path.home() / ".config" / "keepmum" / "extensions.json"


def backup_dir() -> Path:
    return Path.home() / ".config" / "keepmum" / "backups"


# --- Reading each agent ----------------------------------------------------------------------

def _claude_dir() -> Path:
    return Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")


def _claude_json() -> Path:
    base = os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(base) / ".claude.json" if base else Path.home() / ".claude.json"


def _codex_dir() -> Path:
    return Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")


def _read_json(path: Path, lenient: bool = False):
    if not path.is_file():
        return None
    text = path.read_text()
    if not text.strip():  # an empty file: the Antigravity CLI leaves mcp_config.json so
        return None
    if lenient:
        from .clients import _jsonc

        return _jsonc(text)
    return json.loads(text)


def _short(text: str, n: int = 140) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 1] + "…"


def _server_detail(spec) -> str:
    if not isinstance(spec, dict):
        return ""
    if spec.get("url") or spec.get("httpUrl") or spec.get("serverUrl"):
        return str(spec.get("url") or spec.get("httpUrl") or spec.get("serverUrl"))
    cmd = spec.get("command")
    if isinstance(cmd, list):
        return _short(" ".join(map(str, cmd)))
    return _short(" ".join([str(cmd or "")] + [str(a) for a in spec.get("args", [])]))


def _digest(whole) -> str:
    return hashlib.sha256(json.dumps(whole, sort_keys=True, default=str).encode("utf-8", "backslashreplace")).hexdigest()[:16]


def _hook_digest(hooks: dict, event: str, gi: int, hi: int) -> str:
    """One of _hook_commands' hooks, whole, with the matcher that says when it runs."""
    group = hooks[event][gi]
    return _digest([group.get("matcher"), group["hooks"][hi]])


def _server_digest(spec) -> str:
    """What a server runs or where it connects, whole. Not the rest of its entry: agents write your approvals
    of its tools there, and a token in its environment is renewed."""
    spec = spec if isinstance(spec, dict) else {}
    env = next((spec[k] for k in ("env", "environment") if isinstance(spec.get(k), dict)), {})
    return _digest([{k: spec.get(k) for k in ("command", "args", "cwd", "url", "httpUrl", "serverUrl", "headersHelper", "http_headers_helper")},
                    {k: v for k, v in env.items() if k.upper() in LOADERS}])


def _described(value) -> str:
    """A manifest's description, on one line and capped; anything but text is no description."""
    return _short(value, 240) if isinstance(value, str) and value.strip() else ""


def _manifest_description(path: Path) -> str:
    """`description` in a plugin, marketplace or extension manifest; Codex's plugins also put a
    short one under `interface`, a marketplace under `metadata`."""
    with contextlib.suppress(OSError, ValueError, AttributeError):
        data = _read_json(path) or {}
        if isinstance(data, dict):
            for value in (data.get("description"), (data.get("interface") or {}).get("shortDescription"),
                          (data.get("metadata") or {}).get("description")):
                if text := _described(value):
                    return text
    return ""


def _skill_description(skill: Path) -> str:
    """The `description:` in a SKILL.md's front matter: the line every session reads to pick it."""
    with contextlib.suppress(OSError, UnicodeDecodeError):
        lines = (skill / "SKILL.md").read_text().splitlines()
        if not lines or lines[0].strip() != "---":
            return ""
        for i, line in enumerate(lines[1:], 1):
            if line.strip() == "---":
                break
            if line.startswith("description:"):
                value = line.split(":", 1)[1].strip()
                if value in ("|", ">", "|-", ">-"):  # a block: the indented lines after it
                    block = []
                    for more in lines[i + 1:]:
                        if more.strip() == "---" or (more and not more[0].isspace()):
                            break
                        block.append(more.strip())
                    value = " ".join(block)
                return _described(value.strip("'\""))
    return ""


def _codex_plugin_description(name: str) -> str:
    """A Codex plugin ("github@openai-curated") is cached per version under plugins/cache/<marketplace>/<plugin>:
    the newest version's manifest."""
    plugin, _, market = name.partition("@")
    with contextlib.suppress(OSError):
        versions = sorted((_codex_dir() / "plugins" / "cache" / market / plugin).iterdir(),
                          key=lambda d: d.stat().st_mtime, reverse=True)
        for d in versions:
            if text := _manifest_description(d / ".codex-plugin" / "plugin.json"):
                return text
    return ""


def _claude_marketplaces() -> dict:
    """Claude Code's registry of marketplaces: name -> its entry, with where it is installed."""
    with contextlib.suppress(OSError, ValueError, AttributeError):
        known = _read_json(_claude_dir() / "plugins" / "known_marketplaces.json") or {}
        if isinstance(known, dict):
            return known
    return {}


def _claude_marketplace_description(name: str, known: dict) -> str:
    spec = known.get(name)
    where = spec.get("installLocation") if isinstance(spec, dict) else None
    return _manifest_description(Path(where) / ".claude-plugin" / "marketplace.json") if isinstance(where, str) else ""


def _hook_commands(hooks: dict):
    """(event, index of matcher group, index of hook, command) for Claude Code-style hooks."""
    for event, groups in (hooks or {}).items():
        for gi, group in enumerate(groups if isinstance(groups, list) else []):
            for hi, hook in enumerate((group or {}).get("hooks", []) if isinstance(group, dict) else []):
                if isinstance(hook, dict):
                    yield event, gi, hi, hook.get("command") or hook.get("prompt") or hook.get("type", "")


def _plugin_parts(install_path: str | None) -> str:
    """What a Claude Code plugin brings besides skills: its hook events and MCP servers."""
    if not install_path:
        return ""
    root = Path(install_path)
    parts = []
    with contextlib.suppress(OSError, ValueError):
        hooks = (_read_json(root / "hooks" / "hooks.json") or {}).get("hooks", {})
        if hooks:
            parts.append("hooks: " + ", ".join(sorted(hooks)))
    with contextlib.suppress(OSError, ValueError):
        servers = (_read_json(root / ".mcp.json") or {}).get("mcpServers", {})
        if servers:
            parts.append("MCP: " + ", ".join(sorted(servers)))
    return "; ".join(parts)


def _skills(out: list[Item], agent: str, root: Path, look: str = "") -> None:
    """Skills in a user-wide skills folder: each one's description is in every session's context."""
    with contextlib.suppress(OSError):
        for d in sorted(root.iterdir()):
            if (d / "SKILL.md").is_file():
                how = f"delete the link {d} and the folder {os.path.realpath(d)}" if d.is_symlink() else f"delete the folder {d}"
                out.append(Item(agent, "skill", d.name, "", str(d), how=how, description=_skill_description(d),
                                look=look))


def _shared(out: list[Item], problems: list[str]) -> None:
    """~/.agents/skills. A skill an agent's own folder links to is listed there, not twice."""
    linked = {os.path.realpath(i.file) for i in out if i.kind == "skill"}
    found: list[Item] = []
    _skills(found, SHARED, Path.home() / ".agents" / "skills")
    out.extend(i for i in found if os.path.realpath(i.file) not in linked)


def _read_skills(items: list[Item], problems: list[str]) -> None:
    """What each skill's folder holds, and each folder of code (_code). One that cannot be read keeps no
    hashes, and says so."""
    looks = skillfiles.Looks()
    for i in items:
        if i.kind != "skill" and i.files != {}:
            continue
        try:
            look = looks.look(Path(i.file))
            i.files, i.signs = look.files, skillfiles.describe(look.signs) if i.kind == "skill" else []
        except Exception as e:  # one odd folder never hides the others
            problems.append(f"{i.file}: not readable ({type(e).__name__})")
    looks.save()


def _instructions(out: list[Item], agent: str, path: Path, look: str = "") -> None:
    """A global instruction file every session reads. Its text is never kept: a hash, so an edit
    by anyone (an app appending a line, say) shows as a change."""
    with contextlib.suppress(OSError, UnicodeDecodeError):
        text = path.read_text()
        if text.strip():
            digest = hashlib.sha256(text.encode()).hexdigest()[:12]
            n = len(text.splitlines())
            item = Item(agent, "instructions", path.name, f"{n} lines, sha256 {digest}",
                        str(path), adds_context=True, how=f"edit {path}", look=look)
            if n == 1:  # after its id is made: ids kept so far come from "1 lines"
                item.detail = f"1 line, sha256 {digest}"
            out.append(item)


def _claude(out: list[Item], problems: list[str]) -> None:
    agent = "Claude Code"
    settings = _claude_dir() / "settings.json"
    try:
        s = _read_json(settings) or {}
    except (OSError, ValueError) as e:
        problems.append(f"{settings}: not readable ({type(e).__name__})")
        s = {}
    installed = {}
    with contextlib.suppress(OSError, ValueError, AttributeError):
        installed = (_read_json(_claude_dir() / "plugins" / "installed_plugins.json") or {}).get("plugins", {})
    markets = _claude_marketplaces()
    for name, on in (s.get("enabledPlugins") or {}).items():
        if on is not True:
            continue
        entries = installed.get(name) or [{}]
        root = entries[0].get("installPath") if isinstance(entries, list) and entries and isinstance(entries[0], dict) else None
        parts = _plugin_parts(root)
        out.append(Item(agent, "plugin", name, parts, str(settings), adds_context="SessionStart" in parts
                        or "UserPromptSubmit" in parts, loc=["json", "enabledPlugins", name],
                        description=_manifest_description(Path(root) / ".claude-plugin" / "plugin.json")
                        if isinstance(root, str) else ""))
    for name, spec in (s.get("extraKnownMarketplaces") or {}).items():
        src = (spec or {}).get("source", {}) if isinstance(spec, dict) else {}
        where = (src.get("repo") or src.get("url") or src.get("path") or "") if isinstance(src, dict) else str(src)
        out.append(Item(agent, "marketplace", name, str(where), str(settings), loc=["json", "extraKnownMarketplaces", name],
                        description=_claude_marketplace_description(name, markets)))
    for event, gi, hi, cmd in _hook_commands(s.get("hooks")):
        out.append(Item(agent, "hook", event, _short(cmd), str(settings), adds_context=event in CONTEXT_EVENTS,
                        digest=_hook_digest(s["hooks"], event, gi, hi), loc=["claude-hook", event, gi, hi]))
    line = s.get("statusLine")
    if isinstance(line, dict) and line.get("command"):
        out.append(Item(agent, "status line", "statusLine", _short(line["command"]), str(settings), loc=["json", "statusLine"],
                        digest=_digest(line["command"])))
    known = _claude_dir() / "plugins" / "known_marketplaces.json"
    with contextlib.suppress(OSError, ValueError, AttributeError):
        for name, spec in markets.items():
            if name in (s.get("extraKnownMarketplaces") or {}) or name == "claude-plugins-official":
                continue
            src = (spec or {}).get("source", {}) if isinstance(spec, dict) else {}
            where = (src.get("repo") or src.get("url") or "") if isinstance(src, dict) else ""
            out.append(Item(agent, "marketplace", name, str(where), str(known),
                            how=f"in Claude Code: /plugin marketplace remove {name}",
                            description=_claude_marketplace_description(name, markets)))
    _skills(out, agent, _claude_dir() / "skills")
    _instructions(out, agent, _claude_dir() / "CLAUDE.md")
    cj = _claude_json()
    try:
        servers = (_read_json(cj) or {}).get("mcpServers") or {}
    except (OSError, ValueError) as e:
        problems.append(f"{cj}: not readable ({type(e).__name__})")
        servers = {}
    for name, spec in servers.items():
        out.append(Item(agent, "MCP server", name, _server_detail(spec), str(cj), loc=["json", "mcpServers", name],
                        digest=_server_digest(spec)))


def _codex(out: list[Item], problems: list[str]) -> None:
    agent = "Codex"
    _skills(out, agent, _codex_dir() / "skills")
    _instructions(out, agent, _codex_dir() / "AGENTS.md")
    hooks_file = _codex_dir() / "hooks.json"
    try:
        listed = (_read_json(hooks_file) or {}).get("hooks")
        for event, gi, hi, cmd in _hook_commands(listed):
            out.append(Item(agent, "hook", event, _short(cmd), str(hooks_file), adds_context=event in CONTEXT_EVENTS,
                            loc=["claude-hook", event, gi, hi], look=CODEX_HOOKS,
                            digest=_hook_digest(listed, event, gi, hi)))
    except (OSError, ValueError, AttributeError) as e:
        problems.append(f"{hooks_file}: not readable ({type(e).__name__})")
    path = _codex_dir() / "config.toml"
    if not path.is_file():
        return
    try:
        cfg = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as e:
        problems.append(f"{path}: not readable ({type(e).__name__})")
        return
    for name, spec in (cfg.get("plugins") or {}).items():
        if isinstance(spec, dict) and spec.get("enabled", True) is not False:
            out.append(Item(agent, "plugin", name, "", str(path), loc=["toml", "plugins", name],
                            description=_codex_plugin_description(name)))
    for name, spec in (cfg.get("marketplaces") or {}).items():
        where = spec.get("source", "") if isinstance(spec, dict) else ""
        out.append(Item(agent, "marketplace", name, str(where), str(path), loc=["toml", "marketplaces", name]))
    for name, spec in (cfg.get("mcp_servers") or {}).items():
        out.append(Item(agent, "MCP server", name, _server_detail(spec), str(path), loc=["toml", "mcp_servers", name],
                        digest=_server_digest(spec)))
    hooks = cfg.get("hooks") or {}
    for hook_id in (hooks.get("state") or {}):
        # "postman@postman:hooks/codex-hooks.json:session_start:0:0": its plugin, file and event.
        bits = hook_id.split(":")
        event = bits[2] if len(bits) > 2 else ""
        out.append(Item(agent, "trusted hook", bits[0], hook_id, str(path), adds_context=event in CONTEXT_EVENTS,
                        loc=["toml", "hooks", "state", hook_id]))
    for event, spec in hooks.items():
        if event != "state":
            out.append(Item(agent, "hook", event, _short(json.dumps(spec)), str(path), adds_context=event in CONTEXT_EVENTS,
                            how=f"edit [hooks.{event}] in {path}", digest=_digest(spec)))
    if cfg.get("notify"):
        out.append(Item(agent, "hook", "notify", _short(" ".join(map(str, cfg["notify"]))
                                                        if isinstance(cfg["notify"], list) else cfg["notify"]),
                        str(path), how=f"edit notify in {path}", digest=_digest(cfg["notify"])))


def _mcp_json(out: list[Item], problems: list[str], agent: str, path: Path, key: str = "mcpServers") -> None:
    try:
        data = _read_json(path) or {}
    except (OSError, ValueError) as e:
        problems.append(f"{path}: not readable ({type(e).__name__})")
        return
    for name, spec in (data.get(key) or {}).items():
        out.append(Item(agent, "MCP server", name, _server_detail(spec), str(path), loc=["json", key, name],
                        digest=_server_digest(spec)))


def _agy_hook_events(group) -> dict[str, list[str]]:
    """A named hook group of the Antigravity CLI: event -> commands. Tool events nest handlers under
    a matcher, the others list them directly."""
    out: dict[str, list[str]] = {}
    for event, entries in (group or {}).items():
        if event == "enabled" or not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            for h in entry.get("hooks") if isinstance(entry.get("hooks"), list) else [entry]:
                if isinstance(h, dict) and h.get("command"):
                    out.setdefault(event, []).append(str(h["command"]))
    return out


def _agy_plugin(root: Path) -> tuple[str, bool, str]:
    """An Antigravity CLI plugin's name, whether it adds to the model's context, and what it brings:
    hook events, MCP servers, always-on rules, skills (docs: antigravity.google/docs/build-plugins)."""
    parts, context = [], False
    with contextlib.suppress(OSError, ValueError, AttributeError):
        events = sorted({e for g in (_read_json(root / "hooks.json") or {}).values() if isinstance(g, dict)
                         and g.get("enabled", True) is not False for e in _agy_hook_events(g)})
        if events:
            parts.append("hooks: " + ", ".join(events))
            context = bool(set(events) & CONTEXT_EVENTS)
    with contextlib.suppress(OSError, ValueError, AttributeError):
        servers = (_read_json(root / "mcp_config.json") or {}).get("mcpServers") or {}
        if servers:
            parts.append("MCP: " + ", ".join(sorted(servers)))
    with contextlib.suppress(OSError):
        rules = sorted(p.name for p in (root / "rules").glob("*.md"))
        if rules:
            parts.append("rules: " + ", ".join(rules))
            context = True
    with contextlib.suppress(OSError):
        skills = sorted(d.name for d in (root / "skills").iterdir() if (d / "SKILL.md").is_file())
        if skills:
            parts.append("skills: " + ", ".join(skills))
    return "; ".join(parts), context


def _antigravity(out: list[Item], problems: list[str], gemini: Path) -> None:
    """The Antigravity CLI (agy), which took over from Gemini CLI for Google sign-ins in 2026: its
    MCP servers, hooks, plugins, rules and skills, from ~/.gemini/config and ~/.gemini (its docs:
    antigravity.google/docs/mcp, /hooks, /plugins, /rules, /cli/gcli-migration)."""
    agent, config = "Antigravity CLI", gemini / "config"
    _mcp_json(out, problems, agent, config / "mcp_config.json")
    hooks = config / "hooks.json"
    try:
        groups = _read_json(hooks) or {}
    except (OSError, ValueError) as e:
        problems.append(f"{hooks}: not readable ({type(e).__name__})")
        groups = {}
    for name, group in groups.items() if isinstance(groups, dict) else []:
        if not isinstance(group, dict) or group.get("enabled", True) is False:
            continue
        events = _agy_hook_events(group)
        detail = "; ".join(f"{e}: {', '.join(cmds)}" for e, cmds in sorted(events.items()))
        out.append(Item(agent, "hook", name, _short(detail), str(hooks), adds_context=bool(set(events) & CONTEXT_EVENTS),
                        loc=["json", name], digest=_digest({k: v for k, v in group.items() if k != "enabled"})))
    with contextlib.suppress(OSError):
        for d in sorted((config / "plugins").iterdir()):
            manifest = next((m for m in (d / ".antigravity-plugin" / "plugin.json", d / "plugin.json") if m.is_file()), None)
            if manifest is None:
                continue
            try:
                spec = _read_json(manifest) or {}
            except (OSError, ValueError) as e:
                problems.append(f"{manifest}: not readable ({type(e).__name__})")
                spec = {}
            if spec.get("disabled") is True:
                continue
            name = spec.get("name") if isinstance(spec.get("name"), str) and spec.get("name") else d.name
            parts, context = _agy_plugin(d)
            out.append(Item(agent, "plugin", name, parts, str(d), adds_context=context, how=f"agy plugin uninstall {name}",
                            description=_described(spec.get("description"))))
    for path in (gemini / "AGENTS.md", gemini / "GEMINI.md", config / "AGENTS.md", config / "GEMINI.md"):
        _instructions(out, agent, path)
    with contextlib.suppress(OSError):
        for rule in sorted((config / "rules").glob("*.md")):
            _instructions(out, agent, rule)
    _skills(out, agent, gemini / "skills")
    _skills(out, agent, gemini / "antigravity-cli" / "skills")


def _others(out: list[Item], problems: list[str]) -> None:
    home = Path.home()
    _mcp_json(out, problems, "Cursor", home / ".cursor" / "mcp.json")
    with contextlib.suppress(OSError, ValueError, AttributeError):
        hooks = (_read_json(home / ".cursor" / "hooks.json") or {}).get("hooks") or {}
        for event, entries in hooks.items():
            for entry in entries if isinstance(entries, list) else []:
                cmd = entry.get("command", "") if isinstance(entry, dict) else entry
                out.append(Item("Cursor", "hook", event, _short(cmd), str(home / ".cursor" / "hooks.json"),
                                adds_context=event in ("sessionStart", "beforeSubmitPrompt"),
                                how="edit ~/.cursor/hooks.json", digest=_digest(entry)))
    gemini = home / ".gemini"
    _mcp_json(out, problems, "Gemini CLI", gemini / "settings.json")
    _instructions(out, "Gemini CLI", gemini / "GEMINI.md")
    with contextlib.suppress(OSError):
        for d in sorted((gemini / "extensions").iterdir()):
            if d.is_dir() and (d / "gemini-extension.json").is_file():
                out.append(Item("Gemini CLI", "extension", d.name, "", str(d),
                                how=f"gemini extensions uninstall {d.name}",
                                description=_manifest_description(d / "gemini-extension.json")))
    _antigravity(out, problems, gemini)
    _mcp_json(out, problems, "Copilot CLI", home / ".copilot" / "mcp-config.json")
    oc = home / ".config" / "opencode"
    for name in ("opencode.json", "opencode.jsonc"):
        path = oc / name
        try:
            data = _read_json(path, lenient=True) or {}
        except (OSError, ValueError) as e:
            problems.append(f"{path}: not readable ({type(e).__name__})")
            continue
        # 2.x: mcp.servers.<name> and plugins; 1.x: mcp.<name> and plugin. Its plugins are a string or {"package": …}.
        mcp = data.get("mcp") if isinstance(data.get("mcp"), dict) else {}
        two = isinstance(mcp.get("servers"), dict) and all(isinstance(v, dict) for v in mcp["servers"].values())
        for server, spec in (mcp["servers"] if two else mcp).items():
            out.append(Item("opencode", "MCP server", server, _server_detail(spec), str(path), how=f"edit mcp in {path}",
                            look=OPENCODE_2 if two else "", digest=_server_digest(spec)))
        for key, look in (("plugin", ""), ("plugins", OPENCODE_2)):
            for plugin in data.get(key) if isinstance(data.get(key), list) else []:
                name = str(plugin.get("package", "")) if isinstance(plugin, dict) else str(plugin)
                if look and (name == "*" or name.startswith(("-", "opencode."))):  # turned off, or its own built-in ones
                    continue
                out.append(Item("opencode", "plugin", name, "", str(path), how=f"edit {key} in {path}", look=look))
    _code(out, problems, "opencode", "plugin", oc / "plugins", look=OPENCODE_2)
    _skills(out, "opencode", oc / "skills", look=OPENCODE_2)
    _instructions(out, "opencode", oc / "AGENTS.md", look=OPENCODE_2)


def _code(out: list[Item], problems: list[str], agent: str, kind: str, root: Path, look: str = "") -> None:
    """Code an agent loads from a folder of its own: each script, or folder of them, with a hash of each file
    (a folder's in _read_skills, which reads one again only when it changed)."""
    if not root.is_dir():
        return
    try:
        for path in sorted(root.iterdir()):
            if path.name.startswith(".") or path.name == "node_modules":
                continue
            if path.is_dir() and any(path.iterdir()):
                files = {}
            elif path.is_file() and path.suffix.lower() in skillfiles.SCRIPTS:
                files = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()[:16]}
            else:
                continue
            out.append(Item(agent, kind, path.name, "", str(path), how=f"delete {path}", files=files, look=look))
    except OSError as e:
        problems.append(f"{root}: not readable ({type(e).__name__})")


def _pi(out: list[Item], problems: list[str]) -> None:
    """pi: its packages, extensions, MCP servers, skills and instructions, by the docs it ships (1.10.0)."""
    from .clients import pi_dir

    agent, root = "pi", pi_dir()
    path = root / "settings.json"
    try:
        s = _read_json(path) or {}
        for key in ("packages", "extensions"):
            for spec in s.get(key) if isinstance(s.get(key), list) else []:
                name = str(spec.get("source", "") if isinstance(spec, dict) else spec)
                out.append(Item(agent, key[:-1], name, "", str(path), how=f"pi remove {name}" if key == "packages" else f"edit {key} in {path}"))
    except (OSError, ValueError, AttributeError) as e:
        problems.append(f"{path}: not readable ({type(e).__name__})")
    _code(out, problems, agent, "extension", root / "extensions")
    _skills(out, agent, root / "skills")
    for name in ("AGENTS.md", "AGENTS.override.md", "CLAUDE.md", "SYSTEM.md", "APPEND_SYSTEM.md"):
        _instructions(out, agent, root / name)
    _mcp_json(out, problems, agent, root / "mcp.json")


def scan() -> tuple[list[Item], list[str]]:
    """Everything each agent has now, and the files keepmum could not read."""
    items: list[Item] = []
    problems: list[str] = []
    for read in (_claude, _codex, _others, _pi, _shared, _read_skills):
        try:
            read(items, problems)
        except Exception as e:  # one agent's odd file never hides the others
            problems.append(f"{read.__name__.strip('_')}: {type(e).__name__}")
    # Two that read alike up to where `detail` is cut share an id: a change to either is a change to both.
    alike: dict[str, list[str]] = {}
    for i in items:
        alike.setdefault(i.id, []).append(i.digest)
    for i in items:
        if len(alike[i.id]) > 1 and i.digest:
            i.digest = _digest(sorted(alike[i.id]))
    return items, problems


# --- What you already have -------------------------------------------------------------------

@contextlib.contextmanager
def _locked():
    path = state_file()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(path.with_name(path.name + ".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _load() -> dict | None:
    try:
        data = json.loads(state_file().read_text())
        return data if isinstance(data, dict) and isinstance(data.get("known"), dict) else None
    except (OSError, ValueError):
        return None


def _save(data: dict) -> None:
    path = state_file()
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _entry(item: Item, since: float) -> dict:
    entry = {"agent": item.agent, "kind": item.kind, "name": item.name, "since": round(since)}
    return entry | ({} if item.files is None else {"files": item.files}) | ({"digest": item.digest} if item.digest else {})


def _replaced(items: list[Item], known: dict) -> dict[str, str]:
    """Items there in place of one you kept, whose id changed with what it runs: {id now: id kept}. Only
    where one went and one came under a name: of two, keepmum cannot say which took the place of which."""
    def by_name(rows) -> dict[tuple, set[str]]:
        out: dict[tuple, set[str]] = {}
        for key, name in rows:
            out.setdefault(name, set()).add(key)
        return out

    current = {i.id for i in items}
    came = by_name((i.id, (i.agent, i.kind, i.name)) for i in items if i.id not in known and i.kind in REPLACED)
    went = by_name((k, (v.get("agent"), v.get("kind"), v.get("name"))) for k, v in known.items() if k not in current)
    return {min(ids): min(went[name]) for name, ids in came.items() if len(ids) == 1 == len(went.get(name, ()))}


def _changed(item: Item, known: dict) -> list[str]:
    """What differs from what you kept under the same id: a skill's files, or what a hook or server runs."""
    kept = known.get(item.id) or {}
    if item.digest and kept.get("digest", item.digest) != item.digest:
        return [REPLACED[item.kind]]
    before = kept.get("files")
    return skillfiles.changed(before, item.files) if isinstance(before, dict) and item.files is not None else []


def ensure_baseline() -> bool:
    """The first look: what the agents have now is what you already have. True if it was taken now."""
    with _locked():
        state = _load()
    if state is not None:
        _first_look_for_new_agents()
        _first_look_at_skills()
        _first_look_at_whole_entries()
        return False
    with _locked():
        if _load() is not None:
            return False
        items, _ = scan()
        now = time.time()
        _save({"version": 1, "since": round(now), "agents": list(LOOKS),
               "known": {i.id: _entry(i, now) for i in items if i.presumed}})
        return True


def _first_look_for_new_agents() -> None:
    """An agent, or a file of one, keepmum did not read when it first looked: what is there now is what you have."""
    with _locked():
        state = _load()
        if state is None:
            return
        looked = state.get("agents", list(FIRST_AGENTS))
        added = [a for a in LOOKS if a not in looked]
        if not added:
            return
        items, _ = scan()
        now = time.time()
        for i in items:
            if i.look in added and i.presumed and i.id not in state["known"]:
                state["known"][i.id] = _entry(i, now)
        if OPENCODE_2 in added and all(i.agent != "opencode" or i.name != "servers" for i in items):
            # opencode 2's mcp.servers was read as one server of that name: it is not gone, it never was.
            state["known"] = {k: v for k, v in state["known"].items()
                              if (v.get("agent"), v.get("kind"), v.get("name")) != ("opencode", "MCP server", "servers")}
        state["agents"] = list(dict.fromkeys([*looked, *added]))
        _save(state)


def _first_look_at_skills() -> None:
    """Skills kept before keepmum read their files (0.1.0a18 and earlier) get their hashes now, and stay
    yours; one with a strong sign is new until you keep it, since nobody was shown the sign."""
    with _locked():
        state = _load()
        if state is None or all("files" in k for k in state["known"].values() if k.get("kind") == "skill"):
            return
        items, _ = scan()
        current = {i.id: i for i in items}
        for key, entry in list(state["known"].items()):
            if entry.get("kind") != "skill" or "files" in entry:
                continue
            item = current.get(key)
            if item is None:  # gone: if it comes back, all of it is a change
                entry["files"] = {}
            elif not item.presumed:
                del state["known"][key]
            elif item.files is not None:
                entry["files"] = item.files
        _save(state)


def _first_look_at_whole_entries() -> None:
    """Hooks, status lines and servers kept when keepmum compared only the start of a long command (0.1.0a18
    and earlier) get their hash now, and stay yours."""
    def without(entry: dict) -> bool:
        return entry.get("kind") in DIGESTED and "digest" not in entry

    with _locked():
        state = _load()
        if state is None or not any(map(without, state["known"].values())):
            return
        items, _ = scan()
        current = {i.id: i.digest for i in items}
        for key, entry in state["known"].items():
            if without(entry):
                entry["digest"] = current.get(key, "")  # gone: if it comes back, it is a change
        _save(state)


def check() -> dict:
    """Every item now, each marked new or not, and what went away since you last reviewed.
    Read-only: before the first look there is nothing to compare with, so nothing is new."""
    items, problems = scan()
    state = _load()
    known = (state or {}).get("known", {})
    looked = set((state or {}).get("agents", FIRST_AGENTS))
    # What stands in for one you kept has changed; that one is not gone.
    replaced = _replaced([i for i in items if i.look in looked], known)
    current = {i.id for i in items} | set(replaced.values())
    rows = []
    for i in items:
        d = i.as_dict()
        # An agent keepmum has not looked at yet has nothing new: its first look is still to come.
        d["changed"] = [REPLACED[i.kind]] if i.id in replaced else _changed(i, known)
        d["new"] = state is not None and i.look in looked and (i.id not in known or bool(d["changed"]))
        if (kept := replaced.get(i.id, i.id)) in known:
            d["since"] = known[kept].get("since")
        rows.append(d)
    gone = [dict(v, id=k) for k, v in known.items() if k not in current]
    return {"items": rows, "new": sum(r["new"] for r in rows), "gone": gone, "problems": problems,
            "watching": state is not None, "watching_since": (state or {}).get("since")}


def tally(rows: list[dict]) -> str:
    """How many of check()'s new rows were added and how many changed: "3 new and 2 changed"."""
    changed = sum(bool(r.get("changed")) for r in rows)
    return " and ".join(f"{n} {what}" for n, what in ((len(rows) - changed, "new"), (changed, "changed")) if n)


def why(row: dict) -> list[str]:
    """What deserves a look in one of check()'s rows, in words: what changed in a skill, then its signs."""
    changed = row.get("changed") or []
    return ([f"changed since you kept it: {skillfiles.named(changed)}"] if changed else []) + [s["text"] for s in row.get("signs") or []]


def keep(ids: list[str] | None = None) -> int:
    """Mark items as yours (all new ones when `ids` is empty), and forget the ones that went away."""
    with _locked():
        state = _load() or {"version": 1, "since": round(time.time()), "agents": list(LOOKS), "known": {}}
        items, _ = scan()
        now = time.time()
        current = {i.id for i in items}
        replaced = _replaced(items, state["known"])
        added = 0
        for i in items:
            if (i.id not in state["known"] or _changed(i, state["known"])) and (not ids or i.id in ids):
                state["known"][i.id] = _entry(i, now)
                state["known"].pop(replaced.get(i.id), None)  # what it took the place of: if that comes back, it is a change
                added += 1
        if not ids:
            state["known"] = {k: v for k, v in state["known"].items() if k in current}
        _save(state)
        return added


# --- Taking one out --------------------------------------------------------------------------

def _backup(path: Path) -> Path:
    d = backup_dir()
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = d / f"{path.name}.{time.strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(path, dest)
    os.chmod(dest, 0o600)
    return dest


def _write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".keepmum-tmp")
    tmp.write_text(text)
    os.chmod(tmp, path.stat().st_mode & 0o777)
    os.replace(tmp, path)


def _remove_json(path: Path, loc: list) -> str:
    data = json.loads(path.read_text())
    if loc[0] == "claude-hook":
        event, gi, hi = loc[1], loc[2], loc[3]
        groups = data["hooks"][event]
        del groups[gi]["hooks"][hi]
        if not groups[gi]["hooks"]:
            del groups[gi]
        if not groups:
            del data["hooks"][event]
    elif loc[1] == "enabledPlugins":
        data["enabledPlugins"][loc[2]] = False  # disabled, as Claude Code's own /plugin disable leaves it
    else:
        node = data
        for key in loc[1:-1]:
            node = node[key]
        del node[loc[-1]]
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _header_path(line: str) -> list | None:
    """The key path of a TOML table header line (`[hooks.state."a:b"]`), or None."""
    s = line.strip()
    if not s.startswith("["):
        return None
    try:
        node = tomllib.loads(s + "\n")
    except tomllib.TOMLDecodeError:
        return None
    path = []
    while isinstance(node, dict) and len(node) == 1:
        (key, node), = node.items()
        path.append(key)
        if isinstance(node, list):
            node = node[-1] if node else {}
    return path


def _pruned(node):
    if isinstance(node, dict):
        out = {k: _pruned(v) for k, v in node.items()}
        return {k: v for k, v in out.items() if v != {}}
    return node


def _remove_toml(path: Path, keys: list) -> str:
    text = path.read_text()
    before = tomllib.loads(text)
    out, skipping = [], False
    for line in text.splitlines(keepends=True):
        header = _header_path(line)
        if header is not None:
            skipping = header[: len(keys)] == keys
        if not skipping:
            out.append(line)
    new = "".join(out)
    after = tomllib.loads(new)
    expected = copy.deepcopy(before)
    node = expected
    for key in keys[:-1]:
        node = node[key]
    del node[keys[-1]]
    if _pruned(after) != _pruned(expected):
        raise ExtensionError(f"{path}: this entry is not a table of its own (an inline or dotted key); "
                             f"remove {'.'.join(keys)} by hand")
    return new


def remove(item_id: str) -> tuple[Item, Path]:
    """Take one item out of its agent's settings. Returns it and the backup made first."""
    items, _ = scan()
    item = next((i for i in items if i.id == item_id), None)
    if item is None:
        raise ExtensionError(f"no item {item_id} (`keepmum extensions` lists them)")
    if not item.removable:
        raise ExtensionError(f"keepmum does not edit {item.file} for this; {item.how}")
    path = Path(item.file)
    try:
        new = _remove_toml(path, item.loc[1:]) if item.loc[0] == "toml" else _remove_json(path, item.loc)
    except (OSError, ValueError, KeyError, IndexError, tomllib.TOMLDecodeError) as e:
        raise ExtensionError(f"{path}: could not take it out ({type(e).__name__}); nothing was changed") from e
    saved = _backup(path)
    _write(path, new)
    with _locked():
        state = _load()
        if state is not None:
            state["known"].pop(_replaced(items, state["known"]).get(item.id, item.id), None)
            _save(state)
    return item, saved
