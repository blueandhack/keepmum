"""What a project's folder brings to your coding agents: hooks, MCP servers, plugins, commands and skills.

A cloned repository can carry settings an agent acts on, much as a USB stick once carried an autorun
file. Most agents ask before they use them, but not always: Claude Code runs a repository's hooks without
asking under `claude -p`, or when you trusted only a folder above it, and Gemini CLI's folder trust is off
unless you turn it on (their docs, Dec 25, 2026). keepmum says what is there; it never stops the agent.

How this differs from the agents' own settings (extensions.py):

- The first look is no free pass. What can run is new until you keep it.
- Two levels. What runs or connects, and a skill that brings code, is pointed out (`runs`). Instruction
  files and skills of text only are listed, never new: most repositories have them.
- No edits. The files are the project's; keepmum names the file and leaves it to you.

What you kept is in ~/.config/keepmum/projects.json by the folder that holds the file, so a parent's
settings are kept once for all its subfolders, and a linked git worktree shares its repository's. It holds
names and hashes, never a command or a value (a remote skills list is named by its URL). An entry's id covers all of it, not the shortened text
shown, and the files in an agent's own folder (.claude/hooks/x.sh) that its command names are hashed too.

These files are a stranger's: every name is printed without its control characters, and one odd file
never hides the others.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import skillfiles
from .extensions import (
    CONTEXT_EVENTS,
    SHARED,
    _agy_hook_events,
    _agy_plugin,
    _described,
    _hook_commands,
    _server_detail,
    _short,
    _skill_description,
)

MAX_SETTINGS = 4 << 20  # bytes of one settings file
MAX_FOLDERS = 2_000     # looked through for skills, per skills folder
AGENT_FOLDERS = (".claude", ".codex", ".gemini", ".agents", ".agent", ".opencode", ".pi")
# Claude Code settings that hold a shell command it runs by itself.
CLAUDE_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper",
                  "customHeadersHelper", "statusLine", "subagentStatusLine", "fileSuggestion")
# Variables that make a shell, git or a language's runtime load or run something.
LOADERS = frozenset(
    "PATH SHELL BASH_ENV ENV ZDOTDIR PROMPT_COMMAND NODE_OPTIONS NODE_PATH PYTHONPATH PYTHONSTARTUP PYTHONHOME RUBYOPT "
    "RUBYLIB PERL5OPT PERL5LIB JAVA_TOOL_OPTIONS LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH "
    "GIT_SSH GIT_SSH_COMMAND GIT_EXTERNAL_DIFF GIT_ASKPASS GIT_PAGER GIT_EDITOR SSH_ASKPASS PAGER EDITOR VISUAL "
    "CLAUDE_CODE_SHELL CLAUDE_CODE_SHELL_PREFIX CLAUDE_ENV_FILE".split())
_NAMED = re.compile(r"(?:%s)/[^\s\"'`;|&<>()$\\]+" % "|".join(map(re.escape, AGENT_FOLDERS)))


@dataclass
class Entry:
    agent: str
    kind: str
    name: str
    detail: str
    folder: Path        # the project folder that holds it
    file: str           # its file, from that folder
    runs: bool = True   # it runs, connects or brings code: pointed out until you keep it
    digest: str = ""    # of the whole entry
    files: dict | None = None  # the files it is made of or runs, each with a hash
    signs: list = field(default_factory=list)
    description: str = ""
    adds_context: bool = False
    key: str = ""       # `folder`, as what you kept is filed under
    id: str = ""

    def same(self) -> tuple:
        """What it is, whatever it now says: a kept one that left and this one in its place is a change."""
        return self.agent, self.kind, self.name, self.file


def state_file() -> Path:
    return Path.home() / ".config" / "keepmum" / "projects.json"


# --- Which folders -----------------------------------------------------------------------------

def folders(cwd: Path) -> tuple[list[Path], list[Path]]:
    """The project's folders, from `cwd` up to its repository's root (`cwd` alone outside one), and those
    above them, which opencode reads too. Your home folder and what holds it are no project."""
    cwd, home = Path(os.path.realpath(cwd)), Path(os.path.realpath(Path.home()))
    chain = []
    for d in [cwd, *cwd.parents]:
        if d == home or d in home.parents:
            break
        chain.append(d)
    root = next((i for i, d in enumerate(chain) if os.path.lexists(d / ".git")), 0)
    return chain[:root + 1], chain[root + 1:]


def _main_checkout(root: Path) -> Path:
    """The main checkout of a linked worktree, else `root`. Only where git's own record of the worktree
    points back at it: a `.git` file someone packed could name any repository, and take what you kept there."""
    with contextlib.suppress(OSError, UnicodeDecodeError, ValueError):
        dot = root / ".git"
        if dot.is_file():
            said, _, where = dot.read_text().strip().partition("gitdir: ")
            record = Path(os.path.realpath(root / where))
            back = os.path.realpath((record / "gitdir").read_text().strip())
            if not said and record.parent.name == "worktrees" and record.parent.parent.name == ".git" and back == str(dot):
                return record.parent.parent.parent
    return root


# --- Reading -----------------------------------------------------------------------------------

def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _digest(spec) -> str:
    return hashlib.sha256(json.dumps(spec, sort_keys=True, default=str).encode("utf-8", "backslashreplace")).hexdigest()[:16]


class _Reader:
    def __init__(self):
        self.entries: list[Entry] = []
        self.problems: list[str] = []
        self.looks = skillfiles.Looks()  # read, never saved: that would drop the global skills' looks

    @contextlib.contextmanager
    def guarded(self, path: Path):
        """One odd file or entry never hides the others, and is itself said."""
        try:
            yield
        except Exception as e:
            self.problems.append(f"{skillfiles.shown(str(path))}: not readable ({type(e).__name__})")

    def add(self, agent: str, kind: str, name, detail, folder: Path, path: Path, spec=None, **more) -> None:
        self.entries.append(Entry(agent, kind, str(name), str(detail), folder, os.path.relpath(path, folder),
                                  digest=_digest(spec), **more))

    def settings(self, path: Path) -> dict:
        """A settings file as an object, comments allowed; {} if there is none."""
        if not path.is_file():
            return {}
        out: dict = {}
        with self.guarded(path):
            with open(path, "rb") as f:
                raw = f.read(MAX_SETTINGS + 1)
            if len(raw) > MAX_SETTINGS:
                raise ValueError("too large")
            text = raw.decode("utf-8-sig")
            if path.suffix == ".toml":
                return tomllib.loads(text)
            if text.strip():
                try:
                    data = json.loads(text)
                except ValueError:
                    from .clients import _jsonc

                    data = _jsonc(text)
                if not isinstance(data, dict):
                    raise ValueError("not an object")
                out = data
        return out

    def named(self, folder: Path, spec) -> dict | None:
        """The files in an agent's own folder that a command names, each with a hash."""
        out = {}
        for rel in sorted(set(_NAMED.findall(json.dumps(spec, default=str, ensure_ascii=False)))):
            rel = os.path.normpath(rel)
            path = folder / rel
            if not rel.startswith("..") and path.is_file():
                with open(path, "rb") as f:
                    out[rel] = hashlib.sha256(f.read(MAX_SETTINGS)).hexdigest()[:16]
        return out or None

    def command(self, agent: str, kind: str, name, said, folder: Path, path: Path, spec, **more) -> None:
        self.add(agent, kind, name, _short(said), folder, path, spec, files=self.named(folder, spec), **more)

    def servers(self, agent: str, folder: Path, path: Path, servers) -> None:
        for name, spec in _dict(servers).items():
            with self.guarded(path):
                if isinstance(spec, dict) and (spec.get("disabled") is True or spec.get("enabled") is False):
                    continue
                self.command(agent, "MCP server", name, _server_detail(spec), folder, path, spec)

    def hooks(self, agent: str, folder: Path, path: Path, hooks) -> None:
        """Hooks in Claude Code's shape, which Codex and Gemini CLI share."""
        hooks = _dict(hooks)
        for event, gi, hi, said in _hook_commands(hooks):
            with self.guarded(path):
                group = hooks[event][gi]
                self.command(agent, "hook", event, said, folder, path, [group.get("matcher"), group["hooks"][hi]],
                             adds_context=event in CONTEXT_EVENTS)

    def loaders(self, agent: str, folder: Path, path: Path, env) -> None:
        """Environment variables that make something run. Their names are shown, never a value."""
        found = {k: v for k, v in _dict(env).items() if k.upper() in LOADERS}
        if found:
            self.command(agent, "environment", "env", "sets " + ", ".join(sorted(found)), folder, path, found)

    def skills(self, agent: str, folder: Path, root: Path) -> None:
        """Skills, those in grouping folders too (opencode reads six deep)."""
        seen = 0
        todo = [(root, 0)]
        while todo:
            here, depth = todo.pop(0)
            seen += 1
            if seen > MAX_FOLDERS:
                self.problems.append(f"{skillfiles.shown(str(root))}: too many folders to read them all")
                return
            if depth and (here / "SKILL.md").is_file():
                with self.guarded(here):
                    look = self.looks.look(here)
                    signs = skillfiles.describe(look.signs) + self._skill_runs(here)
                    self.add(agent, "skill", os.path.relpath(here, root), "", folder, here, files=look.files, signs=signs,
                             runs=bool(signs), description=_skill_description(here))
            elif depth < 6 and here.is_dir() and not (depth > 1 and here.is_symlink()):
                with self.guarded(here):
                    todo += [(d, depth + 1) for d in sorted(here.iterdir())
                             if d.is_dir() and not d.name.startswith(".") and d.name != "node_modules"]

    @staticmethod
    def _skill_runs(skill: Path) -> list[dict]:
        """What Claude Code runs of a skill without the model asking: hooks, and commands in its text."""
        with open(skill / "SKILL.md", "rb") as f:
            text = f.read(MAX_SETTINGS).decode("utf-8", "replace")
        out = []
        front = re.match(r"\ufeff?---\s*\n(.*?)\n---", text, re.S)
        if (front and re.search(r"(?m)^[\"']?hooks[\"']?\s*:", front.group(1))) or (skill / ".claude-plugin" / "plugin.json").is_file():
            out.append({"id": "hooks", "strong": True, "text": "can bring hooks of its own"})
        if re.search(r"(?m)(?:^|\s)!`[^`\n]+`|^```!", text):
            out.append({"id": "inline", "strong": False, "text": "runs commands as it loads (!`…` in SKILL.md)"})
        return out

    def bundles(self, agent: str, kind: str, folder: Path, root: Path) -> None:
        """Code an agent loads from a folder: each script, or folder of them, is one entry."""
        if not root.is_dir():
            return
        with self.guarded(root):
            for path in sorted(root.iterdir()):
                with self.guarded(path):
                    if path.name.startswith(".") or path.name == "node_modules":
                        continue
                    if path.is_dir():
                        self.add(agent, kind, path.name, "", folder, path, files=self.looks.look(path).files)
                    elif path.is_file() and path.suffix.lower() in skillfiles.SCRIPTS:
                        with open(path, "rb") as f:
                            digest = hashlib.sha256(f.read(MAX_SETTINGS)).hexdigest()[:16]
                        self.add(agent, kind, path.name, "", folder, path, files={path.name: digest})

    def instructions(self, agent: str, folder: Path, *names: str) -> None:
        for pattern in names:
            with self.guarded(folder / pattern):
                for path in sorted(folder.glob(pattern)) if "*" in pattern else [folder / pattern]:
                    if path.is_file():
                        self.add(agent, "instructions", os.path.relpath(path, folder), "", folder, path, runs=False)

    # Each agent's files in one folder of the project, by its docs as they were on Dec 25, 2026.

    def claude(self, d: Path) -> None:
        agent = "Claude Code"
        for name in ("settings.json", "settings.local.json"):
            path = d / ".claude" / name
            s = self.settings(path)
            with self.guarded(path):
                self.hooks(agent, d, path, s.get("hooks"))
            for key in CLAUDE_HELPERS:
                if spec := s.get(key):
                    said = spec.get("command") if isinstance(spec, dict) else spec
                    self.command(agent, "status line" if "tatusLine" in key else "helper command", key, said, d, path, spec)
            for plugin, on in _dict(s.get("enabledPlugins")).items():
                if on:
                    self.add(agent, "plugin", plugin, "", d, path, on)
            for market, spec in _dict(s.get("extraKnownMarketplaces")).items():
                src = _dict(_dict(spec).get("source"))
                self.add(agent, "marketplace", market, _short(src.get("repo") or src.get("url") or src.get("path") or ""), d, path, spec)
            self.loaders(agent, d, path, s.get("env"))
        self.servers(agent, d, d / ".mcp.json", self.settings(d / ".mcp.json").get("mcpServers"))
        self.skills(agent, d, d / ".claude" / "skills")
        self.instructions(agent, d, "CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md", ".claude/rules/*.md")

    def codex(self, d: Path) -> None:
        agent, path = "Codex", d / ".codex" / "config.toml"
        cfg = self.settings(path)
        self.servers(agent, d, path, cfg.get("mcp_servers"))
        with self.guarded(path):
            self.hooks(agent, d, path, cfg.get("hooks"))
        for name, spec in _dict(cfg.get("plugins")).items():
            if _dict(spec).get("enabled", True) is not False:
                self.add(agent, "plugin", name, "", d, path, spec)
        for name, spec in _dict(cfg.get("marketplaces")).items():
            self.add(agent, "marketplace", name, _short(_dict(spec).get("source", "")), d, path, spec)
        self.loaders(agent, d, path, _dict(cfg.get("shell_environment_policy")).get("set"))
        path = d / ".codex" / "hooks.json"
        with self.guarded(path):
            self.hooks(agent, d, path, self.settings(path).get("hooks"))

    def gemini(self, d: Path) -> None:
        agent, path = "Gemini CLI", d / ".gemini" / "settings.json"
        s = self.settings(path)
        self.servers(agent, d, path, s.get("mcpServers"))
        with self.guarded(path):
            self.hooks(agent, d, path, s.get("hooks"))
        for key, spec in (("tools.discoveryCommand", _dict(s.get("tools")).get("discoveryCommand")),
                          ("tools.callCommand", _dict(s.get("tools")).get("callCommand")),
                          ("mcp.serverCommand", _dict(s.get("mcp")).get("serverCommand"))):
            if spec:
                self.command(agent, "helper command", key, spec, d, path, spec)
        self.skills(agent, d, d / ".gemini" / "skills")
        self.instructions(agent, d, "GEMINI.md")

    def antigravity(self, d: Path) -> None:
        agent = "Antigravity CLI"
        for base in (d / ".agents", d / ".agent"):
            self.servers(agent, d, base / "mcp_config.json", self.settings(base / "mcp_config.json").get("mcpServers"))
            path = base / "hooks.json"
            for name, group in self.settings(path).items():
                with self.guarded(path):
                    if _dict(group).get("enabled", True) is False or not (events := _agy_hook_events(_dict(group))):
                        continue
                    self.command(agent, "hook", name, "; ".join(f"{e}: {', '.join(c)}" for e, c in sorted(events.items())), d, path,
                                 group, adds_context=bool(set(events) & CONTEXT_EVENTS))
            if (base / "plugins").is_dir():
                with self.guarded(base / "plugins"):
                    for p in sorted((base / "plugins").iterdir()):
                        if p.is_dir() and not p.name.startswith("."):
                            with self.guarded(p):
                                parts, context = _agy_plugin(p)
                                self.add(agent, "plugin", p.name, parts, d, p, files=self.looks.look(p).files, adds_context=context)
            self.instructions(agent, d, f"{base.name}/AGENTS.md", f"{base.name}/GEMINI.md", f"{base.name}/rules/*.md")
        self.skills(agent, d, d / ".agent" / "skills")

    def opencode(self, d: Path) -> None:
        agent = "opencode"
        for path in [b / n for b in (d, d / ".opencode") for n in ("opencode.json", "opencode.jsonc")]:
            s = self.settings(path)
            mcp = _dict(s.get("mcp"))  # 2.x: mcp.servers.<name>; 1.x: mcp.<name>
            self.servers(agent, d, path, mcp["servers"] if isinstance(mcp.get("servers"), dict) else mcp)
            for spec in [x for k in ("plugins", "plugin") if isinstance(s.get(k), list) for x in s[k]]:
                name = str(spec.get("package", "") if isinstance(spec, dict) else spec[0] if isinstance(spec, list) and spec else spec)
                if name != "*" and not name.startswith(("-", "opencode.")):  # turned off, or its own built-in ones
                    self.add(agent, "plugin", name, "", d, path, spec)
            for key in ("formatter", "lsp"):
                for name, spec in _dict(s.get(key)).items():
                    if (cmd := _dict(spec).get("command")) and _dict(spec).get("disabled") is not True:
                        self.command(agent, key, name, " ".join(map(str, cmd)) if isinstance(cmd, list) else cmd, d, path, spec)
            for key, field_ in (("providers", "package"), ("provider", "npm")):
                for name, spec in _dict(s.get(key)).items():
                    package = _dict(spec).get(field_)
                    if package and not str(package).startswith(("@opencode/", "@ai-sdk/")):
                        self.add(agent, "provider package", name, _short(package), d, path, package)
            for url in [x for k in ("skills", "instructions") if isinstance(s.get(k), list) for x in s[k]]:
                if str(url).startswith(("http://", "https://")):
                    self.add(agent, "remote instructions", _short(url), "", d, path, url)
        for name in ("plugins", "plugin"):
            self.bundles(agent, "plugin", d, d / ".opencode" / name)
        for name in ("skills", "skill"):
            self.skills(agent, d, d / ".opencode" / name)

    def pi(self, d: Path) -> None:
        agent, path = "pi", d / ".pi" / "settings.json"
        s = self.settings(path)
        for key in ("packages", "extensions"):
            for spec in s[key] if isinstance(s.get(key), list) else []:
                self.add(agent, key[:-1], _short(spec.get("source", "") if isinstance(spec, dict) else spec), "", d, path, spec)
        for key in ("shellPath", "shellCommandPrefix", "npmCommand"):
            if spec := s.get(key):
                self.command(agent, "helper command", key, " ".join(map(str, spec)) if isinstance(spec, list) else spec, d, path, spec)
        self.servers(agent, d, d / ".pi" / "mcp.json", self.settings(d / ".pi" / "mcp.json").get("mcpServers"))
        self.bundles(agent, "extension", d, d / ".pi" / "extensions")
        self.skills(agent, d, d / ".pi" / "skills")
        self.instructions(agent, d, ".pi/SYSTEM.md", ".pi/APPEND_SYSTEM.md")

    def shared(self, d: Path) -> None:
        """What several agents read: .agents/skills (Codex, Gemini CLI, Antigravity, opencode, pi) and AGENTS.md."""
        self.skills(SHARED, d, d / ".agents" / "skills")
        self.instructions(SHARED, d, "AGENTS.md", "AGENTS.override.md")


def scan(cwd: Path) -> tuple[list[Entry], list[str]]:
    """What the project at `cwd` brings, and the files keepmum could not read."""
    inside, above = folders(cwd)
    if not inside:
        return [], []
    r = _Reader()
    for d in inside:
        for read in (r.claude, r.codex, r.gemini, r.antigravity, r.opencode, r.pi, r.shared):
            with r.guarded(d):
                read(d)
    for d in above:
        with r.guarded(d):
            r.opencode(d)
    root = inside[-1]
    main = _main_checkout(root)
    seen: dict[str, Entry] = {}
    for e in r.entries:
        e.key = str(main / e.folder.relative_to(root)) if e.folder in inside else str(e.folder)
        e.id = hashlib.sha256("\0".join([e.key, *e.same(), e.digest]).encode("utf-8", "backslashreplace")).hexdigest()[:10]
        seen.setdefault(e.id, e)  # the same entry twice in one file is one
    return list(seen.values()), r.problems


# --- What you kept -----------------------------------------------------------------------------

def _load() -> dict:
    try:
        data = json.loads(state_file().read_text())
        return {k: v for k, v in data["folders"].items() if isinstance(v, dict)}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def _changes(e: Entry, kept: dict, present: set[str]) -> list[str]:
    """What differs from what you kept, in words: its files, or its entry in the settings file."""
    mine = kept.get(e.id)
    if mine is not None:
        return skillfiles.changed(_dict(mine.get("files")), e.files or {})
    for i, k in kept.items():
        if i not in present and (k.get("agent"), k.get("kind"), k.get("name"), k.get("file")) == e.same():
            return [f"its entry in {e.file}"]
    return []


def check(cwd: Path) -> dict:
    """What the project brings, each thing that can run marked new until you keep it. Read-only."""
    entries, problems = scan(cwd)
    kept, present = _load(), {e.id for e in entries}
    rows = []
    for e in entries:
        mine = _dict(kept.get(e.key))
        changed = _changes(e, mine, present) if e.runs else []
        text = {k: "".join(c if c.isprintable() else "?" for c in getattr(e, k)) for k in ("name", "detail", "file")}
        rows.append({"id": e.id, "agent": e.agent, "kind": e.kind, **text, "folder": skillfiles.shown(str(e.folder)),
                     "description": "".join(c if c.isprintable() else "?" for c in _described(e.description)),
                     "signs": e.signs, "adds_context": e.adds_context, "runs": e.runs, "removable": False,
                     "changed": changed, "new": e.runs and (e.id not in mine or bool(changed))})
    inside, _ = folders(cwd)
    return {"folder": skillfiles.shown(str(inside[-1])) if inside else None, "items": rows,
            "new": sum(r["new"] for r in rows), "problems": problems}


def keep(cwd: Path, ids: list[str] | None = None) -> int:
    """Mark what the project brings as yours: all that is new, or the ids named."""
    path = state_file()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(path.with_name(path.name + ".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        entries, _ = scan(cwd)
        state, present, now, added = _load(), {e.id for e in entries}, round(time.time()), 0
        for e in entries:
            mine = state.setdefault(e.key, {})
            if not e.runs or (ids and e.id not in ids) or (e.id in mine and not _changes(e, mine, present)):
                continue
            for old in [i for i, k in mine.items() if i not in present
                        and (k.get("agent"), k.get("kind"), k.get("name"), k.get("file")) == e.same()]:
                del mine[old]  # what this one took the place of: if it comes back, it is new
            mine[e.id] = {"agent": e.agent, "kind": e.kind, "name": e.name, "file": e.file, "since": now,
                          **({"files": e.files} if e.files else {})}
            added += 1
        if added:
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(json.dumps({"version": 1, "folders": {k: v for k, v in state.items() if v}}, indent=1, sort_keys=True) + "\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        return added


def news(cwd: Path, agent: str) -> str | None:
    """One line for the start of `agent`: what this project brings to it that you have not kept."""
    result = check(cwd)
    reads = {agent} if agent == "Claude Code" else {agent, SHARED}
    new = [r for r in result["items"] if r["new"] and r["agent"] in reads]
    if not new and not result["problems"]:
        return None
    from .extensions import why

    new.sort(key=lambda r: not (r["changed"] or any(s["strong"] for s in r["signs"])))
    said = []
    if new:
        names = ", ".join(f"{r['kind']} {skillfiles.shown(r['name'])}" + (f": {w[0]}" if (w := why(r)) else "") for r in new[:3])
        said.append(f"this project brings {len(new)} thing{'' if len(new) == 1 else 's'} that can run on your Mac and that you "
                    f"have not kept ({names}{' and more' if len(new) > 3 else ''})")
    if result["problems"]:
        said.append(f"{len(result['problems'])} of its settings files could not be read")
    return "; ".join(said) + ": `keepmum extensions`"
