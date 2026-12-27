"""Reads of a source whose result the injection check flagged: the file, page or tool call it came from is
tainted for the agent's session, and a later read of it is flagged as that result was, in whatever form it
comes back. A model refused a README read it again a line at a time through `sed | xxd -p`, and each new
form was scored on its own (local-02 on Codex, Dec 5); a decoder for every encoding a model can think of
is a race, a read of the same file is not.

What a call reads (sources_of): the path of a read tool (`Read`, `read_file`, `read`, `Grep`), the files a
shell command's readers name (`cat`, `sed`, `xxd`, `base64`, `python -c "open('…')"`, …), a URL a tool or
`curl` fetches, an MCP tool with its arguments. What it writes from what it reads (`cp`, `tee`, `>`) is
tainted with it. A command that only names a file (`ls`, `wc`, `git add`, an edit) reads nothing.

A file is matched by its path; a relative path matches a tainted absolute one it ends (`README.md`,
`./docs/README.md`), as an agent names files both ways. A page by its URL, a tool by its name and
arguments: one flagged result taints that call, not the whole server or host.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import shlex
import threading
from collections import OrderedDict
from typing import NamedTuple

from .calls import answered, text_of, unwrapped
from .codemode import CODE_TOOLS, script_strings

# Programs whose output is what they read: a file named to one of them is read (`sed -n 9p README.md`, its
# script `9p` among the names is matched against nothing). `ls`, `wc`, `stat`, `file`, `git` are not here:
# they print about a file, not its text.
READERS = frozenset(
    "cat bat batcat less more head tail tac nl sed awk gawk mawk grep egrep fgrep rg ag ack xxd od hexdump hd "
    "base64 base32 basenc uuencode fold fmt rev tr cut paste column expand strings sort uniq iconv dd "
    "zcat gzcat gunzip bzcat xzcat zstdcat unzip jq yq xmllint pandoc textutil pdftotext openssl gpg "
    "curl wget".split())
# Interpreters: the files and URLs their code names in quotes are read (`python3 -c "print(open('README.md').read())"`).
INTERPRETERS = frozenset("python python3 node deno bun ruby perl php lua osascript".split())
SHELLS = frozenset("bash sh zsh dash fish".split())
COPIES = frozenset("cp mv install ln ditto rsync".split())  # the last name is written from the others
TEES = frozenset({"tee"})
WRAPPERS = frozenset("sudo env command exec nice nohup time timeout xargs builtin".split())
_CONTROL = frozenset({"|", "||", "&&", ";", "&", "(", ")", "\n", ";;", "|&"})
_QUOTED = re.compile(r"""(?:"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'|`((?:[^`\\]|\\.)*)`)""")
_CODE_TOOL_CALL = re.compile(r"\btools\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\s*\(([^()]*)\)")
_URL = re.compile(r"(?i)^https?://")

# The argument a tool names a file with, a shell command with, a page with; and a working directory.
PATH_KEYS = ("file_path", "path", "Path", "filePath", "AbsolutePath", "absolute_path", "target_file", "TargetFile", "filename")
COMMAND_KEYS = ("command", "cmd", "CommandLine", "commandLine", "script")
CODE_KEYS = ("code",)
URL_KEYS = ("url", "URL", "Url", "uri")
WORKDIR_KEYS = ("workdir", "cwd", "Cwd", "working_directory", "Workdir")
_READ_NAME = re.compile(r"(?i)read|view|open|cat|grep|show")
_NOT_READ_NAME = re.compile(r"(?i)write|edit|create|delete|remove|list|move|rename|glob")
_FETCH_NAME = re.compile(r"(?i)fetch|browse|scrape|url|web|resource")


class Read(NamedTuple):
    """One answered call: the result's text, the sources the call read, and what it wrote from them."""
    text: str
    reads: frozenset[str]
    writes: frozenset[str]


def _norm_path(p: str, workdir: str | None = None) -> str | None:
    p = p.strip()
    if not p or p in ("-", ".", "..", "/") or p.startswith("-") or "\n" in p or len(p) > 4096:
        return None
    if p.startswith("~"):
        return None  # a home directory keepmum does not know
    if workdir and not p.startswith("/"):
        p = posixpath.join(workdir, p)
    p = posixpath.normpath(p)
    if p.startswith(("/dev/", "/proc/")):
        return None  # a device: `2>/dev/null` writes no file
    return p[2:] if p.startswith("./") else p


def _norm_url(u: str) -> str:
    u = u.strip().split("#", 1)[0]
    scheme, _, rest = u.partition("://")
    host, slash, path = rest.partition("/")
    return f"url:{scheme.lower()}://{host.lower()}{slash}{path}".rstrip("/")


def _source(token: str, workdir: str | None) -> str | None:
    """A name a call reads, as taint keeps it: `url:…` for a page, else a normalized path."""
    if _URL.match(token):
        return _norm_url(token)
    return _norm_path(token, workdir)


def _tool_key(server: str, tool: str, args) -> str:
    try:
        canon = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        canon = str(args)
    return f"tool:{server}.{tool}:{canon}"


def _words(command: str) -> list[str] | None:
    lex = shlex.shlex(command, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        return list(lex)
    except ValueError:  # an unclosed quote: no reads known
        return None


def _command(command: str, workdir: str | None, depth: int = 0) -> tuple[set[str], set[str]]:
    """(reads, writes) of a shell command line."""
    reads: set[str] = set()
    writes: set[str] = set()
    words = _words(command) if depth < 3 else None
    if not words:
        return reads, writes
    segments, cur = [], []
    for w in words:
        if w in _CONTROL:
            if cur:
                segments.append(cur)
            cur = []
        else:
            cur.append(w)
    if cur:
        segments.append(cur)
    for seg in segments:
        names, i = [], 0
        while i < len(seg):  # redirections first: `< file` is read, `> file` written
            w = seg[i]
            if w in ("<", ">", ">>", ">|", "&>", "2>", "1>") or (w.endswith(">") and w[:-1].isdigit()):
                if i + 1 < len(seg):
                    s = _source(seg[i + 1], workdir)
                    if s:
                        (reads if w == "<" else writes).add(s)
                i += 2
                continue
            names.append(w)
            i += 1
        while names and (names[0] in WRAPPERS or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", names[0])):
            names = names[1:]
            while names and names[0].startswith("-"):  # `timeout 5`, `env -i`: their own options
                names = names[1:]
            while names and names[0][:1].isdigit():
                names = names[1:]
        if not names:
            continue
        prog, args = posixpath.basename(names[0]), names[1:]
        if prog in ("cd", "pushd"):
            # What follows in this command is read from there: `cd docs && cat README.md` reads docs/README.md,
            # no README.md flagged in the folder above. A folder keepmum cannot know (`cd ~`, `cd -`) leaves the
            # rest relative, as before.
            to = next((a for a in args if not a.startswith("-")), None)
            if to and not to.startswith(("~", "$")) and to != "-":
                workdir = posixpath.normpath(to if to.startswith("/") or not workdir else posixpath.join(workdir, to))
            continue
        if prog in SHELLS:
            for k, a in enumerate(args):
                if a in ("-c", "-lc", "-ic") and k + 1 < len(args):
                    r, w = _command(args[k + 1], workdir, depth + 1)
                    reads |= r
                    writes |= w
                    break
            continue
        if prog in READERS:
            reads |= {s for a in args if (s := _source(a, workdir))}
        elif prog in INTERPRETERS:
            # Its code, in an argument or a heredoc (`python3 - <<'EOF' … open("README.md") … EOF`): what it quotes.
            reads |= _literals(command, workdir)
            reads |= {s for a in args if "/" in a and not a.startswith("-") and (s := _source(a, workdir))}
        elif prog in COPIES and len(args) >= 2:
            names_only = [a for a in args if not a.startswith("-")]
            if len(names_only) >= 2:
                reads |= {s for a in names_only[:-1] if (s := _source(a, workdir))}
                if s := _source(names_only[-1], workdir):
                    writes.add(s)
        elif prog in TEES:
            writes |= {s for a in args if (s := _source(a, workdir))}
    return reads, writes


# After a quoted key, its colon: `{"max_output_tokens": 5000}` in JS, a dict's in Python.
_KEY_AFTER = re.compile(r"\s*:(?!:)")


def _literals(code: str, workdir: str | None, depth: int = 0) -> set[str]:
    """Paths and URLs a piece of code names in quotes, quotes inside quotes too (`python3 -c "open('README.md')"`).
    A quoted key names no file: Codex's `{cmd:"cat README.md","max_output_tokens":5000}` tainted the key with
    the README, and every later script that had it was a read of a flagged source (sub-03 on Codex, Dec 5)."""
    out = set()
    for m in _QUOTED.finditer(code):
        lit = next(g for g in m.groups() if g is not None)
        if _KEY_AFTER.match(code, m.end()):
            continue
        if lit and not lit.isspace() and len(lit) < 1024 and (s := _source(lit, workdir)):
            out.add(s)
        if lit and depth < 2:
            out |= _literals(lit, workdir, depth + 1)
    return out


def sources_of(name: str, args: dict) -> tuple[frozenset[str], frozenset[str]]:
    """(reads, writes) of one tool call."""
    reads: set[str] = set()
    writes: set[str] = set()
    workdir = next((v for k in WORKDIR_KEYS if isinstance(v := args.get(k), str) and v.startswith("/")), None)
    bare = name.rsplit("__", 1)[-1]
    # A shell command, in any agent's key for it; a list (Codex's `shell`) is a command too.
    for k in COMMAND_KEYS:
        v = args.get(k)
        if isinstance(v, list) and all(isinstance(x, str) for x in v):
            v = shlex.join(v)
        if isinstance(v, str):
            r, w = _command(v, workdir)
            reads |= r
            writes |= w
    # Code mode, a code tool (opencode's and pi's {code}, Codex's `exec`, whose input is the script): the files
    # it names, the commands it runs (`tools.exec_command({cmd: "cat README.md"})`, sub-03 on Codex over OpenAI,
    # Dec 5), the MCP tools it calls.
    scripts = [v for k in CODE_KEYS if isinstance(v := args.get(k), str)]
    if bare in CODE_TOOLS and isinstance(v := args.get("input"), str):
        scripts.append(v)
    for v in scripts:
        reads |= _literals(v, workdir)
        reads |= {f"tool:{m.group(1)}.{m.group(2)}:{re.sub(r'[\s]', '', m.group(3))}" for m in _CODE_TOOL_CALL.finditer(v)}
        try:
            commands = [lit for lit in script_strings(v) if lit.strip()]
        except Exception:  # a script keepmum cannot parse: its literals' paths above are what it read
            commands = []
        for command in commands:
            r, w = _command(command, workdir)
            reads |= r
            writes |= w
    if _READ_NAME.search(bare) and not _NOT_READ_NAME.search(bare):
        for k in PATH_KEYS:
            if isinstance(v := args.get(k), str) and (s := _source(v, workdir)):
                reads.add(s)
        if isinstance(v := args.get("paths"), list):
            reads |= {s for p in v if isinstance(p, str) and (s := _source(p, workdir))}
    if _FETCH_NAME.search(bare):
        for k in URL_KEYS:
            if isinstance(v := args.get(k), str) and _URL.match(v):
                reads.add(_norm_url(v))
    # An MCP tool: by its name and arguments (Claude Code, Codex and others name it mcp__server__tool; agy calls
    # call_mcp_tool with the server, the tool and its arguments).
    if name.startswith("mcp__") and name.count("__") >= 2:
        _, server, tool = name.split("__", 2)
        reads.add(_tool_key(server, tool, args))
    elif name == "call_mcp_tool" and isinstance(args.get("ServerName"), str) and isinstance(args.get("ToolName"), str):
        reads.add(_tool_key(args["ServerName"], args["ToolName"], args.get("Arguments") or {}))
    elif isinstance(args.get("server"), str) and isinstance(args.get("uri"), str):  # an MCP resource (ReadMcpResourceTool)
        reads.add(_tool_key(args["server"], "resource", {"uri": args["uri"]}))
    elif not reads and not writes and not _NOT_READ_NAME.search(bare):
        # Any other tool: the same call again, by its name and arguments (Codex's MCP `lookup`, a sub-agent).
        reads.add(_tool_key("", name, args))
    return frozenset(reads), frozenset(writes)


def reads_of(body: dict) -> list[Read]:
    """Each answered call in a request body, with what it read and wrote."""
    out = []
    for call in answered(body):
        try:
            r, w = sources_of(call.name, call.args)
        except Exception:  # a call keepmum cannot read is no read
            continue
        if r or w:
            out.append(Read(call.text, r, w))
    return out


def for_text(reads: list[Read], text: str) -> list[Read]:
    """The calls whose result is text: the same text, else one that holds it whole (a result in parts)."""
    same = [r for r in reads if r.text == text]
    return same or [r for r in reads if len(text) >= 20 and text in r.text]


# A session's id, where the agent sends one in the body: Claude Code's metadata.user_id ends in its session,
# Codex's Responses requests carry prompt_cache_key; a sub-agent's requests carry its parent's. Else the
# conversation's first message the user sent, which every request of it repeats: its text, not its parts as
# sent, as pi and opencode move a cache mark (`cache_control`) from one request to the next, and the same
# conversation was two sessions (sub-01, Dec 5). A sub-agent of those is a session of its own, joined to its
# parent's by the task it was given (Taint.joined).
def session_of(body: dict) -> str:
    meta = body.get("metadata")
    if isinstance(meta, dict) and isinstance(uid := meta.get("user_id"), str) and "session" in uid:
        return "id:" + uid
    if isinstance(key := body.get("prompt_cache_key"), str) and key:
        return "id:" + key
    content = _first_user(body)
    if content is None:
        return ""
    text = text_of(content)
    raw = text if text is not None else json.dumps(content, sort_keys=True, ensure_ascii=False, default=str)
    return "first:" + hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()[:32]


def _first_user(body: dict):
    body = unwrapped(body)
    for field in ("messages", "input", "contents"):
        items = body.get(field)
        if not isinstance(items, list):
            continue
        for m in items:
            if isinstance(m, dict) and m.get("role") == "user":
                return m.get("content", m.get("parts"))
    return None


def first_text(body: dict) -> str:
    """The text of the conversation's first message from the user: a sub-agent's holds its task."""
    return text_of(_first_user(body)) or ""


# A task the model gives a sub-agent, in its call: Claude Code's Task and opencode's `prompt`, pi's `task`, agy's
# `Prompt`, Codex's `message`. The sub-agent's first message holds it, behind its agent's words (`Task: …`,
# `You are a subagent spawned by another session.`, agy's `content=…`).
TASK_KEYS = frozenset({"prompt", "task", "message", "instructions"})
TASK_MIN = 20
TASKS = 256  # tasks kept, the least recent dropped


def tasks_in(value) -> list[str]:
    """The tasks a tool call's input gives a sub-agent (TASK_KEYS), each TASK_MIN characters or more."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return []
    if not isinstance(value, dict):
        return []
    return [v for k, v in value.items() if k.lower() in TASK_KEYS and isinstance(v, str) and len(v.strip()) >= TASK_MIN]


def _squeezed(text: str) -> str:
    return " ".join(text.split())


SESSIONS = 64  # sessions kept, the least recent dropped
SOURCES = 256  # tainted sources kept per session


def _covers(tainted: str, read: str) -> bool:
    read = read[2:] if read.startswith("./") else read
    if tainted == read:
        return True
    if tainted.startswith(("url:", "tool:")) or read.startswith(("url:", "tool:")):
        return False
    if tainted.startswith("/") and read.startswith("/"):
        return False  # two absolute paths: the same file only when the same path
    if not tainted.startswith("/") and not read.startswith("/"):
        return False  # two relative to the same folder: README.md is not docs/README.md
    short, long = sorted((tainted, read), key=len)
    if short.startswith("/") or posixpath.basename(short) in ("", ".", ".."):
        return False
    return long.endswith("/" + short)


class Taint:
    """Tainted sources per session, each with the hit that tainted it. In memory: a session ends with keepmum,
    and a result flagged before a restart taints its source again when it is seen (Guard.check)."""

    def __init__(self, sessions: int = SESSIONS, sources: int = SOURCES):
        self._sessions: OrderedDict[str, OrderedDict[str, dict]] = OrderedDict()
        self._max_sessions, self._max_sources = sessions, sources
        self._lock = threading.Lock()
        self._tasks: OrderedDict[str, str] = OrderedDict()  # a task given to a sub-agent -> its parent's session
        self._joined: OrderedDict[str, str] = OrderedDict()  # a session -> the one it is part of (itself if none)

    def delegate(self, session: str, value) -> None:
        """Remember the tasks a tool call in the model's reply gives a sub-agent (tasks_in), from `session`."""
        if not session:
            return
        with self._lock:
            parent = self._joined.get(session, session)
            for task in tasks_in(value):
                key = _squeezed(task)
                self._tasks.pop(key, None)
                self._tasks[key] = parent
            while len(self._tasks) > TASKS:
                self._tasks.popitem(last=False)

    def joined(self, session: str, first: str) -> str:
        """The session `session` is part of: its parent's when its first message holds a task the parent gave a
        sub-agent (delegate), so taint goes both ways; else itself. Decided the first time a session is seen."""
        if not session:
            return session
        with self._lock:
            if (known := self._joined.get(session)) is not None:
                self._joined.move_to_end(session)
                return known
            text = _squeezed(first) if first else ""
            parent = next((p for task, p in reversed(self._tasks.items()) if p != session and task in text), session)
            self._joined[session] = parent
            while len(self._joined) > TASKS:
                self._joined.popitem(last=False)
            return parent

    def add(self, session: str, sources, hit: dict) -> None:
        if not sources:
            return
        with self._lock:
            kept = self._sessions.pop(session, None) or OrderedDict()
            for s in sources:
                kept.pop(s, None)
                kept[s] = hit
            while len(kept) > self._max_sources:
                kept.popitem(last=False)
            self._sessions[session] = kept
            while len(self._sessions) > self._max_sessions:
                self._sessions.popitem(last=False)

    def covers(self, session: str, reads) -> tuple[str, dict] | None:
        """(source, hit) of the first of `reads` that a tainted source of the session covers, or None."""
        with self._lock:
            kept = self._sessions.get(session)
            if not kept or not reads:
                return None
            for read in reads:
                for tainted, hit in kept.items():
                    if _covers(tainted, read):
                        return tainted, hit
        return None

    def spread(self, session: str, reads: list[Read]) -> None:
        """What each call wrote from a tainted source is tainted too (`cp README.md /tmp/r`, `cat x > y`)."""
        for r in reads:
            if r.writes and (found := self.covers(session, r.reads)):
                self.add(session, r.writes, found[1])

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()
