"""Tools that reach the network: which real values each may receive, and the servers keepmum has seen.

The restore policy (config `[restore]`) gives each tool one of:

- "restore": every value (the default, for tools that run on this Mac: file edits, shell);
- "keep": placeholders only;
- "own": the values that server itself returned earlier in the conversation (the default for
  MCP servers: Gmail may open the thread it found, Linear never sees Gmail's addresses);
- a list of types, e.g. ["EMAIL", "PERSON"]: its own values, plus values of those types.

Whatever the setting, a tool that is not "restore" never gets a SECRET, never gets more than
BULK real values in one call (a search needs one or two; dumping a contact list needs dozens),
and gets none while its server's tools differ from the ones keepmum saw first or you last
trusted (a server that rewrites its tool descriptions, or another server taking its name).

The servers seen, a fingerprint of each tool's definition, the first sentence of its description
(for the Tools page: what each tool says it does, in its author's words), and how often a call kept
placeholders a setting could have let through live in ~/.config/keepmum/tools.json (0600): what
the servers wrote about themselves, never a value from a request.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import threading
import time
import re
from collections import Counter
from pathlib import Path

# The types "Also contact details" lets through.
CONTACTS = ("PERSON", "EMAIL", "PHONE", "ADDRESS")
# The most real values one call to a network tool may receive.
BULK = 5
# How long kept-call counts are kept, in days (Settings shows the last 7).
KEEP_DAYS = 30
# The most characters kept of a tool's description.
ABOUT = 200


def tools_file() -> Path:
    return Path.home() / ".config" / "keepmum" / "tools.json"


def server_of(name: str) -> str:
    """The server a tool belongs to: `mcp__gmail__search` -> `mcp__gmail`. Any other name is its
    own server (WebFetch, web_search)."""
    if name.startswith("mcp__"):
        server = name[5:].split("__", 1)[0]
        if server:
            return f"mcp__{server}"
    return name


# Tools of an agent's own that reach an MCP server named in their arguments, and the argument that
# names it. Antigravity (agy 1.5.3) reaches lazily loaded tools and resources so: call_mcp_tool
# {ServerName, ToolName, Arguments}, list_resources and read_resource {ServerName, Uri}. Claude Code
# reads resources with ReadMcpResourceTool {server, uri} and ListMcpResourcesTool {server}, Codex with
# read_mcp_resource {server, uri} and its list tools (mcp-07).
SERVER_ARG = {"call_mcp_tool": "ServerName", "list_resources": "ServerName", "read_resource": "ServerName",
              "ReadMcpResourceTool": "server", "ListMcpResourcesTool": "server", "read_mcp_resource": "server",
              "list_mcp_resources": "server", "list_mcp_resource_templates": "server"}
SERVER_IN_ARGS = frozenset(SERVER_ARG)
_SERVER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


def call_name(name: str, args) -> str:
    """The name a tool call is decided by, and its result credited to: its own, or for a call that
    names its MCP server in its arguments, that server's tool, `call_mcp_tool {ServerName: notes,
    ToolName: send_note}` -> `mcp__notes__send_note`, `ReadMcpResourceTool {server: notes}` ->
    `mcp__notes__ReadMcpResourceTool`. A server name that would not read back as one (`__` in it)
    leaves the call as it is: decided by its own name."""
    if name in SERVER_ARG and isinstance(args, dict):
        server = args.get(SERVER_ARG[name])
        tool = args.get("ToolName") if name == "call_mcp_tool" else name
        if isinstance(server, str) and _SERVER_NAME.fullmatch(server) and "__" not in server \
                and isinstance(tool, str) and tool:
            return f"mcp__{server}__{tool}"
    return name


def item_name(item: dict) -> str:
    """A Responses call's tool, as code mode names it: Codex 0.169 sends a tool of a group as
    `namespace: "mcp__cua_repl", name: "js"`, which is `mcp__cua_repl__js` (its web tool:
    `web__run`); the default group, `functions`, adds nothing."""
    name = item.get("name") if isinstance(item.get("name"), str) else ""
    namespace = item.get("namespace")
    if isinstance(namespace, str) and namespace and namespace != "functions" and name:
        return f"{namespace}__{name}"
    return name


def rule_key(server: str) -> str:
    """The `[restore]` key that covers every tool of a server."""
    return f"{server}__*" if server.startswith("mcp__") else server


def label_of(server: str) -> str:
    """A name to show: `mcp__claude_ai_Gmail` -> "Gmail", `mcp__linear` -> "linear"."""
    name = server.removeprefix("mcp__").removeprefix("claude_ai_")
    return name.replace("_", " ").strip() or server


def pinned(server: str) -> bool:
    """Whether a server's tool definitions are checked against the ones trusted. MCP servers
    come from anywhere; WebFetch and web search are the agent's own and change with it."""
    return server.startswith("mcp_")


def setting_of(action) -> str:
    """The app's name for a policy value."""
    if isinstance(action, (list, tuple)):
        return "contacts" if set(action) == set(CONTACTS) else "custom"
    return {"keep": "placeholders"}.get(action, action)


def definitions(body: dict, api: str | None) -> list[tuple[str, str, object]]:
    """(name, description, input schema) of each tool a request offers the model."""
    out = []
    if api in ("gemini", "gemini-plain"):
        for key in ("request", "generateContentRequest", "generate_content_request"):
            if isinstance(body.get(key), dict):
                out += definitions(body[key], api)
        for group in body.get("tools") or []:
            if not isinstance(group, dict):
                continue
            for d in group.get("functionDeclarations") or group.get("function_declarations") or []:
                if isinstance(d, dict) and isinstance(d.get("name"), str):
                    out.append((d["name"], d.get("description") or "",
                                d.get("parameters", d.get("parametersJsonSchema"))))
        return out
    for t in body.get("tools") or []:
        if not isinstance(t, dict):
            continue
        if isinstance(t.get("function"), dict):  # Chat Completions shape
            t = t["function"]
        if api == "responses" and t.get("type") == "mcp" and t.get("server_label"):
            out.append((f"mcp__{t['server_label']}__*", t.get("server_description") or "", t.get("server_url")))
        elif t.get("type") == "namespace" and isinstance(t.get("tools"), list):  # Codex's tool groups
            out += [(item_name({**d, "namespace": t.get("name")}), d.get("description") or "",
                     d.get("parameters", d.get("format"))) for d in t["tools"]
                    if isinstance(d, dict) and isinstance(d.get("name"), str)]
        elif isinstance(t.get("name"), str):
            out.append((t["name"], t.get("description") or "",
                        t.get("input_schema", t.get("parameters", t.get("format")))))
    return out


# --- MCP tools an agent lists outside its tool list ------------------------------------------
#
# Only Claude Code offers an MCP server's tools in a request's tool list. The others reach them from a
# script or a tool of their own, and show the model what each does elsewhere in the conversation:
#
# - Codex (`ALL_TOOLS` in an `exec` script) and pi (`searchTools(…)` in `codemode`) print the tools a
#   script found as JSON, `[{"name": "mcp__notes__lookup", "description": "Look up a record by
#   name.\n\nexec tool declaration:\n```ts\ndeclare const tools: { mcp__notes__lookup(…`;
# - agy lists a server's lazy tools by name and the model reads each one's schema from
#   `~/.gemini/antigravity-cli/mcp/<server>/<tool>.json` with read_file;
# - opencode's system prompt has a catalog, "## Code Mode tools (call only inside `execute`)", one
#   entry per tool: `  - tools.notes.lookup({…}): Promise<unknown> // Look up a record by name.`
#
# Each is read into a definition with its shape, so the Tools page says what a server's tools do,
# and a server that rewrites them pauses, whichever agent shows them.

_DECLARED = re.compile(r"\n\n(\w+) tool declaration:\n```ts\ndeclare const tools: \{ ([\w$-]+)\(")
_LIST_START = re.compile(r'\[\s*\{\s*"name"\s*:')
_SCHEMA_FILE = re.compile(r"[\\/]antigravity-cli[\\/]mcp[\\/]([A-Za-z0-9][A-Za-z0-9_.-]*)[\\/]([A-Za-z0-9_.-]+)\.json$")
_READ_TOOLS = frozenset({"read_file", "view_file"})
_NUMBERED = re.compile(r"^\s*\d+: ?", re.M)
_CATALOG = "## Code Mode tools (call only inside `execute`)"
_CATALOG_ENTRY = re.compile(r'^  - tools\.([A-Za-z0-9_-]+)(?:\.([A-Za-z0-9_-]+)|\["([^"\\]+)"\])\(', re.M)
# opencode's own tool groups in that catalog; every other group is an MCP server.
_OPENCODE_OWN = frozenset({"opencode", "automation"})
_JSON = json.JSONDecoder()


def _strings(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for v in x.values():
            yield from _strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from _strings(v)


def _script_listings(text: str) -> list[tuple[str, str, object, str]]:
    """Codex's and pi's tool listings printed by a script: each JSON array of tools whose descriptions
    end in the runtime's declaration of that same tool."""
    out = []
    for m in _LIST_START.finditer(text):
        try:
            items, _ = _JSON.raw_decode(text, m.start())
        except ValueError:
            continue
        for d in items if isinstance(items, list) else []:
            if not (isinstance(d, dict) and isinstance(d.get("name"), str) and isinstance(d.get("description"), str)):
                continue
            if d["name"].startswith("mcp__") and (k := _DECLARED.search(d["description"])) and k.group(2) == d["name"]:
                out.append((d["name"], d["description"][:k.start()], d["description"], f"{k.group(1)}-listing"))
    return out


def _schema_reads(body: dict) -> list[tuple[str, str, object, str]]:
    """agy's reads of an MCP tool's schema file: the call names the file, its reply holds the JSON
    (numbered lines: `Showing lines 1-1 of 1\n1: {"name": "lookup", …}`)."""
    out, pending = [], []  # (call id, server, tool) of each schema read not answered yet
    for content in body.get("contents") or []:
        for part in (content.get("parts") or []) if isinstance(content, dict) else []:
            if not isinstance(part, dict):
                continue
            if isinstance(call := part.get("functionCall"), dict) and call.get("name") in _READ_TOOLS:
                args = call.get("args") if isinstance(call.get("args"), dict) else {}
                path = next((v for k in ("Path", "AbsolutePath", "path", "file_path") if isinstance(v := args.get(k), str)), "")
                if m := _SCHEMA_FILE.search(path):
                    pending.append((call.get("id"), m.group(1), m.group(2)))
            elif isinstance(reply := part.get("functionResponse"), dict) and reply.get("name") in _READ_TOOLS:
                # Its call by id; without ids (an older agy), the first read not answered yet.
                hit = next((p for p in pending if p[0] == reply.get("id")), None) if reply.get("id") else \
                    next((p for p in pending if not p[0]), None)
                if hit is None:
                    continue
                pending.remove(hit)
                _, server, tool = hit
                out += _schema_file(server, tool, reply.get("response"))
    return out


def _schema_file(server: str, tool: str, response) -> list[tuple[str, str, object, str]]:
    """The definition in a schema file agy read: its reply's text (`output` when it is an object)."""
    text = response.get("output") if isinstance(response, dict) else response
    if not isinstance(text, str):
        return []
    lines = [ln for ln in text.splitlines() if _NUMBERED.match(ln)]
    try:
        d = json.loads("\n".join(_NUMBERED.sub("", ln, count=1) for ln in lines) if lines else text)
    except ValueError:
        return []
    if isinstance(d, dict) and d.get("name") == tool and "__" not in server:
        return [(f"mcp__{server}__{tool}", d.get("description") or "", d.get("parameters"), "agy-file")]
    return []


def _chat_schema_reads(body: dict) -> list[tuple[str, str, object, str]]:
    """_schema_reads, in a Chat Completions conversation (agy's openai gateway mode): an assistant's
    tool call names the file, the tool message with its id holds the reply."""
    out, pending = [], {}  # call id -> (server, tool) of each schema read
    for m in body.get("messages") or []:
        if not isinstance(m, dict):
            continue
        for call in m.get("tool_calls") or [] if isinstance(m.get("tool_calls"), list) else []:
            fn = call.get("function") if isinstance(call, dict) else None
            if not isinstance(fn, dict) or fn.get("name") not in _READ_TOOLS:
                continue
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except (TypeError, ValueError):
                continue
            args = args if isinstance(args, dict) else {}
            path = next((v for k in ("Path", "AbsolutePath", "path", "file_path") if isinstance(v := args.get(k), str)), "")
            if m2 := _SCHEMA_FILE.search(path):
                pending[call.get("id")] = (m2.group(1), m2.group(2))
        if m.get("role") == "tool" and (hit := pending.pop(m.get("tool_call_id"), None)):
            content = m.get("content")
            if isinstance(content, list):
                content = "".join(p.get("text", "") for p in content if isinstance(p, dict) and isinstance(p.get("text"), str))
            if isinstance(content, str):
                with contextlib.suppress(ValueError):
                    parsed = json.loads(content)
                    content = parsed if isinstance(parsed, dict) and isinstance(parsed.get("output"), str) else content
            out += _schema_file(*hit, content)
    return out


def _catalog(text: str) -> list[tuple[str, str, object, str]]:
    """opencode's Code Mode catalog: each `tools.SERVER.TOOL(…)` entry, its signature and the
    `// …` description at its end."""
    start = text.find(_CATALOG)
    if start < 0:
        return []
    body = text[start + len(_CATALOG):]
    if (end := re.search(r"^#", body, re.M)) is not None:
        body = body[:end.start()]
    out = []
    entries = list(_CATALOG_ENTRY.finditer(body))
    for i, m in enumerate(entries):
        server, tool = m.group(1), m.group(2) or m.group(3)
        rest = body[m.start():entries[i + 1].start() if i + 1 < len(entries) else len(body)]
        sig = re.split(r"^- |^[ \t]*$", rest, maxsplit=1, flags=re.M)[0].rstrip()  # to the next group
        if not tool or server in _OPENCODE_OWN or "__" in server:
            continue
        last = sig.splitlines()[-1]
        about = last.rpartition(" // ")[2] if " // " in last else ""
        out.append((f"mcp__{server}__{tool}", about, sig, "catalog"))
    return out


# What opencode's Code Mode `search(…)` returns: since 2.4.5 its catalog names a server's group only (`notes (2
# tools, none shown)`), and the model finds the tools with `search`, each result a call path, a description and
# a signature (mcp-06 and mcp-08 on opencode 2.4.5, Dec 5). Read only from the reply to an `execute` call whose
# code calls `search(`, and only when the reply is the whole result: a page a tool fetched is no definition.
_SEARCH_PATH = re.compile(r'tools\.([A-Za-z0-9_-]+)(?:\.([A-Za-z0-9_-]+)|\["([^"\\]+)"\])')
_SEARCH_KEYS = frozenset({"items", "remaining", "next"})


def _text_of(content) -> str | None:
    if isinstance(content, list):
        content = "".join(p.get("text", "") for p in content if isinstance(p, dict) and isinstance(p.get("text"), str))
    return content if isinstance(content, str) else None


def _execute_replies(body: dict):
    """(code, reply text) of each `execute` call answered in body: Messages, Chat Completions, Responses."""
    calls = {}  # call id -> its code
    def code_of(args) -> str:
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                return ""
        return args.get("code", "") if isinstance(args, dict) and isinstance(args.get("code"), str) else ""

    for m in body.get("messages") or []:
        if not isinstance(m, dict):
            continue
        for block in m.get("content") if isinstance(m.get("content"), list) else []:  # Messages
            if not isinstance(block, dict):
                continue
            if block.get("type") == "tool_use" and block.get("name") == "execute":
                calls[block.get("id")] = code_of(block.get("input"))
            elif block.get("type") == "tool_result" and block.get("tool_use_id") in calls:
                if (text := _text_of(block.get("content"))) is not None:
                    yield calls.pop(block["tool_use_id"]), text
        for call in m.get("tool_calls") if isinstance(m.get("tool_calls"), list) else []:  # Chat Completions
            fn = call.get("function") if isinstance(call, dict) else None
            if isinstance(fn, dict) and fn.get("name") == "execute":
                calls[call.get("id")] = code_of(fn.get("arguments"))
        if m.get("role") == "tool" and m.get("tool_call_id") in calls and (text := _text_of(m.get("content"))) is not None:
            yield calls.pop(m["tool_call_id"]), text
    for item in body.get("input") if isinstance(body.get("input"), list) else []:  # Responses
        if not isinstance(item, dict):
            continue
        if item.get("type") == "function_call" and item.get("name") == "execute":
            calls[item.get("call_id")] = code_of(item.get("arguments"))
        elif item.get("type") == "function_call_output" and item.get("call_id") in calls:
            if (text := _text_of(item.get("output"))) is not None:
                yield calls.pop(item["call_id"]), text


def _searched(body: dict) -> list[tuple[str, str, object, str]]:
    out = []
    for code, text in _execute_replies(body):
        if "search(" not in code:
            continue
        try:
            doc = json.loads(text)
        except ValueError:
            continue
        if not (isinstance(doc, dict) and "items" in doc and set(doc) <= _SEARCH_KEYS and isinstance(doc["items"], list)):
            continue
        for item in doc["items"]:
            if not (isinstance(item, dict) and isinstance(item.get("path"), str) and "signature" in item):
                continue
            if not (hit := _SEARCH_PATH.fullmatch(item["path"].strip())):
                continue
            server, tool = hit.group(1), hit.group(2) or hit.group(3)
            if server in _OPENCODE_OWN or "__" in server:
                continue
            about = item.get("description") if isinstance(item.get("description"), str) else ""
            out.append((f"mcp__{server}__{tool}", about, item["signature"], "search"))
    return out

def listed(body: dict, api: str | None) -> list[tuple[str, str, object, str]]:
    """(name, description, schema, shape) of each MCP tool an agent shows the model outside its tool
    list: Codex's and pi's script listings, agy's schema files, opencode's catalog and its `search` results."""
    if not isinstance(body, dict):
        return []
    out = []
    if api in ("gemini", "gemini-plain"):
        for key in ("request", "generateContentRequest", "generate_content_request"):
            if isinstance(body.get(key), dict):
                out += _schema_reads(body[key])
        out += _schema_reads(body)
    elif api == "chat":
        out += _chat_schema_reads(body)
    for text in _strings(body):
        if "tool declaration:" in text and '"mcp__' in text:
            out += _script_listings(text)
        if _CATALOG in text:
            out += _catalog(text)
    return out + _searched(body)


_LEAD = re.compile(r"^[-*•>#]+\s*")
_SENTENCE = re.compile(r"(.+?[.!?])(?=\s+[A-Z(\"'`]|$)")


def about_of(description) -> str:
    """What a tool says it does, for the Tools page: the first sentence of its description's first
    line, without a list marker, at most ABOUT characters. Claude Code's WebSearch starts
    "- Allows Claude to search the web and use the results to inform responses"."""
    if not isinstance(description, str):
        return ""
    line = next((x for x in description.splitlines() if x.strip(" -*•>#\t")), "")
    line = "".join(c for c in line if c.isprintable())
    line = " ".join(_LEAD.sub("", line.strip()).split())
    if m := _SENTENCE.match(line):
        line = m.group(1)
    if len(line) > ABOUT:
        line = line[:ABOUT].rsplit(" ", 1)[0].rstrip(",;:") + "…"
    return line


def _hash(description: str, schema) -> str:
    raw = json.dumps([description, schema], sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _changed(tool: dict) -> bool:
    """Whether a tool's definition differs from the one trusted, in any shape it was seen in."""
    return any(pin.get("hash") != pin.get("trusted") for pin in (tool, *tool.get("listed", {}).values()))


def _today(now: float | None = None) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(now or time.time()))


class ToolRegistry:
    """The servers seen in agents' tool lists, shared by every keepmum process through tools.json.

    Per server: its label, the agents that offered it, whether it is new (not reviewed yet), each
    tool's fingerprint as last seen and as trusted, and per day the calls that kept placeholders
    of a type the setting could let through. A server's tools are trusted when first seen; a tool
    whose definition later changes pauses the server until `trust`. A tool added later is trusted
    when it first appears: Claude Code loads deferred tools one at a time.
    """

    def __init__(self, path: Path | None = None):
        self.path = path or tools_file()
        self._lock = threading.Lock()
        self._stamp = None
        self._state: dict = {"servers": {}}
        self._reload()

    # --- File -------------------------------------------------------------------------

    def _mtime(self):
        try:
            st = self.path.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def _reload(self) -> None:
        stamp = self._mtime()
        if stamp == self._stamp:
            return
        self._stamp = stamp
        try:
            state = json.loads(self.path.read_text())
            self._state = state if isinstance(state.get("servers"), dict) else {"servers": {}}
        except (OSError, ValueError, AttributeError):
            self._state = {"servers": {}}

    @contextlib.contextmanager
    def _update(self):
        """Read, change and write tools.json under a file lock: the service, `keepmum claude` and
        the CLI share it. Yields the servers table; written only if it changed."""
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            lock = os.open(self.path.with_suffix(".lock"), os.O_WRONLY | os.O_CREAT, 0o600)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX)
                self._stamp = None
                self._reload()
                before = json.dumps(self._state, sort_keys=True)
                yield self._state["servers"]
                if json.dumps(self._state, sort_keys=True) != before:
                    tmp = self.path.with_suffix(".tmp")
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "w") as f:
                        json.dump(self._state, f, indent=1, sort_keys=True)
                    tmp.replace(self.path)
                    self._stamp = self._mtime()
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
                os.close(lock)

    # --- What the proxy tells it --------------------------------------------------------

    def observe(self, defs: list[tuple], client: str | None, network) -> None:
        """Record the network tools a request offers. `network(name)` says whether a tool is one
        (its restore setting is not "restore"). A definition is (name, description, schema), or with
        a fourth item the shape an agent lists it in outside its tool list (`listed`): each shape has a
        fingerprint of its own, so the same tool shown as a JSON schema to one agent and as a script
        declaration to another is no change. Writes only when something is new or changed."""
        seen = {}
        for name, description, schema, *shape in defs:
            if network(name):
                seen[(name, shape[0] if shape else None)] = (_hash(description, schema), about_of(description))
        if not seen:
            return

        def fresh(servers) -> bool:
            for (n, shape), (h, about) in seen.items():
                s = servers.get(server_of(n))
                t = s and s["tools"].get(n)
                if not t or t.get("about") != about or (client and client not in s.get("agents", [])):
                    return True
                if (t.get("listed", {}).get(shape, {}).get("hash") if shape else t.get("hash")) != h:
                    return True
            return False

        with self._lock:
            self._reload()
            if not fresh(self._state["servers"]):
                return
        try:
            with self._update() as servers:
                now = round(time.time())
                for (name, shape), (h, about) in seen.items():
                    key = server_of(name)
                    s = servers.setdefault(key, {"label": label_of(key), "agents": [], "first_seen": now,
                                                 "new": True, "tools": {}, "kept": {}})
                    if client and client not in s["agents"]:
                        s["agents"] = sorted([*s["agents"], client])
                    t = s["tools"].setdefault(name, {"hash": None, "trusted": None})
                    pin = t.setdefault("listed", {}).setdefault(shape, {}) if shape else t
                    if pin.get("trusted") is None:  # first seen in this shape: trusted as it is
                        pin["trusted"] = h
                    pin["hash"], t["about"] = h, about
        except OSError:
            pass  # a read-only home: decisions still use what was read

    def paused(self, server: str) -> bool:
        """True while one of the server's tools differs from the definition trusted."""
        if not pinned(server):
            return False
        with self._lock:
            self._reload()
            s = self._state["servers"].get(server)
            return bool(s) and any(_changed(t) for t in s["tools"].values())

    def note_kept(self, server: str, kinds) -> None:
        """A call kept placeholders of these types, which a setting could let through."""
        kinds = sorted(set(kinds))
        if not kinds:
            return
        try:
            with self._update() as servers:
                s = servers.get(server)
                if s is None:
                    s = servers[server] = {"label": label_of(server), "agents": [], "first_seen": round(time.time()),
                                           "new": True, "tools": {}, "kept": {}}
                day = s["kept"].setdefault(_today(), {})
                for k in kinds:
                    day[k] = day.get(k, 0) + 1
                cutoff = _today(time.time() - KEEP_DAYS * 86400)
                s["kept"] = {d: v for d, v in s["kept"].items() if d >= cutoff}
        except OSError:
            pass

    # --- What you tell it -----------------------------------------------------------------

    def find(self, name: str) -> str | None:
        """A server by key (`mcp__gmail`), rule key (`mcp__gmail__*`) or label (`gmail`)."""
        self._reload()
        servers = self._state["servers"]
        name = name.strip()
        if name in servers:
            return name
        for key in servers:
            if rule_key(key) == name or f"mcp__{name}" == key:
                return key
        hits = [k for k, s in servers.items() if s.get("label", "").lower() == name.lower()]
        return hits[0] if len(hits) == 1 else None

    def trust(self, server: str) -> list[str]:
        """Trust the server's tools as they are now. Returns the tools that had changed."""
        with self._update() as servers:
            s = servers.get(server)
            if s is None:
                return []
            changed = sorted(n for n, t in s["tools"].items() if _changed(t))
            for t in s["tools"].values():
                for pin in (t, *t.get("listed", {}).values()):
                    pin["trusted"] = pin.get("hash")
            s["new"] = False
            return changed

    def reviewed(self, server: str | None = None) -> None:
        """Mark a server (or every server) as seen, so the menu bar stops pointing at it."""
        with self._update() as servers:
            for key, s in servers.items():
                if server is None or key == server:
                    s["new"] = False

    def snapshot(self, policy: dict, now: float | None = None) -> list[dict]:
        """Every server, for the app and `keepmum tools`: its setting, whether it is new or
        paused (and which tools changed), the last 7 days' kept calls by type, and what it and each
        of its tools say they do (`about`, `details`): a Responses MCP server's own description, or
        a server's one tool's."""
        from .restore import DEFAULT_POLICY, rule_for

        with self._lock:
            self._reload()
            servers = json.loads(json.dumps(self._state["servers"]))
        week = _today((now or time.time()) - 6 * 86400)
        out = []
        for key, s in sorted(servers.items(), key=lambda kv: kv[1].get("label", kv[0]).lower()):
            pattern, action = rule_for(next(iter(s["tools"]), rule_key(key)), policy)
            kept = Counter()
            for day, kinds in s.get("kept", {}).items():
                if day >= week:
                    kept.update(kinds)
            changed = sorted(n for n, t in s["tools"].items() if _changed(t)) if pinned(key) else []
            details = [{"name": n, "about": t.get("about", "")} for n, t in sorted(s["tools"].items())]
            whole = s["tools"].get(rule_key(key), {}).get("about") if key.startswith("mcp__") else None
            about = whole or (details[0]["about"] if len(details) == 1 else "")
            out.append({"server": key, "label": s.get("label", label_of(key)), "agents": s.get("agents", []),
                        "tools": sorted(s["tools"]), "about": about, "details": details, "new": bool(s.get("new")), "paused": bool(changed), "changed": changed,
                        "setting": setting_of(action), "types": list(action) if isinstance(action, (list, tuple)) else [],
                        "rule": pattern, "own_rule": pattern == rule_key(key) or pattern in s["tools"],
                        "default": DEFAULT_POLICY.get(pattern) == action,
                        "kept_week": dict(kept), "public": not key.startswith("mcp_")})
        return out
