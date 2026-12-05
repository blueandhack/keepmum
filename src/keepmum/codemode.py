"""Code mode: the model's tool calls are a JavaScript program, for Codex's `exec` tool,
opencode's `execute` and pi's `codemode`.

Since Codex 0.147 a model does not call `exec_command`, `apply_patch` or an MCP server's tools
itself. It writes a script that does (`await tools.exec_command({cmd: "curl …"})`,
`await tools.mcp__slack__post({text: …})`), and Codex runs it in a V8 isolate that has no network
of its own: the script reaches the network only through the nested tools. So a value can leave
only through a nested tool's input, and the values a script holds are in its string literals.

keepmum reads a script's literals and the nested tool each one is passed to (`parse`):

- a literal passed straight to a call (`tools.NAME(… "…" …)`, with no other call in between) is
  that tool's input, held to that tool's policy (restore.py): an MCP server's literal gets only
  what the server may receive, a command's literal is a command (destinations.py, commands.py), a
  patch's literal is a file's new text;
- any other literal (a variable, an argument to the script's own function) can end up in any
  tool the script calls, so it gets only what every network tool the script calls may receive;
- a script that reaches tools in a way that cannot be read (`tools[name]`, `eval`, `globalThis`…)
  may call any tool: such a literal gets nothing.

What a script does with a tool's output is not seen: `tools.mcp__x__send({text: (await
tools.exec_command({cmd: "cat .env"})).output})` sends a file's real text, which never passes
keepmum. That is the same for a shell command (`curl -d @.env …`); keepmum decides which real
values the model's own text may carry.

pi 1.5 has `codemode` ({code}, run in QuickJS): its script reaches every tool as Codex's does,
`tools.mcp__<server>__<tool>(…)` and `tools.bash({command})` among them. An MCP server's tools are
reached only so by default (pi's `codemode` exposure); before this, its script got every value back,
and a token went to a connector (mcp-01 on pi, Nov 30).

opencode 2.x has its own: `execute` takes `{code}`, and its script reaches MCP servers as
`tools.<server>.<tool>(…)` (decided as `mcp__<server>__<tool>`) and the web with `fetch(…)`
(decided as `webfetch`, which keeps placeholders). Its built-in tools are reached from a script too,
one name each: `tools.shell({command})` runs a command (fn-01 on opencode, Dec 4).

A command a script runs is held to where it sends a token, as one the shell tool runs is
(destinations.py), in every agent's script.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .tools import server_of

# Tools whose input is a code-mode script: Codex's `exec` (a string), opencode's `execute` and pi's
# `codemode` ({code}).
CODE_TOOLS = frozenset({"exec", "execute", "codemode"})
# Nested tools that run a command: their literals are shell text. pi's is `bash` ({command}), opencode's
# `shell` ({command}: `await tools.shell({command: "mv …"})`, fn-01 on opencode, Dec 4).
SHELL_CALLS = frozenset({"exec_command", "write_stdin", "bash", "shell"})
# Nested tools that reach an MCP server named in their arguments.
MCP_RESOURCE_CALLS = frozenset({"read_mcp_resource", "list_mcp_resources", "list_mcp_resource_templates"})

def script_of(value) -> str | None:
    """A code tool's script: Codex's input is the script, opencode's is {code}."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and isinstance(value.get("code"), str):
        return value["code"]
    return None


_ESCAPE = re.compile(r"\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|\r\n|[\s\S])")
_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\n": "", "\r\n": ""}
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
# tools.NAME, tools?.NAME, tools["NAME"], tools?.["NAME"], and opencode's two-part tools.SERVER.TOOL
_SEGMENT = r"(?:\s*(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|(?:\s*\?\.)?\s*\[\s*([\"'`])([\w$.-]+){q}\s*\])"
_TOOL_REF = re.compile(r"tools" + _SEGMENT.format(q=r"\2") + "(?:" + _SEGMENT.format(q=r"\5") + ")?")
_CALL_OPEN = re.compile(r"\s*(?:\?\.\s*)?\(")
# Names through which a script can reach a tool without naming it where it calls it.
_DYNAMIC = frozenset({"eval", "Function", "globalThis", "Reflect", "constructor", "import", "require", "self", "window",
                      "with"})
_BOUND = re.compile(r"\s*=\s*[\"'`]")  # `= "`: the literal starts after the quote
_UNPACK = re.compile(r"\b(?:const|let|var)\s*([\[{][^=]*)=")
_AFTER_BOUND = re.compile(r"[ \t]*(?:;|\n|$|,)")
_KEYWORDS = frozenset({"const", "let", "var", "await", "async", "function", "return", "if", "else", "for", "of", "in",
                       "while", "new", "typeof", "true", "false", "null", "try", "catch", "finally",
                       "throw", "break", "continue", "switch", "case", "default", "do", "void", "delete",
                       "instanceof", "yield", "class", "this", "super"})
_SERVER_ARG = re.compile(r"\bserver\s*:\s*([\"'`])([\w.-]+)\1")
# After these, a `/` starts a regular expression, not a division.
_REGEX_BEFORE = set("(,=:[!&|?{};+-*%<>~^") | {""}
_REGEX_KEYWORDS = frozenset({"return", "typeof", "case", "do", "else", "in", "of", "void", "yield", "await", "delete",
                             "instanceof", "new", "throw"})


def _unescape(raw: str) -> str:
    def one(m):
        e = m.group(1)
        if e.startswith("u{"):
            return chr(int(e[2:-1], 16))
        if e[0] in "ux" and len(e) > 1:
            return chr(int(e[1:], 16))
        return _SIMPLE.get(e, e)

    return _ESCAPE.sub(one, raw)


@dataclass(frozen=True)
class Literal:
    start: int  # the literal's text, between its quotes (a template's: one chunk between ${…} parts)
    end: int
    quote: str
    call: str | None  # the nested tool it is passed straight to, else None
    span: tuple[int, int]  # the whole literal: for a template, from its first chunk to its last
    call_span: tuple[int, int] | None = None  # the call's arguments, from its ( to its )

    @property
    def in_patch(self) -> bool:
        return self.call == "apply_patch"

    @property
    def shell(self) -> bool:
        return self.call in SHELL_CALLS


@dataclass(frozen=True)
class Ref:
    """A name used in a script's code (not a property: `x.name`, not a key: `{name: …}`)."""
    start: int
    end: int
    name: str
    call: str | None  # the nested tool it is passed straight to, else None
    call_span: tuple[int, int] | None
    shorthand: bool  # `{name}`: the key and the value


@dataclass
class Script:
    literals: list[Literal]
    calls: set[str]  # every nested tool the script names
    dynamic: bool  # it can reach a tool without naming it
    refs: list[Ref] = field(default_factory=list)
    declared: dict[str, list[int]] = field(default_factory=dict)  # name -> where each const/let/var of it is
    assigned: set[str] = field(default_factory=set)  # names assigned after their declaration, or parameters
    call_spans: list[tuple[str, int, int]] = field(default_factory=list)  # (nested tool, its "(", its ")")

    def bindings(self, source: str) -> dict[str, Literal]:
        """Names bound once to a plain string literal and never changed (`const tok = "…";`):
        where one is passed to a tool, it is that literal."""
        out = {}
        by_start = {lit.start: lit for lit in self.literals}
        # Names a destructuring declaration binds: `const {a, b: tok} = …`
        unpacked = {w for m in _UNPACK.finditer(source) for w in _IDENT.findall(m.group(1))}
        for name, at in self.declared.items():
            if len(at) != 1 or name in self.assigned or name in unpacked:
                continue
            m = _BOUND.match(source, at[0] + len(name))
            lit = by_start.get(m.end()) if m else None
            if lit is None or lit.span != (lit.start, lit.end) or not _AFTER_BOUND.match(source, lit.end + 1):
                continue
            out[name] = lit
        return out

    def tool_name(self, lit: Literal, source: str) -> str | None:
        """The name keepmum decides a literal's call by: an MCP resource call is its server's."""
        if lit.call in MCP_RESOURCE_CALLS:
            a, b = lit.call_span or (0, 0)
            m = _SERVER_ARG.search(source, a, b)
            return f"mcp__{m.group(2) if m else '?'}__{lit.call}"
        return lit.call

    def named(self, source: str) -> set[str]:
        """The tools the script calls, as each is decided: an MCP resource call as the server its
        `server` literal names (`mcp__notes__read_mcp_resource`), `mcp__?__…` when none does."""
        names = set()
        for name in self.calls:
            if name in MCP_RESOURCE_CALLS:
                names |= {self.tool_name(lit, source) for lit in self.literals if lit.call == name} or \
                    {f"mcp__?__{name}"}
            else:
                names.add(name)
        return names

    def network(self, source: str, action_of) -> set[str]:
        """The tools the script names whose policy is not "restore" (`action_of(name)`)."""
        return {n for n in self.named(source) if action_of(n) != "restore"}


def parse(source: str) -> Script:
    """A script's literals, each with the nested tool it is passed to, and the tools it names."""
    lits: list[Literal] = []
    calls: set[str] = set()
    dynamic = False
    refs: list[tuple] = []
    declared: dict[str, list[int]] = {}
    assigned: set[str] = set()
    # Open brackets: ("(", tool or None, where it opened), ("{", …), ("${", template index)
    stack: list[tuple[str, str | None, int]] = []
    templates: list[list] = []  # per open template: [span start, chunks [(a, b, call, call_open)]]
    closed: dict[int, int] = {}  # a call's ( -> its )
    spans: list[tuple[str, int, int]] = []  # every closed nested tool call: (tool, its "(", its ")")
    prev = ""  # the last significant token, to tell a regular expression from a division
    i, n = 0, len(source)

    def current() -> tuple[str | None, int | None]:
        for kind, name, at in reversed(stack):
            if kind == "(":
                return name, at
        return None, None

    def template(i: int) -> int:
        """Read template text from i to its closing ` or a ${; returns where code resumes."""
        j = i
        while j < n:
            if source[j] == "\\":
                j += 2
                continue
            if source[j] == "`":
                break
            if source.startswith("${", j):
                templates[-1][1].append((i, j, *current()))
                stack.append(("${", None, len(templates) - 1))
                return j + 2
            j += 1
        span_start, chunks = templates.pop()
        chunks.append((i, min(j, n), *current()))
        for a, b, call, at in chunks:
            lits.append(Literal(a, b, "`", call, (span_start, min(j, n)), (at, -1) if at is not None else None))
        return j + 1

    while i < n:
        c = source[i]
        if c in " \t\r\n":
            i += 1
            continue
        if source.startswith("//", i):
            j = source.find("\n", i)
            i = n if j < 0 else j
            continue
        if source.startswith("/*", i):
            j = source.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c == "/" and (prev in _REGEX_BEFORE or prev in _REGEX_KEYWORDS):
            j, in_class = i + 1, False
            while j < n and source[j] != "\n":
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == "[":
                    in_class = True
                elif source[j] == "]":
                    in_class = False
                elif source[j] == "/" and not in_class:
                    break
                j += 1
            i, prev = j + 1, "regex"
            while i < n and source[i].isalpha():
                i += 1
            continue
        if c in "'\"":
            j = i + 1
            while j < n and source[j] != c:
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == "\n":  # an unterminated literal ends at the line
                    break
                j += 1
            call, at = current()
            lits.append(Literal(i + 1, min(j, n), c, call, (i + 1, min(j, n)), (at, -1) if at is not None else None))
            i, prev = j + 1, "string"
            continue
        if c == "`":
            templates.append([i + 1, []])
            i, prev = template(i + 1), "string"
            continue
        if c == "}" and stack and stack[-1][0] == "${":
            stack.pop()
            i, prev = template(i + 1), "string"
            continue
        if (m := _TOOL_REF.match(source, i)) and not (i and (source[i - 1].isalnum() or source[i - 1] in "_$")):
            name = m.group(1) or m.group(3)
            if tool := m.group(4) or m.group(6):  # opencode: tools.SERVER.TOOL
                name = f"mcp__{name}__{tool}"
            calls.add(name)
            if (o := _CALL_OPEN.match(source, m.end())) is not None:
                stack.append(("(", name, o.end() - 1))
                i, prev = o.end(), "("
            else:
                i, prev = m.end(), "name"
            continue
        if (m := _IDENT.match(source, i)) is not None:
            word = m.group()
            # A property named `tools` is not the global (`x.tools`); `.constructor` reaches Function.
            if word == "constructor" or ((word == "tools" or word in _DYNAMIC) and not (i and source[i - 1] == ".")):
                dynamic = True
            if word == "fetch" and not (i and source[i - 1] == ".") and (o := _CALL_OPEN.match(source, m.end())):
                calls.add("webfetch")  # opencode's scripts reach the web themselves
                stack.append(("(", "webfetch", o.end() - 1))
                i, prev = o.end(), "("
                continue
            if word == "apply_patch" and (o := _CALL_OPEN.match(source, m.end())) is not None:
                calls.add("apply_patch")
                stack.append(("(", "apply_patch", o.end() - 1))
                i, prev = o.end(), "("
                continue
            if word not in _KEYWORDS and not (i and source[i - 1] == "."):
                after = source[m.end():m.end() + 8].lstrip()
                in_object = bool(stack) and stack[-1][0] == "{" and prev in ("{", ",")
                if prev in ("const", "let", "var"):
                    declared.setdefault(word, []).append(i)
                elif after.startswith("=>") or (stack and stack[-1][0] == "(" and stack[-1][1] is None
                                                and re.match(r"[^()]*\)\s*=>", source[m.end():])):
                    assigned.add(word)  # an arrow function's parameter: another binding of the name
                elif re.match(r"(?:[-+*/%&|^]|\*\*|<<|>>>?|&&|\|\||\?\?)?=(?![=>])|\+\+|--", after) or \
                        re.search(r"(?:\+\+|--)\s*$", source[max(0, i - 4):i]):
                    assigned.add(word)
                elif stack and stack[-1][0] == "(" and stack[-1][1] is None and \
                        re.search(r"(?:\bfunction\b\s*[\w$]*|\bcatch)\s*$", source[:stack[-1][2]]):
                    assigned.add(word)  # a function's parameter: another binding of the name
                elif in_object and after[:1] == ":":
                    pass  # a key
                else:
                    shorthand = in_object and after[:1] in ("}", ",")
                    call, at = current()
                    refs.append((i, m.end(), word, call, at, shorthand))
            if prev in ("function", "class"):
                assigned.add(word)  # a function's name
            i, prev = m.end(), word
            continue
        if c == "(":
            stack.append(("(", None, i))
        elif c in "{[":
            stack.append((c, None, i))
        elif c in ")}]":
            if stack and stack[-1][0] != "${":
                kind, name, at = stack.pop()
                if kind == "(" and name is not None:
                    closed[at] = i
                    spans.append((name, at, i))
        i, prev = i + 1, c
    while templates:  # unterminated
        span_start, chunks = templates.pop()
        for a, b, call, at in chunks:
            lits.append(Literal(a, b, "`", call, (span_start, n), (at, -1) if at is not None else None))
    out = []
    for lit in sorted(lits, key=lambda x: x.start):
        if lit.call_span is not None:
            at = lit.call_span[0]
            lit = Literal(lit.start, lit.end, lit.quote, lit.call, lit.span, (at, closed.get(at, n)))
        out.append(lit)
    names = [Ref(a, b, w, call, (at, closed.get(at, n)) if at is not None else None, sh)
             for a, b, w, call, at, sh in refs]
    return Script(out, calls, dynamic, names, declared, assigned, spans)


def literals(source: str) -> list[Literal]:
    """The string and template literals of a script (comments skipped), in order: for a template,
    one per chunk of text between its ${…} parts, whose code is read as code."""
    return parse(source).literals


def script_strings(source: str) -> list[str]:
    """The literals of a script that could be commands, unescaped: those passed to a command, and
    those not passed straight to a tool. A template is one string, its ${…} parts as written."""
    out, seen = [], set()
    for lit in literals(source):
        if lit.call is not None and not lit.shell:
            continue
        if lit.span in seen:
            continue
        seen.add(lit.span)
        out.append(_unescape(source[lit.span[0]:lit.span[1]]))
    return out


# Globals a script may use in a network tool's arguments that carry no data of their own: a value
# that does is a name of its own there (`JSON.stringify(token)` names `token`).
_HARMLESS = frozenset({"Date", "Math", "JSON", "String", "Number", "Boolean", "Object", "Array", "encodeURIComponent",
                       "decodeURIComponent", "encodeURI", "decodeURI", "parseInt", "parseFloat", "undefined", "NaN",
                       "Infinity", "console", "text"})


# Codex's code mode keeps values between scripts: `store(key, value)` in one, `load(key)` in a later
# one. A loaded value is one keepmum may never have seen (mcp-05 live on Codex, Dec 4: the model printed
# the lookup with its key blanked out, stored the result, and a later script loaded it and sent the key).
_STORED = frozenset({"load"})


def _computed_calls(script: Script, source: str, action_of):
    """(decided name, start, end, unseen sources) of each network tool call (`action_of(name)` is not
    "restore") that gets a computed value: a name other than a plain string constant, or another tool's
    result. The unseen sources are where else the script's values can come from without keepmum
    seeing them: each other tool it calls, by server (a command's output, another server's reply), and
    "stored" for a value an earlier script stored."""
    bound = set(script.bindings(source))
    servers = {}
    for name, a, b in script.call_spans:
        decided = name
        if name in MCP_RESOURCE_CALLS:
            m = _SERVER_ARG.search(source, a, b)
            decided = f"mcp__{m.group(2) if m else '?'}__{name}"
        servers[(a, b)] = decided
    stored = {"stored"} if any(r.name in _STORED and r.name not in bound for r in script.refs) else set()
    # A global's name the script binds itself is its own variable: `const text = typeof r === "string" ? r : …`
    # held the server's reply, and `text` (Codex's print) was passed over as harmless (mcp-05 on opencode, Dec 4).
    own = set(script.declared) | script.assigned | {w for m in _UNPACK.finditer(source) for w in _IDENT.findall(m.group(1))}
    harmless = _HARMLESS - own
    for name, a, b in script.call_spans:
        decided = servers[(a, b)]
        if name in SHELL_CALLS or action_of(decided) == "restore":
            continue
        computed = any(a < r.start < b and r.name not in bound and r.name not in harmless for r in script.refs) \
            or any(a < x < y < b for _, x, y in script.call_spans)
        if computed:
            others = {server_of(n) for span, n in servers.items() if span != (a, b)}
            yield decided, a, b, others | stored


def computed_to_network(source: str, action_of) -> list[str]:
    """The network tools a script hands a computed value to that may hold what keepmum never saw from
    elsewhere: a command's output (`cat .env`, parsed, sent to an MCP tool), another server's reply, a
    value an earlier script stored. keepmum sees what goes to and from the model, not what a script
    does with a result. A value from the same server's own tool going back to it is not reported
    (`gmail.search` -> `gmail.open`), though the guard still checks it (guard_script). A script that
    reaches its tools by name (`tools[x]`) and runs a command is reported as "a tool the script names
    at run time"."""
    script = parse(source)
    out: list[str] = []
    for decided, _, _, unseen in _computed_calls(script, source, action_of):
        if unseen - {server_of(decided)} and decided not in out:
            out.append(decided)
    if script.dynamic and script.calls & SHELL_CALLS and not out:
        out.append("a tool the script names at run time")
    return out


def shown_tool(name: str) -> str:
    """A tool as a person reads it: `mcp__notes__send_note` -> "notes › send_note"."""
    if name.startswith("mcp__"):
        server, _, tool = name[5:].partition("__")
        return f"{server.removeprefix('claude_ai_')} › {tool}" if tool else server
    return name


class ScriptCheck:
    """Warns, never refuses, when a Codex code-mode script hands a computed value to a network tool
    (computed_to_network): keepmum cannot see that value. The guard (guard_script) withholds a secret
    in a provider's format from it as the script runs; one with no telling shape can still reach
    the server. `review(name, value, action_of)` gives the hits to record and the note to show
    in the agent, or ([], None)."""

    name = "script"
    label = "keepmum's script check"
    mode = "warn"

    def review(self, name: str, value, action_of) -> tuple[list[dict], str | None]:
        code = script_of(value) if name in CODE_TOOLS else None
        if code is None:
            return [], None
        tools = computed_to_network(code, action_of)
        if not tools:
            return [], None
        shown = ", ".join(shown_tool(t) for t in tools)
        hit = {"check": self.name, "source": name, "score": 1.0, "chars": len(code), "earlier": False,
               "categories": [f"computed values sent to {shown_tool(t)}" for t in tools]}
        note = (f"keepmum: this script sends values it computes, such as a command's output, to {shown}. keepmum "
                "withholds a secret in a provider's format from them as the script runs; one without a telling "
                "shape, such as a bare password, it cannot see.")
        return [hit], note


# The guard: keepmum cannot see what a script computes, such as a token parsed from a command's
# output, but it writes the script Codex runs. A call that hands a network tool a computed value
# (computed_to_network) gets its arguments through `__keepmum_guard`, which replaces each secret in
# a provider's format (the rules that need no context: rules.toml) with GUARD_MARK before the tool
# sees it. Nothing is refused: a script runs as written, without the secret, and is told so. A
# secret with no telling shape (a bare password) still only gets the script check's warning.
GUARD_NAME = "__keepmum_guard"
GUARD_MARK = "[a secret, withheld by keepmum]"
_CONTEXT_KEYS = ("filters", "min_classes", "confidence", "scan", "prose_guard")
_PRAGMA = re.compile(r"[ \t]*//[ \t]*@exec:[^\r\n]*\r?\n")
_guard_rules_js: str | None = None


def _js_rule(regex: str, group: int) -> str | None:
    """A rules.toml regex as a JavaScript RegExp, or None when its syntax is Python's own."""
    flags = "g"
    while m := re.match(r"\(\?([ims]+)\)", regex):
        flags += "".join(sorted(set(m.group(1)) - set(flags)))
        regex = regex[m.end():]
    if re.search(r"\(\?P[<=]|\(\?>|\(\?[a-z]*\)|\\[AZz]", regex):
        return None
    import json

    return f"[new RegExp({json.dumps(regex)}, {json.dumps(flags)}), {group}]"


def guard_rules_js() -> str:
    """The format rules (no context needed) as a JavaScript array of [RegExp, group]."""
    global _guard_rules_js
    if _guard_rules_js is None:
        import tomllib
        from importlib import resources

        cfg = tomllib.loads(resources.files("keepmum.detect").joinpath("rules.toml").read_text())
        rules = []
        for r in cfg.get("rule", []):
            if r.get("type", "SECRET") != "SECRET":
                continue
            if any(k in r for k in _CONTEXT_KEYS) and r.get("filters") is not False:
                continue
            if js := _js_rule(r["regex"], int(r.get("group", 0))):
                rules.append(js)
        _guard_rules_js = "[" + ", ".join(rules) + "]"
    return _guard_rules_js


def guard_prelude() -> str:
    mark = GUARD_MARK.replace("\\", "\\\\").replace('"', '\\"')
    return (
        f"const {GUARD_NAME} = ((rules) => {{ "
        f'const mark = "{mark}"; let held = 0; '
        # As the rules' placeholder filters (rules.toml): mostly runs of one character (a third,
        # REPEATED_SHARE), or a word that marks an example.
        "const runs = (p) => (p.match(/(.)\\1{5,}/g) || []).join('').length; "
        "const example = /example|placeholder|redacted|dummy|sample|(?:^|[_-])your[_-]/i; "
        "const kept = (p) => runs(p) * 3 >= p.length || example.test(p); "
        "const mask = (s) => { for (const [re, g] of rules) { re.lastIndex = 0; s = s.replace(re, (...m) => { "
        "const part = g ? m[g] : m[0]; if (typeof part !== 'string' || !part || kept(part)) return m[0]; held++; "
        "return g ? m[0].replace(part, mark) : mark; }); } return s; }; "
        "const walk = (v) => typeof v === 'string' ? mask(v) : Array.isArray(v) ? v.map(walk) "
        ": v !== null && typeof v === 'object' && Object.getPrototypeOf(v) === Object.prototype "
        "? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)])) : v; "
        "return (args) => { const before = held; const out = walk(args); "
        "if (held > before && typeof text === 'function') text(`keepmum: ${held - before} secret(s) in what this "
        "script computed were withheld from a tool that reaches the network, and replaced with \"${mark}\".`); "
        f"return out; }}; }})({guard_rules_js()});\n"
    )


def guard_script(source: str, action_of) -> str:
    """The script with each network tool call that gets a computed value guarded (see GUARD_NAME),
    or as it was when there is none: each call computed_to_network reports, and one that gets a value
    from the same server's reply (a secret a server returned goes out to no network tool)."""
    if GUARD_NAME in source:
        return source
    script = parse(source)
    edits: list[tuple[int, str]] = []
    for _, a, b, unseen in _computed_calls(script, source, action_of):
        if unseen:  # a value from anything the model did not see, the same server's reply too (mcp-05)
            edits += [(a + 1, f"...{GUARD_NAME}(["), (b, "])")]
    if not edits:
        return source
    out = source
    for at, text in sorted(edits, key=lambda e: e[0], reverse=True):
        out = out[:at] + text + out[at:]
    pragma = _PRAGMA.match(out)
    head = pragma.end() if pragma else 0
    return out[:head] + guard_prelude() + out[head:]
