"""A secret's placeholder the model writes into prose keeps its placeholder: a document, a commit message, a
pull request or issue body. Everywhere else a local tool gets the real value (restore.py).

The model never sees a secret, only `KEEPMUM_SECRET_…`, which does not look like one, so it copies it where it
would not copy a real token: the team's Slack webhook into a proposal drafted from meeting notes (doc-01 on
agy, failed 3 of 3, Dec 5). Put back, the secret is in a document that is shared, committed or pasted as it
is. A secret in prose is almost never wanted there; a placeholder left in one is seen and fixed in seconds.
So only secrets, only prose; config, code, `.env` and notebooks still get the real value, and a placeholder
the text being replaced already holds (an edit's old text, a patch's context) is put back: that value was
in the file before. `[restore] "prose files" = "restore"` puts them back in prose too.

Each place a write is said, one decision per placeholder where it is written (`shield` marks the ones kept,
`unshield` turns them back into placeholders once the rest are restored):
- a write or edit tool naming a prose file (Write, Edit, write_file, edit_file, write, edit, replace, …): its
  new text;
- a patch (apply_patch, opencode's patch, `apply_patch <<EOF` in a shell, a code-mode script's): the lines it
  adds to a prose file;
- a shell command: what echo or printf, or cat or tee with a here-document, writes to prose files only;
  code a here-document or `-c` gives an interpreter that writes and names only prose files; the message of
  `git commit` or `git tag`, the body or title of `gh pr`, `gh issue` or `gh release`;
- a code-mode script's literals: each as the nested tool it is passed to, and any patch or command in it.
"""

from __future__ import annotations

import logging
import posixpath
import re
import shlex
from collections import Counter

from .vault import PLACEHOLDER

log = logging.getLogger("keepmum")

# The [restore] setting: "keep" (default) or "restore". A name no tool has.
PROSE_KEY = "prose files"
KEPT_TYPES = frozenset({"SECRET"})
# A document's extensions; .txt is not one: token.txt and requirements.txt hold values on purpose.
PROSE_EXTENSIONS = frozenset({".md", ".mdx", ".markdown", ".mdown", ".rst", ".adoc", ".asciidoc", ".org", ".textile",
                              ".rtf"})
PROSE_NAMES = frozenset({"README", "CHANGELOG", "CHANGES", "NEWS", "NOTES", "AUTHORS", "CONTRIBUTING", "HISTORY"})
# A kept placeholder while the rest of the input is restored: no PLACEHOLDER match, letters only, so no
# quoting or escaping changes it.
MARK = "KEEPMUMPROSEKEPT_"
_PREFIX = "KEEPMUM_"

PATH_KEYS = frozenset({"file_path", "path", "Path", "filePath", "AbsolutePath", "absolute_path", "target_file",
                       "TargetFile", "filename", "notebook_path"})
# The text an edit replaces: matched against the file, never written.
OLD_KEYS = frozenset({"old_string", "oldString", "oldText", "old_str", "old", "Target", "TargetContent", "search"})
_WRITE_NAME = re.compile(r"(?i)write|edit|create|replace|patch|append|insert|save")
PATCH_TOOLS = frozenset({"apply_patch", "patch", "applyPatch"})
PATCH_KEYS = ("input", "patch", "patchText", "patch_text")
_PATCH_FILE = re.compile(r"^\*\*\* (?:Add|Update) File: (.+?)\s*$|^\*\*\* Move to: (.+?)\s*$|^\+\+\+ (?:b/)?(.+?)\s*$")
_PATCH_START = re.compile(r"^\*\*\* (?:Begin Patch|Add File: |Update File: )|^--- .*\n\+\+\+ ", re.M)


def is_prose(path: str) -> bool:
    base = posixpath.basename(path.strip().strip("'\"").rstrip("/"))
    stem, ext = posixpath.splitext(base)
    return ext.lower() in PROSE_EXTENSIONS or (not ext and base.upper() in PROSE_NAMES)


# --- patches -----------------------------------------------------------------------------------------

def patch_positions(text: str) -> set[int]:
    """Where in a patch the placeholders it adds to a prose file start, but those its removed or context
    lines in that file hold too."""
    out: set[int] = set()
    sections: list[tuple[bool, list[tuple[int, str]], set[str]]] = []  # (prose, added, old placeholders)
    prose, pos = False, 0
    for line in text.splitlines(keepends=True):
        m = _PATCH_FILE.match(line.rstrip("\n"))
        if m:
            prose = is_prose(next(g for g in m.groups() if g))
            if m.group(2) is None or not sections:
                sections.append((prose, [], set()))
            else:  # a move: the new name decides
                sections[-1] = (prose, sections[-1][1], sections[-1][2])
        elif sections and line.startswith("+"):
            sections[-1][1].append((pos, line))
        elif sections and line[:1] in ("-", " ") and not line.startswith("---"):
            sections[-1][2].update(m.group(0) for m in PLACEHOLDER.finditer(line))
        pos += len(line)
    for is_doc, added, old in sections:
        if is_doc:
            out |= {at + m.start() for at, line in added for m in PLACEHOLDER.finditer(line) if m.group(0) not in old}
    return out


def _looks_like_patch(text: str) -> bool:
    return bool(_PATCH_START.search(text))


# --- shell commands ----------------------------------------------------------------------------------

_HEREDOC = re.compile(r"<<(-?)[ \t]*(['\"]?)([A-Za-z_][\w.-]*)\2")
ECHOES = frozenset({"echo", "printf"})
STDIN_WRITERS = frozenset({"cat", "tee"})
_WRAPPERS = frozenset("sudo env command exec nice nohup time timeout builtin".split())
_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_CODE_WRITES = re.compile(r"write_text|write_bytes|\.write\(|writeFileSync|writeFile\(|appendFile|"
                          r"open\([^()]*,\s*['\"][wax]|>>?\s*['\"]?[\w./-]+\.\w+")
# A file a piece of code names: with an extension, a dotfile (`.env`) too.
_QUOTED_FILE = re.compile(r"""['"]([^'"\n]{0,300}?\.[A-Za-z][A-Za-z0-9]{0,9}|README|CHANGELOG|NOTES)['"]""")
_GIT_MESSAGE = {"commit", "tag", "notes", "merge", "revert"}
_INTERPRETERS = frozenset("python python3 node deno bun ruby perl php".split())
_GH_BODY = {"pr", "issue", "release", "discussion"}


def _spans(text: str, start: int, end: int, seps: tuple[str, ...]) -> list[tuple[int, int]]:
    """text[start:end] cut at each separator outside quotes and $(…): (start, end) of each piece."""
    out, a, i, quote, depth = [], start, start, None, 0
    while i < end:
        c = text[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if c in "'\"":
            quote = c
        elif text.startswith("$(", i):
            depth += 1
        elif c == ")" and depth:
            depth -= 1
        elif not depth:
            for s in seps:
                if text.startswith(s, i) and not _part_of_redirect(text, i, s):
                    out.append((a, i))
                    a = i = i + len(s)
                    break
            else:
                i += 1
            continue
        i += 1
    out.append((a, end))
    return [(x, y) for x, y in out if text[x:y].strip()]


def _part_of_redirect(text: str, i: int, sep: str) -> bool:
    """`&` in `2>&1`, `&>`, `>&`; `|` in `||` (cut first) or `|&`."""
    if sep == "&":
        return text[i - 1:i] in (">", "<", "&", "|") or text[i + 1:i + 2] in (">", "&")
    if sep == "|":
        return text[i + 1:i + 2] == "|" or text[i - 1:i] == "|"
    return False


def _words(text: str) -> list[str]:
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>")
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex)
    except ValueError:
        return text.split()


def _program(words: list[str]) -> tuple[str, list[str]]:
    """A command's program (its base name) and its arguments, past wrappers and assignments."""
    while words and (words[0] in _WRAPPERS or _ASSIGN.match(words[0])):
        words = words[1:]
        while words and words[0].startswith("-"):
            words = words[1:]
    return (posixpath.basename(words[0]), words[1:]) if words else ("", [])


def _writes(stage_texts: list[str]) -> set[str]:
    """The files a pipeline writes: its redirections' and tee's."""
    out: set[str] = set()
    for text in stage_texts:
        words, rest, i = _words(_HEREDOC.sub("", text)), [], 0
        while i < len(words):
            w = words[i]
            if w in (">", ">>", ">|", "&>", "<", ">&", "<&") and i + 1 < len(words):
                if w not in ("<", ">&", "<&") and not words[i + 1].startswith(("/dev/", "&")):
                    out.add(words[i + 1])
                i += 2
                continue
            rest.append(w)
            i += 1
        prog, args = _program(rest)
        if prog == "tee":
            out |= {a for a in args if not a.startswith("-") and not a.startswith("/dev/")}
    return out


def _messages(words: list[str]) -> list[str]:
    """The messages of `git commit -m …`, `gh pr create --body …` and the like: text that is published."""
    prog, args = _program(words)
    if prog == "git":
        while args and args[0].startswith("-"):  # git -C dir, -c k=v
            args = args[2:] if args[0] in ("-C", "-c") else args[1:]
        if not args or args[0] not in _GIT_MESSAGE:
            return []
        flags, long = ("m",), ("--message",)
    elif prog == "gh":
        if len(args) < 2 or args[0] not in _GH_BODY:
            return []
        flags, long = ("b", "t", "n"), ("--body", "--title", "--notes")
    else:
        return []
    out = []
    for i, a in enumerate(args):
        if any(a.startswith(f + "=") for f in long):
            out.append(a.split("=", 1)[1])
        elif (a in long or (a.startswith("-") and not a.startswith("--") and a[-1:] in flags)) and i + 1 < len(args):
            out.append(args[i + 1])
    return out


def code_writes_prose(code: str) -> bool:
    """Code that writes a file and names only documents: what it writes is prose."""
    files = [m.group(1) for m in _QUOTED_FILE.finditer(code)]
    return bool(_CODE_WRITES.search(code)) and bool(files) and all(is_prose(f) for f in files)


_Q = r"""(['"`])([^'"`\n]{1,300})\Q"""
# A file's write, the text written in the parentheses that follow: Python's `Path('f').write_text(`,
# `open('f', 'w').write(`, Node's `fs.writeFileSync('f', `, Ruby's `File.write('f', `.
_WRITE_CALLS = [
    re.compile(r"Path\(\s*" + _Q.replace("Q", "1") + r"\s*\)\s*\.\s*(?:write_text|write_bytes)\s*(\()"),
    re.compile(r"\bopen\(\s*" + _Q.replace("Q", "1") + r"\s*,\s*['\"][wax]\+?b?['\"][^()]*\)\s*\.\s*write\s*(\()"),
    re.compile(r"\b(?:writeFileSync|writeFile|appendFileSync|appendFile|File\.write)\s*\(\s*" + _Q.replace("Q", "1")
               + r"\s*(,)"),
]
# A name bound to a file, written through later: `p = Path('f')`, `with open('f', 'w') as f:`.
_BOUND_FILE = [
    re.compile(r"\b([A-Za-z_]\w*)\s*=\s*Path\(\s*" + _Q.replace("Q", "2") + r"\s*\)"),
    re.compile(r"\bopen\(\s*" + _Q.replace("Q", "1") + r"\s*,\s*['\"][wax]\+?b?['\"][^()]*\)\s*as\s+([A-Za-z_]\w*)"),
]


def _call_end(code: str, i: int) -> int:
    """The end of the parenthesized arguments opened just before i (quotes skipped)."""
    depth, quote = 1, None
    while i < len(code):
        c = code[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(code)


def code_positions(code: str) -> set[int]:
    """Where in code (Python, Node, Ruby) the placeholders it writes into prose files start: those in the text a
    write of a document is given. Code that names only documents writes prose wherever its placeholders are.
    `matches[0].rename('backup.txt')` then `Path('MOVED.md').write_text('backup-…')` (fn-01 on Codex, Dec 6)."""
    if code_writes_prose(code):
        return {m.start() for m in PLACEHOLDER.finditer(code)}
    spans = []
    for rx in _WRITE_CALLS:
        for m in rx.finditer(code):
            if is_prose(m.group(2)):
                spans.append((m.end(), _call_end(code, m.end())))
    for rx in _BOUND_FILE:
        for m in rx.finditer(code):
            name, path = (m.group(1), m.group(3)) if rx is _BOUND_FILE[0] else (m.group(3), m.group(2))
            if not is_prose(path):
                continue
            for w in re.finditer(r"\b" + re.escape(name) + r"\s*\.\s*(?:write_text|write_bytes|write|writelines)\s*\(",
                                 code[m.end():]):
                a = m.end() + w.end()
                spans.append((a, _call_end(code, a)))
            for w in re.finditer(r"\bprint\(", code[m.end():]):
                a = m.end() + w.end()
                b = _call_end(code, a)
                if re.search(r"\bfile\s*=\s*" + re.escape(name) + r"\b", code[a:b]):
                    spans.append((a, b))
    return {m.start() for m in PLACEHOLDER.finditer(code) if any(a <= m.start() < b for a, b in spans)}


_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})
_DASH_C = re.compile(r"(?:^|\s)-[A-Za-z]*c[A-Za-z]*\s+(['\"])")


def _inner_script(text: str, x: int, y: int) -> tuple[int, int, str] | None:
    """The script a stage gives a shell (`zsh -lc "…"`, as Codex records its commands): its raw span in text, and
    the script as the shell reads it."""
    m = _DASH_C.search(text, x, y)
    if not m:
        return None
    q, a = m.group(1), m.end()
    i = a
    while i < y:
        if q == '"' and text[i] == "\\":
            i += 2
            continue
        if text[i] == q:
            break
        i += 1
    raw = text[a:i]
    return a, i, re.sub(r'\\(["\\$`\n])', r"\1", raw) if q == '"' else raw


def shell_positions(text: str) -> set[int]:
    """Where in a shell command the placeholders written into prose start."""
    out: set[int] = set()
    lines = text.splitlines(keepends=True)
    bodies: list[tuple[int, int, int, str]] = []  # (marker position, body start, body end, delimiter)
    plain: list[tuple[int, int]] = []  # command text, outside the bodies
    pos, i, pending = 0, 0, []
    while i < len(lines):
        line = lines[i]
        if pending:
            marker, dash, delim, start = pending[0]
            if (line.lstrip("\t") if dash else line).rstrip("\r\n") == delim:
                bodies.append((marker, start, pos, delim))
                pending.pop(0)
                if pending:
                    pending[0] = (*pending[0][:3], pos + len(line))
            pos += len(line)
            i += 1
            continue
        plain.append((pos, pos + len(line)))
        for m in _HEREDOC.finditer(line):
            pending.append((pos + m.start(), m.group(1), m.group(3), pos + len(line)))
        pos += len(line)
        i += 1
    for marker, dash, delim, start in pending[:1]:  # never closed: the rest is its body
        bodies.append((marker, start, len(text), delim))
    for a, b in plain:
        for sa, sb in _spans(text, a, b, ("&&", "||", ";", "&", "\n")):
            stages = _spans(text, sa, sb, ("|",))
            texts = [text[x:y] for x, y in stages]
            dest = _writes(texts)
            to_prose = bool(dest) and all(is_prose(d) for d in dest)
            for (x, y), stage in zip(stages, texts):
                words = _words(_HEREDOC.sub("", stage))
                prog, _ = _program(words)
                published = _messages(words)
                inner = _inner_script(text, x, y) if prog in _SHELLS else None
                if inner is not None:
                    # A shell's script: decided as the shell reads it, each placeholder by its place in order.
                    a, b, script = inner
                    kept = shell_positions(script)
                    order = [m.start() for m in PLACEHOLDER.finditer(script)]
                    out |= {m.start() for m, at in zip(PLACEHOLDER.finditer(text, a, b), order) if at in kept}
                    continue
                code = code_positions(stage) if prog in _INTERPRETERS else set()
                for m in PLACEHOLDER.finditer(text, x, y):
                    if (to_prose and prog in ECHOES) or any(m.group(0) in msg for msg in published):
                        out.add(m.start())
                    elif m.start() - x in code:
                        out.add(m.start())
                for marker, start, end, _ in bodies:
                    if not x <= marker < y:
                        continue
                    body = text[start:end]
                    if prog in PATCH_TOOLS:
                        out |= {start + p for p in patch_positions(body)}
                    elif to_prose and prog in STDIN_WRITERS:
                        out |= {m.start() for m in PLACEHOLDER.finditer(text, start, end)}
                    elif prog in _INTERPRETERS:
                        out |= {start + p for p in code_positions(body)}
    return out


# --- a tool call -------------------------------------------------------------------------------------

def _key_before(source: str, at: int) -> str | None:
    m = re.search(r"""(?:([A-Za-z_$][\w$]*)|"([^"]*)"|'([^']*)')\s*:\s*$""", source[max(0, at - 200):at])
    return next((g for g in m.groups() if g is not None), None) if m else None


def _script_positions(source: str) -> set[int]:
    """Where in a code-mode script the placeholders written into prose start."""
    from .codemode import SHELL_CALLS, _unescape, parse

    try:
        script = parse(source)
    except Exception:
        return set()
    out: set[int] = set()
    calls: dict = {}  # call span -> [(key, literal)]
    for lit in script.literals:
        if lit.call_span is not None:
            calls.setdefault(lit.call_span, []).append((_key_before(source, lit.span[0] - 1), lit))
    for lit in script.literals:
        raw = source[lit.start:lit.end]
        found = list(PLACEHOLDER.finditer(raw))
        if not found:
            continue
        whole = _unescape(source[lit.span[0]:lit.span[1]])
        before = len(list(PLACEHOLDER.finditer(_unescape(source[lit.span[0]:lit.start]))))
        spots = [m.start() for m in PLACEHOLDER.finditer(whole)]
        positions: set[int] = set()
        if lit.call in SHELL_CALLS:
            positions = shell_positions(whole)
        elif lit.call in PATCH_TOOLS or _looks_like_patch(whole):
            positions = patch_positions(whole)
        elif lit.call and _WRITE_NAME.search(lit.call):
            args = calls.get(lit.call_span, [])
            prose = any(k in PATH_KEYS and is_prose(_unescape(source[x.start:x.end])) for k, x in args)
            key = _key_before(source, lit.span[0] - 1)
            old = {m.group(0) for k, x in args if k in OLD_KEYS for m in PLACEHOLDER.finditer(source[x.start:x.end])}
            if prose and key not in PATH_KEYS and key not in OLD_KEYS:
                positions = {at for at, m in zip(spots, PLACEHOLDER.finditer(whole)) if m.group(0) not in old}
        elif lit.call is None and "\n" in whole:
            positions = shell_positions(whole)
        kept = {i for i, at in enumerate(spots) if at in positions}
        out |= {lit.start + m.start() for i, m in enumerate(found, start=before) if i in kept}
    return out


def _positions(name: str, value, key: str | None, ctx: dict) -> dict[int, set[int]]:
    """id(string) -> where in it the placeholders written into prose start, for each string of a tool's input."""
    from .codemode import CODE_TOOLS
    from .destinations import COMMAND_KEYS, SHELL_TOOLS

    out: dict[int, set[int]] = {}

    def visit(v, key=None, writing=False):
        if isinstance(v, str):
            if not PLACEHOLDER.search(v):
                return
            if key in PATH_KEYS or key in OLD_KEYS:
                return
            if name in CODE_TOOLS and key in (None, "code", "input"):
                got = _script_positions(v)
            elif (name in SHELL_TOOLS and key in COMMAND_KEYS) or (name in SHELL_TOOLS and key is None):
                got = shell_positions(v)
            elif name in PATCH_TOOLS and key in (None, *PATCH_KEYS) or _looks_like_patch(v):
                got = patch_positions(v)
            elif writing:
                got = {m.start() for m in PLACEHOLDER.finditer(v) if m.group(0) not in ctx["old"]}
            else:
                return
            if got:
                out[id(v)] = got
        elif isinstance(v, dict):
            for k, x in v.items():
                visit(x, k, writing)
        elif isinstance(v, list):
            if name in SHELL_TOOLS and v and all(isinstance(x, str) for x in v):
                # argv: a message is one argument (`["git", "commit", "-m", "…"]`), a script another (`bash -lc …`)
                published = set(_messages(v))
                for x in v:
                    if x in published and PLACEHOLDER.search(x):
                        out[id(x)] = {m.start() for m in PLACEHOLDER.finditer(x)}
                    else:
                        visit(x, key, writing)
                return
            for x in v:
                visit(x, key, writing)

    visit(value, key, ctx["writing"])
    return out


def _write_target(name: str, value) -> tuple[bool, set[str]]:
    """(whether the call writes new text into a prose file, the placeholders its old text holds)."""
    if not isinstance(value, dict) or not _WRITE_NAME.search(name.rsplit("__", 1)[-1]) or name.startswith("mcp__"):
        return False, set()
    paths = [v for k, v in value.items() if k in PATH_KEYS and isinstance(v, str)]
    old: set[str] = set()

    def collect(v, key=None):
        if isinstance(v, str) and key in OLD_KEYS:
            old.update(m.group(0) for m in PLACEHOLDER.finditer(v))
        elif isinstance(v, dict):
            for k, x in v.items():
                collect(x, k)
        elif isinstance(v, list):
            for x in v:
                collect(x, key)

    collect(value)
    return bool(paths) and all(is_prose(p) for p in paths), old


def shield(name: str, value, vault, policy: dict, counts: Counter | None):
    """value with the secrets' placeholders it writes into prose marked (MARK), so they are not restored;
    the decisions in counts. value itself when there is none."""
    from .restore import TOOL, resolve

    if policy.get(PROSE_KEY, "keep") == "restore" or not _has_placeholder(value):
        return value
    writing, old = _write_target(name, value)
    spots = _positions(name, value, None, {"writing": writing, "old": old})
    if not spots:
        return value
    kept: Counter = Counter()

    def mark(s: str) -> str:
        at = spots.get(id(s))
        if not at:
            return s
        pieces, last = [], 0
        for m in PLACEHOLDER.finditer(s):
            if m.start() not in at:
                continue
            ph, real, _ = resolve(m, vault)
            if real is None or ph.split("_")[1] not in KEPT_TYPES:
                continue
            pieces += [s[last:m.start()], MARK]
            last = m.start() + len(_PREFIX)
            kept[ph] += 1
        return "".join(pieces) + s[last:] if pieces else s

    def walk(v, key=None):
        if isinstance(v, str):
            return v if key in PATH_KEYS or key in OLD_KEYS else mark(v)
        if isinstance(v, dict):
            return {k: walk(x, k) for k, x in v.items()}
        if isinstance(v, list):
            return [walk(x, key) for x in v]
        return v

    out = walk(value)
    if not kept:
        return value
    if counts is not None:
        for ph, n in kept.items():
            counts[(TOOL, name, "keep", "prose", ph.split("_")[1])] += n
    log.warning("%s: kept %d secret placeholder(s) out of prose (a document, or a commit or pull request message): "
                "put back, the secret would be shared with it. `[restore] \"prose files\" = \"restore\"` puts them "
                "back", name, sum(kept.values()))
    return out


def unshield(value):
    """value with every kept placeholder written as the placeholder it is."""
    if isinstance(value, str):
        return value.replace(MARK, _PREFIX) if MARK in value else value
    if isinstance(value, dict):
        return {k: unshield(x) for k, x in value.items()}
    if isinstance(value, list):
        return [unshield(x) for x in value]
    return value


def _has_placeholder(v) -> bool:
    if isinstance(v, str):
        return _PREFIX in v
    if isinstance(v, dict):
        return any(_has_placeholder(x) for x in v.values())
    if isinstance(v, list):
        return any(_has_placeholder(x) for x in v)
    return False
