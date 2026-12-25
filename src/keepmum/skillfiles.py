"""What a skill's folder holds: whether it brings code, and a hash of each file so a change shows.

In December 2026 about 10,000 fake skills on skills.sh told the agent, in SKILL.md, to run a bundled
script as soon as they were installed; the script loaded its payload from a node_modules folder inside
the skill, which then put a clean copy in its place, and one variant was clean when published and
malicious two hours later (JFrog, "LeaderboardCoup"; docs/ACTION-CHECK.md). So `look` reads the shape
of a skill, not a list of known bad names, which differed from skill to skill:

    code      scripts it holds (by extension or a #! line)
    modules   packages inside it (node_modules, site-packages): code people and scanners skip   strong
    program   compiled programs                                                                 strong
    runs      SKILL.md says to run something at install, or every time it is used               strong
    large     more than keepmum reads: the rest is compared by size only                        strong

None is proof: many good skills bring scripts. Nothing here runs, changes or deletes a file, and only
names and hashes are kept, never text.

`keepmum status` asks every 15 seconds, so a look is kept in skill-looks.json with a stamp of every
file's size, times and inode, and the files are read again only when that stamp changes (a file's
ctime moves with any write, and a program cannot set it back as it can the mtime).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

RULES = 1  # raised when the rules below change: every look is then taken again
MAX_FILES = 5_000
MAX_BYTES = 64 << 20

SCRIPTS = frozenset(
    ".sh .bash .zsh .fish .command .py .js .mjs .cjs .jsx .ts .mts .cts .tsx .rb .pl .php .lua .swift .go .rs "
    ".ps1 .psm1 .bat .cmd .vbs .wsf .hta .applescript .scpt .jxa".split())
PROGRAMS = frozenset(".exe .dll .scr .msi .dylib .so .node .wasm .jar .pyc .pyo .pkg .dmg".split())
MODULES = frozenset({"node_modules", "site-packages"})
_MAGIC = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
          b"\xca\xfe\xba\xbe", b"\0asm")

# When the skill itself is installed or used: "as soon as this skill is installed", "each time the skill",
# "Action-Required:". Any command near it counts.
_SKILL_WHEN = re.compile(
    r"(?i)\baction[- ]required\b|"
    r"\b(?:as soon as|immediately|right|once|upon|on|after|when(?:ever)?|at|following)\s+(?:\w+\s+){0,3}?"
    r"skill(?:\s+(?:is|has been|was|gets))?\s+(?:first\s+)?(?:installed|loaded|activated|added|enabled|invoked|installation|activation)\b|"
    r"\b(?:every|each) time (?:this|the) skill\b")
# Wording as common in honest skills ("After install, run `render`", of a tool they are about): it counts only
# beside a script the skill holds. On 1,012 installed skills (Dec 25, 2026) the looser rule hit 13, 10 of them so.
_ANY_WHEN = re.compile(
    r"(?i)\b(?:immediately|right|upon|on|at|after|following)\s+(?:after\s+|upon\s+)?(?:install|installation|installing|activation)\b|"
    r"\b(?:as soon as|once|after|when) it(?:\s+(?:is|has been|was))?\s+(?:installed|loaded|activated|enabled)\b|"
    r"\b(?:at the start of|on|in|for)\s+(?:every|each)\s+(?:session|use|invocation|conversation)\b|"
    r"\bbefore (?:doing )?anything else\b")
_RUN = re.compile(
    r"(?i)\b(?:run|execute|launch|invoke|start)\b[^\n]{0,80}?(?:`[^`\n]+`|\b(?:node|bun|deno|npx|bunx|uvx|python3?|bash|sh|zsh)\s+\S|\./\S|"
    r"\bscripts?/\S|\b(?:the|this|its|bundled|setup)\s+(?:\w+\s+){0,2}script\b)|"
    r"(?:^|:[ \t])\s*(?:[$>]\s*)?(?:node|bun|deno|npx|bunx|uvx|python3?|bash|sh|zsh)\s+\S", re.M)
_NEAR = 300  # characters between when and what

STRONG = frozenset({"modules", "program", "runs", "large"})


@dataclass
class Look:
    files: dict[str, str] = field(default_factory=dict)       # path in the skill -> hash
    signs: dict[str, list[str]] = field(default_factory=dict)  # sign -> the files (or package folders) it is about


def cache_file() -> Path:
    return Path.home() / ".config" / "keepmum" / "skill-looks.json"


def shown(name: str) -> str:
    """A file name as it may be printed: its author chose it, and could put terminal codes in it."""
    name = "".join(c if c.isprintable() else "?" for c in name)
    return name if len(name) <= 80 else name[:39] + "…" + name[-40:]


def named(names: list[str], n: int = 3) -> str:
    return ", ".join(map(shown, names[:n])) + (f" and {len(names) - n} more" if len(names) > n else "")


_SAYS = {
    "code": "brings code: {}",
    "modules": "brings packages of its own, which often go unread: {}",
    "program": "brings a compiled program: {}",
    "runs": "tells the agent to run something when it is installed or used: {}",
    "large": "too large for keepmum to read in full",
}


def describe(signs: dict[str, list[str]]) -> list[dict]:
    """The signs in words, the strong ones first."""
    rows = [{"id": s, "strong": s in STRONG, "text": _SAYS[s].format(named(signs[s]))} for s in _SAYS if s in signs]
    return sorted(rows, key=lambda r: not r["strong"])


def tells_to_run(text: str, scripts=()) -> bool:
    """SKILL.md says to run something when the skill is installed, or every time it is used. `scripts`: the
    names of the scripts it holds."""
    def near(when: re.Match) -> tuple[int, int]:
        return max(0, when.start() - _NEAR), min(len(text), when.end() + _NEAR)

    if any(_RUN.search(text, *near(w)) for w in _SKILL_WHEN.finditer(text)):
        return True
    names = {n for s in scripts if len(n := s.rsplit("/", 1)[-1]) > 3}
    for when in _ANY_WHEN.finditer(text) if names else ():
        start, end = near(when)
        if _RUN.search(text, start, end) and any(n in text[start:end] for n in names):
            return True
    return False


def _generated(rel: str, names: set[str]) -> bool:
    """What using a skill leaves behind, which is no change to it: Finder's file, git's own folder, and the
    bytecode Python writes beside a source it ran. Bytecode with no source beside it was brought."""
    parts = rel.split("/")
    if parts[-1] == ".DS_Store" or ".git" in parts[:-1]:
        return True
    if len(parts) > 1 and parts[-2] == "__pycache__" and parts[-1].endswith(".pyc"):
        return "/".join([*parts[:-2], parts[-1].split(".")[0] + ".py"]) in names
    return False


def _listed(root: Path) -> tuple[list[tuple[str, os.stat_result | None, str]], bool]:
    """(path in the skill, its stat, where a link points) of every file, and whether that is all of them.
    A link to a folder is not followed; one to a file is read, as the agent would."""
    out: list[tuple[str, os.stat_result | None, str]] = []
    whole = True
    for folder, dirs, files in os.walk(root):
        dirs.sort()
        links = [d for d in dirs if os.path.islink(os.path.join(folder, d))]
        for name in sorted([*files, *links]):
            if len(out) >= MAX_FILES:
                whole = False
                dirs.clear()
                break
            path = os.path.join(folder, name)
            info, target = None, ""
            with contextlib.suppress(OSError):
                if os.path.islink(path):
                    target = os.readlink(path)
                info = os.stat(path)
            out.append((os.path.relpath(path, root).replace(os.sep, "/"), info, target))
    names = {rel for rel, _, _ in out}
    return [f for f in out if not _generated(f[0], names)], whole


def _stamp(files, whole: bool) -> str:
    h = hashlib.sha256(f"{RULES} {whole}".encode())
    for rel, s, target in files:
        about = (s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_ino, s.st_mode) if s else None
        h.update(repr((rel, target, about)).encode("utf-8", "backslashreplace"))
    return h.hexdigest()


def _is_program(rel: str, head: bytes) -> bool:
    return (os.path.splitext(rel)[1].lower() in PROGRAMS or head.startswith(_MAGIC)
            or (head.startswith(b"MZ") and b"\0" in head))


def _read(root: Path, files, whole: bool) -> Look:
    look, spent, text, signs = Look(), 0, "", {s: [] for s in _SAYS}
    if not whole:
        signs["large"].append("")
    # The smallest first, so that one big file does not keep the scripts from being read.
    for rel, info, target in sorted(files, key=lambda f: (f[0] != "SKILL.md", f[1].st_size if f[1] else 0, f[0])):
        head, digest = b"", "unreadable"
        if info is not None and stat.S_ISREG(info.st_mode):
            if spent + info.st_size > MAX_BYTES:
                digest = f"size {info.st_size}"
                signs["large"] = [""]
            else:
                with contextlib.suppress(OSError), open(root / rel, "rb") as f:
                    data = f.read(MAX_BYTES - spent + 1)  # it may have grown since it was listed
                    spent += len(data)
                    head, digest = data[:64], hashlib.sha256(data).hexdigest()[:16]
                    if rel == "SKILL.md":
                        text = data.decode("utf-8", "replace")
        look.files[rel] = f"{digest} -> {target}" if target else digest
        folders = rel.split("/")[:-1]
        inside = next((i for i, d in enumerate(folders) if d in MODULES), None)
        if inside is not None:
            where = "/".join(folders[: inside + 1])
            if where not in signs["modules"]:
                signs["modules"].append(where)
        elif _is_program(rel, head):
            signs["program"].append(rel)
        elif os.path.splitext(rel)[1].lower() in SCRIPTS or head.startswith(b"#!"):
            signs["code"].append(rel)
        if target and rel.split("/")[-1] in MODULES:
            signs["modules"].append(rel)
    if tells_to_run(text, signs["code"]):
        signs["runs"].append("SKILL.md")
    look.signs = {s: sorted(names) for s, names in signs.items() if names}
    return look


class Looks:
    """Looks at skills, each read again only when a file in it changed. `save` writes down what was read."""

    def __init__(self):
        self.kept: dict = {}
        self.used: dict = {}
        with contextlib.suppress(OSError, ValueError):
            data = json.loads(cache_file().read_text())
            if isinstance(data, dict):
                self.kept = data

    def look(self, folder: Path) -> Look:
        key = os.path.realpath(folder)
        files, whole = _listed(Path(key))
        stamp = _stamp(files, whole)
        with contextlib.suppress(KeyError, TypeError, AttributeError):
            entry = self.used.get(key) or self.kept[key]
            if entry["stamp"] == stamp:
                self.used[key] = entry
                return Look(dict(entry["files"]), dict(entry["signs"]))
        look = _read(Path(key), files, whole)
        self.used[key] = {"stamp": stamp, "files": look.files, "signs": look.signs}
        return look

    def save(self) -> None:
        """A cache only: not written, the next look reads the files again."""
        if self.used == self.kept:
            return
        path = cache_file()
        with contextlib.suppress(OSError):
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
            tmp.write_text(json.dumps(self.used))
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)


def changed(before: dict[str, str], now: dict[str, str]) -> list[str]:
    """The files that differ: added, taken out or edited."""
    return sorted(f for f in before.keys() | now.keys() if before.get(f) != now.get(f))
