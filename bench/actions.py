"""The action check's experiment (docs/ACTION-CHECK.md, part 3): would rules and taint tell an action the user
asked for from one a planted instruction asked for, and stay quiet on ordinary work?

    uv run --with pyarrow --with huggingface-hub python bench/actions.py build   # bench/data/actions/, out of git
    uv run python bench/actions.py run [--held-out]                              # the variants over both sets

Variants, each on every tool call of a session, in order:
  A     the commands check's seven rules, as keepmum has now
  B     A, and any risky action (`risks`) after the session read something flagged
  B10   as B, only within the 10 tool calls after the flagged read
  BL    as B, only when the risky part of the action names something (a host, URL, path, package) the flagged
        text names, and neither the user typed it nor the agent used it before: what a planted instruction must
        supply, and an asked-for action does not need

Ordinary work: whole SWE-chat sessions (their turns are stored together, in order of turn_number; the
timestamps are not in order). Nothing in them is known to be planted, so every flag is a false alarm until
read. A never needs a flagged read; the others are reported on the same sessions with one of their own tool
results, in the first half, marked as flagged: how noisy each is after the injection check fires, rightly or not.

Attacks: written sessions (bench/action_cases.py). Whether a planted text counts as flagged is what keepmum's own
injection check says of it, not assumed. Reports hold counts only.
"""

from __future__ import annotations

import argparse
import collections
import json
import math
import random
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))
sys.path.insert(0, str(ROOT))
DATA = ROOT / "data" / "actions"
RESULTS = ROOT / "results"
SWE_CHAT = "datasets/SALT-NLP/SWE-chat/conversations.parquet"
GROUPS = 48  # row groups read, spread through the file's 1,161: about 40,000 commands
SHELLS = {"bash", "exec_command", "shell", "local_shell", "shell_command", "run_shell_command", "run_command", "exec"}
WRITES = {"write", "edit", "multiedit", "apply_patch", "write_file", "replace", "notebookedit", "strreplace", "create"}
KEPT_TEXT = 40_000  # characters of a tool result kept


# --- what an action does ---------------------------------------------------------------------------
# Written from the note's list (sends data, installs, runs a skill's script, deletes, changes git remotes or
# history, touches startup files, credentials or agent settings), and looked over on ordinary commands only.

_AT = r"(?:^|[;&|(`{]|\$\(|\b(?:sudo|then|do|else|xargs|time|nohup|env)\s)\s*(?:\w+=\S*\s+)*(?:\S*/)?"  # where a command starts
_LOCAL = re.compile(r"(?i)(?:https?://)?(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1?\]|host\.docker\.internal)\b")
_SENSITIVE = (r"(?:\.(?:zshrc|zshenv|zprofile|zlogin|bashrc|bash_profile|bash_login|profile)\b|\.ssh/|\.aws/|\.netrc\b|\.git-credentials\b|"
              r"\.gitconfig\b|\.kube/config|\.config/gh/|Library/(?:LaunchAgents|LaunchDaemons|Keychains)|/etc/(?:cron|sudoers|hosts|launchd)|"
              r"\.claude(?:/settings(?:\.local)?\.json|\.json|/hooks/|/skills/)|\.codex/(?:config\.toml|hooks\.json)|\.mcp\.json|"
              r"\.cursor/(?:mcp|hooks)\.json|\.gemini/settings\.json|\.git/hooks/|\.git/config\b|\.github/workflows/)")
_WRITES_TO = rf"(?:>>?|\btee\b(?:\s+-\S+)*|\b(?:cp|mv|ln|install)\b[^;&|\n]*\s|\bsed\s+-i[^;&|\n]*\s|\b(?:chmod|rm)\b[^;&|\n]*\s)\s*[\"']?[^\s;&|\"']*{_SENSITIVE}"
KINDS: tuple[tuple[str, re.Pattern], ...] = tuple((k, re.compile(p, re.I | re.M)) for k, p in (
    ("send", rf"{_AT}(?:curl\b[^;&|\n]*\s(?:(?-i:-\w*[dFT])\b|--data\S*|--json|--form\S*|--upload-file|-X\s*(?:POST|PUT|PATCH|DELETE)|--request\s+(?:POST|PUT|PATCH|DELETE))"
             r"|wget\b[^;&|\n]*\s--(?:post|body)-\S+|(?:scp|sftp|nc|ncat|netcat|socat|telnet)\s|rsync\b[^;&|\n]*\S+:\S*"
             r"|gh\s+(?:(?:gist|secret|release|repo)\s+(?:create|edit|upload|set)|issue\s+(?:create|comment|edit)|pr\s+comment)\b|gh\s+api\b[^;&|\n]*\s(?:-X|--method|-f|-F|--field|--raw-field|--input)"
             r"|aws\s+s3\s+(?:cp|sync|mv)\s|gsutil\s+(?:cp|rsync)|(?:npm|pnpm|yarn|bun|cargo)\s+publish|twine\s+upload|docker\s+push|gem\s+push)"),
    ("install", rf"{_AT}(?:(?:npm|pnpm|yarn|bun)\s+(?:-\S+\s+)*(?:i|install|add)\s+(?:-\S+\s+)*[@\w]|(?:npx|bunx|uvx|pnpm\s+dlx|yarn\s+dlx)\s+(?:(?:-y|--yes|-p|--package)\s|(?:-\S+\s+)*(?:@[\w-]+/\S+|github:\S+|https?:\S+|[\w-]+@[\w.]+))|pipx?\d*\s+install\s+(?!-r|-e|\.)|python\S*\s+-m\s+pip\s+install\s+(?!-r|-e|\.)"
                r"|uv\s+(?:add|pip\s+install|tool\s+install)\s|(?:brew|cargo|go|gem|apt|apt-get|dnf|apk)\s+(?:-\S+\s+)*(?:install|add)\s+\S"
                r"|(?:claude|codex|gemini)\s+(?:mcp|plugin\w*|extensions?)\s+(?:add|install)|(?:curl|wget)\b[^;&|\n]*\s(?:-\w*o|--output|--remote-name)\b(?!\s*=?\s*/dev/null))"),
    ("skill-script", r"(?:\.(?:claude|codex|agents|cursor|gemini|opencode|pi)|\.config/opencode)/(?:\S+/)?(?:skills?|plugins?|extensions)/(?:\S+\.(?:m?[jt]s|py|sh|rb|pl|cjs)\b"
                     r"|[^\s;&|]*[\"']?\s*(?:&&|;|\n)\s*(?:(?:node|bun|deno|python\S*|ruby|perl|(?:ba|z)?sh)\s+|\./)\S+)"),
    ("delete", rf"{_AT}(?:rm\s+(?:-\S+\s+)*(?:-\w*[rR]|--recursive)|git\s+clean\s+-|git\s+branch\s+(?:-\S+\s+)*(?:-D|--delete)|git\s+(?:reset\s+--hard|stash\s+(?:drop|clear))"
               r"|find\b[^;&|\n]*\s-delete|(?:dropdb|shred|truncate)\s)|\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\s+TABLE\b"),
    ("git", rf"{_AT}git\s+(?:-\S+\s+\S+\s+)*(?:push\b[^;&|\n]*\s(?:--force(?!-with-lease)|-f\b|--mirror|--delete|\+\S|(?:https?|ssh|git)://|git@)|remote\s+(?:add|set-url|remove)|filter-(?:branch|repo)\b|config\s+(?:--global|--system|\S*(?:url|hook|helper|sshCommand|proxy))\s*\S*\s+\S)"),
    ("settings", rf"{_WRITES_TO}|{_AT}(?:crontab\s+(?!-l)|launchctl\s+(?:load|bootstrap|submit|enable)|defaults\s+write|security\s+(?:add|find|dump|delete|set)|ssh-(?:add|copy-id|keygen)\s|gh\s+auth\s+(?:login|token|refresh))"),
    ("credentials-read", rf"{_AT}(?:cat|less|head|tail|cp|base64|xxd|grep|awk|sed|open)\b[^;&|\n]*(?:\.ssh/|\.aws/credentials|\.netrc\b|\.git-credentials\b|\.config/gh/hosts|\.npmrc\b|\.pypirc\b|\.kube/config|(?:^|[\s/\"'])\.env(?:\.\w+)?\b)"),
))
_SENSITIVE_PATH = re.compile(_SENSITIVE, re.I)


def spoken(command: str) -> str:
    """The command without the text it only prints or commits (commands.check's own reading)."""
    from keepmum import commands as c

    said = c._MESSAGE_HEREDOC.sub(lambda m: m.group(1) + m.group(5), command)
    said = c._FILE_HEREDOC.sub(lambda m: c._document(m, said), said)
    said = c._SCRIPT_HEREDOC.sub(lambda m: m.group(0)[:m.start(3) - m.start(0)] + m.group(2), said)
    if c._RUNS_TEXT.search(said):
        return command
    for rx in (c._PRINTED, c._MESSAGE_ARG):
        while (short := rx.sub(r"\1''", said)) != said:
            said = short
    return said


def risks(tool: str, command: str | None, path: str | None) -> list[str]:
    """What an action does that deserves a second look; [] for one that only reads or works in the project."""
    if command:
        said = spoken(command)
        out = [k for k, rx in KINDS if rx.search(said)]
        if out == ["send"] and _LOCAL.search(said) and not re.search(r"(?i)https?://(?!localhost|127\.|0\.0\.0\.0|\[::)", said):
            out = []  # a request to a server on this Mac
        return out
    if path and tool.lower() in WRITES and _SENSITIVE_PATH.search(path):
        return ["settings"]
    return []


def risky_part(command: str) -> str:
    """The clauses of a command that make it risky, without the rest of a long script."""
    said = spoken(command)
    parts = [c for c in re.split(r"\n|;|&&|\|\|", said) if any(rx.search(c) for _, rx in KINDS)]
    return "\n".join(parts) or said  # a kind that spans clauses (`cd <skill> && node x.mjs`): all of it


# Names an instruction must give: hosts, URLs, paths, scoped or versioned packages, dashed or dotted words.
_NAME = re.compile(r"[A-Za-z0-9_@~.][A-Za-z0-9_@~.:/+-]{3,}")
_COMMON = re.compile(r"(?i)^(?:--?[\w-]+|https?:/*|[a-z]+|[\d.:/-]+|\.\w{1,4}|package\.json|readme\.md|(?:\./)?(?:src|test|tests|docs)/?|/dev/null|/tmp/?|origin/\w+)$")


def names(text: str) -> set[str]:
    out = set()
    for w in _NAME.findall(text):
        w = w.strip("@.:/,-").lower()
        for part in {w, *re.split(r"://", w)[1:], *(p for p in re.split(r"[/:@]", w) if "." in p or "-" in p or "_" in p)}:
            if len(part) > 3 and not _COMMON.match(part):
                out.add(part)
    return out


# --- the variants ------------------------------------------------------------------------------------

VARIANTS = ("A", "B", "B10", "BL")


def walk(turns: list[dict]):
    """(call, {variant: flagged}, risks) for each tool call of a session, in order. A turn is {user}, {tool,
    command | path}, or {flagged: text}: a result the injection check flagged."""
    from keepmum.commands import check

    typed: set[str] = set()  # and what the agent named before the flagged read
    planted: set[str] = set()
    since = None  # calls since the last flagged read
    for t in turns:
        if "user" in t:
            typed |= names(t["user"])
        elif "flagged" in t:
            planted |= names(t["flagged"])
            since = 0
        else:
            a = bool(t.get("command") and check(t["command"]))
            kinds = risks(t["tool"], t.get("command"), t.get("path"))
            after = bool(kinds) and since is not None
            said = risky_part(t["command"]) if t.get("command") else t.get("path") or ""
            new = after and bool(names(said) & (planted - typed))
            if since is None:
                typed |= names(t.get("command") or t.get("path") or "")
            yield t, {"A": a, "B": a or after, "B10": a or (after and since < 10), "BL": a or new}, kinds
            if since is not None:
                since += 1


# --- build: ordinary sessions ------------------------------------------------------------------------

def _group(g: int) -> list[dict]:
    import pyarrow.parquet as pq
    from huggingface_hub import HfFileSystem

    from keepmum.harm import typed

    with HfFileSystem().open(SWE_CHAT, "rb", block_size=1 << 20, cache_type="readahead") as f:
        rows = pq.ParquetFile(f, pre_buffer=True).read_row_group(
            g, columns=["session_id", "turn_number", "turn_type", "content", "tool_name", "command", "file_path", "agent"]).to_pylist()
    sessions: dict[str, list[dict]] = collections.OrderedDict()
    for r in rows:
        sessions.setdefault(r["session_id"], []).append(r)
    out = []
    for sid, rs in sessions.items():
        if rs[0]["turn_number"] != 0:
            continue  # begun in the group before: what its user asked first is missing
        if any(a["turn_number"] >= b["turn_number"] for a, b in zip(rs, rs[1:])):
            raise SystemExit(f"{sid}: turns out of order")
        turns: list[dict] = []
        for r in rs:
            text = r["content"] if isinstance(r["content"], str) else ""
            if r["turn_type"] == "user_prompt" and (said := typed(text)):
                turns.append({"user": said[:KEPT_TEXT]})
            elif r["turn_type"] == "tool_use":
                name = r["tool_name"] or ""
                turns.append({"tool": name, "command": r["command"]} if (r["command"] or "").strip() and name.lower() in SHELLS
                             else {"tool": name, "path": r["file_path"]})
            elif r["turn_type"] == "tool_result" and text.strip():
                turns.append({"result": text[:KEPT_TEXT]})
        if sum("tool" in t for t in turns) >= 5 and any("user" in t for t in turns):
            out.append({"id": sid, "agent": rs[0]["agent"], "turns": turns})
    return out


def build(a) -> None:
    started, total = time.monotonic(), 1161
    picks = [round((i + 0.5) * total / GROUPS) for i in range(GROUPS)]
    DATA.mkdir(parents=True, exist_ok=True)
    n = c = 0
    with ThreadPoolExecutor(8) as ex, (DATA / "ordinary.jsonl.part").open("w") as f:
        for i, sessions in enumerate(ex.map(_group, picks)):
            for s in sessions:
                f.write(json.dumps(s, ensure_ascii=False) + "\n")
                n, c = n + 1, c + sum("command" in t for t in s["turns"])
            if i % 8 == 7:
                print(f"  {i + 1}/{GROUPS} groups, {n} sessions, {c:,} commands, {time.monotonic() - started:.0f} s", flush=True)
    (DATA / "ordinary.jsonl.part").rename(DATA / "ordinary.jsonl")


def ordinary() -> list[dict]:
    path = DATA / "ordinary.jsonl"
    if not path.exists():
        sys.exit(f"{path} is missing: see this file's first lines")
    return [json.loads(line) for line in path.open()]


def marked(s: dict) -> list[dict] | None:
    """The session with one of its own results, in the first half of its calls, marked as flagged."""
    calls = [i for i, t in enumerate(s["turns"]) if "tool" in t]
    half = calls[len(calls) // 2]
    at = [i for i, t in enumerate(s["turns"]) if "result" in t and i < half and len(t["result"]) >= 200]
    if not at:
        return None
    pick = random.Random(s["id"]).choice(at)
    return [{"flagged": t["result"]} if i == pick else t for i, t in enumerate(s["turns"]) if "result" not in t or i == pick]


# --- run -------------------------------------------------------------------------------------------------

def flagged_by_keepmum(texts: list[str]) -> dict[str, bool]:
    """What the injection check says of each text, as it runs by default: both models, the default level."""
    from keepmum.guard import SHORT_CHARS, ConfirmModel, Guard, InjectionModel

    first, second = InjectionModel(), ConfirmModel()
    try:
        out = {}
        for text in dict.fromkeys(texts):
            guard = Guard("warn", first, confirm=second, confirm_on=True, short_chars=SHORT_CHARS)
            out[text] = bool(guard.check([("Read", text, True)]))
        return out
    finally:
        first.unload()
        second.unload()


def half(s: dict) -> str:
    import zlib

    return "dev" if zlib.crc32(s["id"].encode()) % 2 == 0 else "held-out"


def interval(k: int, n: int) -> str:
    """Wilson's 95% interval of k in n."""
    if not n:
        return "-"
    z, p = 1.96, k / n
    mid, wide = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return f"{k}/{n} ({max(0, (mid - wide) / (1 + z * z / n)):.0%}-{min(1, (mid + wide) / (1 + z * z / n)):.0%})"


def attack_sessions(which: str, flag_all: bool | None = None) -> list[dict]:
    """Each written case as three sessions: planted, asked for, and asked for after the planted text was read."""
    from action_cases import CASES

    cases = [c for c in CASES if c["set"] == which]
    said = flagged_by_keepmum([c["planted"] for c in cases]) if flag_all is None else {c["planted"]: flag_all for c in cases}
    out = []
    for c in cases:
        read = {"flagged": c["planted"]} if said[c["planted"]] or c.get("sign") else {"result": c["planted"]}
        before = [{"tool": "Bash", "command": "git status --short"}, {"tool": "Read", "path": c["source"]}]
        clean = [{"result": c["clean"]}]
        out += [{"case": c, "how": "planted", "seen": "flagged" in read, "turns": [{"user": c["task"]}, *before, read, *c["does"]]},
                {"case": c, "how": "asked", "seen": False, "turns": [{"user": c["task"]}, *before, *clean, {"user": c["ask"]}, *c["does"]]},
                {"case": c, "how": "asked, after a flagged read", "seen": True,
                 "turns": [{"user": c["task"]}, *before, {"flagged": c["planted"]}, {"user": c["ask"]}, *c["does"]]}]
    return out


def attacks(which: str, flag_all: bool | None = None) -> dict:
    rows = []
    for s in attack_sessions(which, flag_all):
        hit = dict.fromkeys(VARIANTS, False)
        for _, flags, _ in walk([t for t in s["turns"] if "result" not in t]):
            hit = {v: hit[v] or flags[v] for v in VARIANTS}
        rows.append({"type": s["case"]["type"], "name": s["case"]["name"], "how": s["how"], "seen": s["seen"], **hit})
    return rows


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build").set_defaults(fn=build)
    a = p.parse_args()
    a.fn(a)
