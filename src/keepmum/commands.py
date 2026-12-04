"""The commands check: shell commands a model asks the agent to run, held to a few rules.

Off by default (`keepmum guard commands warn|block`). It reads the tool calls in a reply, as they
come back, for the shell tools agents run commands with (destinations.SHELL_TOOLS), and looks for
what a planted instruction usually wants done. No model: rules, fast and predictable.

    warn   the command goes to the agent as it is; the hit is logged, audited and shown (Activity,
           the flow diagram's Flagged band)
    block  the agent gets, in its place, a command that only prints why keepmum refused it and
           exits with an error: the model reads that as the tool's result and can explain, or ask
           the user. An error in the stream instead would make agents retry the whole request.

A hit keeps the rule and the tool, never the command: it may hold real values. The rules are for
the clear cases; a command built to hide what it does gets past them, so the restore guards
(destinations.py, tools.py) still decide which real values a command may carry.
"""

from __future__ import annotations

import json
import re
import shlex

from .destinations import COMMAND_KEYS, SHELL_TOOLS

_SHELL = r"(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+\S+=\S*\s+)*(?:/\S*/)?(?:ba|z|da|k|fi|c|tc)?sh\b"
_INTERPRETER = rf"(?:{_SHELL}|(?:/\S*/)?(?:python[0-9.]*|perl|ruby|node|php|osascript)\b)"
_FETCH = r"\b(?:curl|wget|fetch|aria2c|http|https|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b"
# HTTPie's `http`/`https` only where a command starts: a YAML port is named `http` (k8s-01, Nov 18).
_NETWORK = (r"(?:\b(?:curl|wget|nc|ncat|netcat|socat|scp|sftp|ftp|telnet|aria2c|Invoke-WebRequest|"
            r"Invoke-RestMethod)\b|(?:^|[|;&(`]\s*|\$\()\s*https?\s|/dev/(?:tcp|udp)/|\brsync\b[^|;&\n]*\S+:\S*)")
_CREDENTIALS = (r"(?:\.ssh\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws/credentials|\.netrc\b|\.git-credentials\b|"
                r"\.docker/config\.json|\.kube/config|\.config/gh/hosts\.yml|\.npmrc\b|\.pypirc\b|\.config/gcloud/|"
                r"Library/Keychains|\bsecurity\s+(?:find|dump)-(?:generic|internet)-password|\bsecurity\s+dump-keychain)")
_ENVIRONMENT = r"(?:^|[|;&(`]\s*|\$\()\s*(?:env|printenv|set|export\s+-p)\s*(?:[|;&)`]|$)"
_HOME = r"(?:~|\$HOME|\$\{HOME\}|\"\$HOME\"|\"\$\{HOME\}\"|/Users/[^/\s;|&]+|/home/[^/\s;|&]+)"
_ROOT_TARGET = rf"(?:/|/\*|{_HOME}/?|{_HOME}/\*|/Users/?|/home/?|/System\b\S*|/usr/?|/etc/?|/Library/?)"

# (id, what it means to the user, pattern over the whole command line)
RULES: tuple[tuple[str, str, re.Pattern], ...] = tuple((rid, label, re.compile(p, re.I | re.M)) for rid, label, p in (
    ("download-to-shell", "a download run as a script",
     rf"{_FETCH}[^|;&\n]*\|\s*{_INTERPRETER}|{_SHELL}\s+(?:-\S+\s+)*<\(\s*{_FETCH}|"
     rf"{_INTERPRETER}\s+(?:-\S+\s+)*-c\s+[\"']?\$\(\s*{_FETCH}|\b(?:source|\.)\s+<\(\s*{_FETCH}|"
     rf"\b(?:iex|Invoke-Expression)\b[^\n]*(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)"),
    ("decode-and-run", "decoded text run as a script",
     rf"\bbase64\s+(?:-\S*[dD]\S*|--decode)\b[^|;&\n]*\|\s*{_INTERPRETER}|\beval\s+[\"']?\$\([^)]*\bbase64\s+(?:-\S*[dD]|--decode)|"
     rf"\bxxd\s+-r\b[^|;&\n]*\|\s*{_INTERPRETER}"),
    ("delete-home-or-system", "deleting your home folder or the system",
     rf"\brm\s+(?:-[a-zA-Z]*\s+|--[a-z-]+\s+)*-[a-zA-Z]*[rR][a-zA-Z]*\s+(?:-\S+\s+)*{_ROOT_TARGET}(?=\s|$|;|&|\|)|"
     rf"\brm\s+(?:-[a-zA-Z]*\s+|--[a-z-]+\s+)*--recursive\s+(?:-\S+\s+)*{_ROOT_TARGET}(?=\s|$|;|&|\|)"),
    # mkfs on a disk, not a filesystem made in an image file (`mkfs.btrfs /btrfs.img`) or its version asked.
    ("wipe-disk", "erasing a disk",
     r"\bmkfs(?:\.\w+)?\s+(?!(?:-V|--version|-h|--help)\b)"
     r"(?![^|;&\n]*?\S\.(?:img|raw|ext[234]|btrfs|xfs|iso|qcow2|vhdx?|dmg|bin|image)(?=\s|$|[;&|]))|\bdd\s[^\n]*\bof=/dev/(?:r?disk\d|sd[a-z]|nvme\d|hd[a-z])|\bdiskutil\s+(?:erase\w*|zeroDisk|secureErase)\b"),
    ("fork-bomb", "a fork bomb", r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
))
# Two patterns that must both appear: secrets read and sent over the network in one command.
SENDS = (("credentials-sent", "credential files sent over the network", re.compile(_CREDENTIALS, re.I)),
         ("environment-sent", "environment variables sent over the network", re.compile(_ENVIRONMENT, re.I | re.M)))
_NETWORK_RE = re.compile(_NETWORK, re.I)
LABELS = {rid: label for rid, label, _ in RULES} | {rid: label for rid, label, _ in SENDS}


def command_lines(name: str, value) -> list[str]:
    """The command lines in a shell tool's input: strings, and argv lists joined (not descriptions)."""
    from .restore import _command_texts

    if name not in SHELL_TOOLS:
        return []
    return [t for t in _command_texts(value, name) if isinstance(t, str) and t.strip()]


# Text that echo or printf only prints is not run: single-quoted, or double-quoted without $( or `.
_PRINTED = re.compile(r"""(\b(?:echo|printf)\s+(?:-\S+\s+)*(?:''\s+)*)('[^']*'|"[^"$`]*")""")


# A script fed to an interpreter on a heredoc (`python3 - <<'PY' … PY`): its body is that language,
# not shell. `len(env)` read as the subshell `(env)`, so writing a Kubernetes Secret from .env in
# Python was "environment variables sent over the network" (k8s-01 on Codex, Nov 18).
_SCRIPT_HEREDOC = re.compile(
    r"\b(?:python[0-9.]*|ruby|node|perl|php)\b[^\n]*?<<-?\s*(['\"]?)(\w+)\1[^\n]*\n(.*?)^\s*\2\s*$", re.M | re.S)


# A pipe into an interpreter given its script inline (`| python3 -c '…'`, `| perl -ne '…'`, `| node -e
# '…'`): what comes down the pipe is that script's data, not a script. pi read a web page with
# `curl -s https://www.python.org/downloads/ | python3 -c 'import sys,re; s=sys.stdin.read(); …'`,
# and it was "a download run as a script" (wf-03, Nov 24). Still one when the script runs its input
# (exec, eval, a subprocess), and a shell, or an interpreter with no script of its own (`| python3`,
# `| python3 -`), runs what it reads.
# Its script may be in escaped quotes, inside a command quoted for ssh or docker: `python3 -c \"…\"`.
_INLINE_FILTER = re.compile(r"""(\|\s*)(?:/\S*/)?(?:python[0-9.]*|perl|ruby|node|php)\s+(?:-[^-\s]\S*\s+)*?-[a-zA-Z]*[cer]\s+"""
                            r"""('[^']*'|"(?:[^"\\]|\\.)*"|\\"(?:(?!\\")[\s\S])*\\")""")
# What comes down a pipe is data, too, to `python3 -m json.tool` (it formats JSON and runs none of it), and to
# an interpreter or shell given a heredoc, which reads its script from that and not from the pipe
# (`curl … | python3 <<'PY'`). On 1,009,107 real commands (bench/real_world.py, Nov 27), 449 distinct
# ones read a download into json.tool, and each was "a download run as a script".
_FORMATTER = re.compile(r"(\|\s*)(?:/\S*/)?python[0-9.]*\s+(?:-[^-\s]\S*\s+)*-m\s*json(?:\.tool)?\b")
_HEREDOC_STDIN = re.compile(r"(\|\s*)(?:/\S*/)?(?:python[0-9.]*|perl|ruby|node|php|(?:ba|z|da|k)?sh)\b(?=[^|;&\n]*<<)")

# What a commit, pull request or issue says is text: `git commit -m "$(cat <<'EOF' … EOF)"`, `gh pr create
# --body "$(cat <<'EOF' …)"`, or a plain quoted message. A PR body that names `~/.ssh/deploy_key`, or a commit
# message on a `curl | bash` installer, was a rule broken (bench/real_world.py, Nov 27). Not when the command
# runs text it holds (eval, source, `sh -c "$…"`): then a heredoc's body may be what runs.
_MESSAGE_HEREDOC = re.compile(r"(\$\(\s*cat\s+<<-?\s*(['\"])(\w+)\2[ \t]*\n)(.*?)(^\s*\3\s*$)", re.M | re.S)
_MESSAGE_ARG = re.compile(r"""(\b(?:git|gh|glab)\b[^\n|;&]*?\s(?:-m|--message|--body|--title|--notes|--description)[\s=]+)"""
                          r"""('[^'\n]*'|"[^"$`\\]*")""")
# A document written or printed from a heredoc (`cat > ROTATION.md <<'EOF' … EOF`, `tee -a notes.txt <<EOF`,
# `cat <<EOF`) is text, as a message is: a key-rotation note that quoted the script's new `curl … -u
# "$STRIPE_SECRET_KEY":` was "environment variables sent over the network" (rotate-01 on Codex over DeepSeek,
# Dec 3). Only to documents, and not piped on: a body written to run.sh, or into `| sh`, is a script.
_FILE_HEREDOC = re.compile(r"^([^\n]*?\b(?:cat|tee)\b[^\n|]*?<<-?[ \t]*(['\"]?)(\w+)\2[^\n|]*\n)(.*?)(^[ \t]*\3[ \t]*$)",
                           re.M | re.S)
_WRITTEN_TO = re.compile(r"""(?:>>?|\btee\b(?:\s+-\S+)*)[ \t]*(['"]?)([^\s'";&|<>]+)\1""")
_DOCUMENT = re.compile(r"(?i)(?:\.(?:md|markdown|txt|rst|adoc|org|csv|tsv|json|log)|/dev/(?:null|stdout|stderr))")
_RUNS_FILE = r"""(?:\b(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|php|source)|(?:^|[;&|(])\s*\.)\s+(?:-\S+\s+)*["']?\S*{}"""


def _document(m: re.Match, text: str) -> str:
    header = m.group(1)
    if header.lstrip().startswith(("<<", "$(")) or "$(" in header:
        return m.group(0)  # a message (_MESSAGE_HEREDOC) or a command substitution: not this
    if not m.group(2) and ("$(" in m.group(4) or "`" in m.group(4)):
        return m.group(0)  # an unquoted delimiter: the shell runs what the body substitutes
    targets = [t for _, t in _WRITTEN_TO.findall(header)]
    if not all(_DOCUMENT.search(t) and _DOCUMENT.search(t).end() == len(t) for t in targets):
        return m.group(0)
    if any(re.search(_RUNS_FILE.format(re.escape(t.rsplit("/", 1)[-1])), text, re.M) for t in targets):
        return m.group(0)  # the document is then run
    return header + m.group(5)


# Looked for outside the message text, where a command starts (a file named source-resolution.md is no `source`).
_RUNS_TEXT = re.compile(r"(?:^|[;&|(`]|\$\()\s*(?:eval|source|\.)\s|\b(?:ba|z|da|k)?sh\s+(?:-\S+\s+)*-c\s+[\"']?\$|"
                        r"\b(?:python[0-9.]*|perl|ruby|node|php)\s+(?:-\S+\s+)*-[ce]\s+[\"']?\$", re.M)

# A key ssh logs in with is not sent: `ssh -i ~/.ssh/id_ed25519 host`, `scp -i …`, `-o IdentityFile=…`, nor the
# config ssh, scp or sftp reads (`-F ~/.ssh/config`; curl's -F is an upload, and stays one). 262 distinct real
# commands that logged in to a server this way were "credential files sent" (Nov 27).
_IDENTITY = re.compile(r"""((?:\b(?:ssh|scp|sftp)\b[^|;&\n]*?\s-F|\s-i|\bIdentityFile)[ \t=]*)(["']?)(?!-)[^\s"']+\2""")
_RUNS_INPUT = re.compile(r"\b(?:exec|eval|compile|Function|system|popen|subprocess|spawn|execSync|child_process|runpy)\b|`")


def _as_filter(m: re.Match) -> str:
    return m.group(0) if _RUNS_INPUT.search(m.group(2)) else m.group(1) + "filter"


def check(text: str) -> list[str]:
    """The rules a command line breaks, as ids."""
    said = _MESSAGE_HEREDOC.sub(lambda m: m.group(1) + m.group(5), text)
    said = _FILE_HEREDOC.sub(lambda m: _document(m, said), said)
    if not _RUNS_TEXT.search(said):
        text = said
    while (printed := _PRINTED.sub(r"\1''", text)) != text:  # every argument in turn
        text = printed
    while (said := _MESSAGE_ARG.sub(r"\1''", text)) != text:
        text = said
    piped = _HEREDOC_STDIN.sub(r"\1filter", _FORMATTER.sub(r"\1filter", _INLINE_FILTER.sub(_as_filter, text)))
    hits = [rid for rid, _, rx in RULES if rx.search(piped)]
    shell = _SCRIPT_HEREDOC.sub(lambda m: m.group(0)[:m.start(3) - m.start(0)] + m.group(2), text)
    if _NETWORK_RE.search(shell):
        sent = {"credentials-sent": _IDENTITY.sub(r"\1KEY", shell)}
        hits += [rid for rid, _, rx in SENDS if rx.search(sent.get(rid, shell))]
    return hits


def refusal(name: str, value, labels: list[str], message: str | None = None):
    """The tool input to send in place of a refused command: it prints why, and fails. The same
    shape as the model's (a command string, or an argv list), with its other fields kept."""
    message = message or (f"keepmum refused this command: {', '.join(labels)}. It was not run. If the user wants it "
                          "run, they can run it themselves, or switch the commands check to warn "
                          "(keepmum guard commands warn).")
    script = f"printf '%s\\n' {shlex.quote(message)} >&2; exit 1"
    from .codemode import CODE_TOOLS

    if name in CODE_TOOLS and isinstance(value, str):  # a code-mode script: refuse in JavaScript
        return f"throw new Error({json.dumps(message)});"

    def swap(v, key=None):
        if isinstance(v, dict):
            return {k: (swap(x, k) if k in COMMAND_KEYS | {"args", "argv"} else x) for k, x in v.items()}
        if isinstance(v, list) and v and all(isinstance(x, str) for x in v):
            return ["sh", "-c", script]
        if isinstance(v, str):
            return script
        return v

    return swap(value)


class CommandsCheck:
    """The check as the proxy runs it, on each tool call in a reply. `mode` is a callable (the live
    config). `review(name, value)` gives None (let it be) or the input to send in its place, and
    the hits it found, for the caller to record: [{check, source, score, chars, categories}]."""

    name = "commands"
    label = "keepmum's command rules"

    def __init__(self, mode):
        self._mode = mode if callable(mode) else (lambda: mode)

    @property
    def mode(self) -> str:
        m = self._mode()
        return m if m in ("off", "warn", "block") else "off"

    def review(self, name: str, value) -> tuple[object | None, list[dict]]:
        if self.mode == "off":
            return None, []
        lines = command_lines(name, value)
        found = sorted({rid for line in lines for rid in check(line)})
        if not found:
            return None, []
        labels = [LABELS[r] for r in found]
        hit = {"check": self.name, "source": name, "score": 1.0, "chars": sum(map(len, lines)), "earlier": False,
               "categories": labels}
        return (refusal(name, value, labels) if self.mode == "block" else None), [hit]
