"""The audit log: a tamper-evident record of what keepmum did and of every change to its protection.

~/.config/keepmum/audit.jsonl (0600), one JSON entry per line, shared by every keepmum process
on this Mac. Each entry carries `seq` (one more than the entry before), `prev` (the hash of the
entry before) and `hash`: SHA-256 of the entry's canonical JSON without `hash`. Editing,
inserting, reordering or deleting an entry breaks the chain from there on, and
`keepmum audit verify` says where.

What is recorded, and what never is:

- request: who sent it (client), where it went (provider, path), what keepmum did (outcome,
  status), counts by type, which detectors found what in new text, and which tools got real
  values back or kept placeholders, and how many placeholders stayed inside web addresses in the
  reply. Never a value, a preview, a placeholder or a header.
- config: every change to a protection setting, with whether it weakens protection, and who
  made it (the keepmum command, the app, or an edit of the file). Allowlist entries and your
  own patterns are recorded as keyed fingerprints, since they may be values themselves.
- protect, exclude, include: an agent or a project taken out of keepmum's path, or put back.
- start, stop: a keepmum proxy began or ended, so gaps in coverage show.
- extension_removed, extensions_kept: a plugin, hook or MCP server taken out of a coding agent's
  settings, or new ones marked as yours (extensions.py). Names and files, never settings.
- pruned: entries older than `[audit] keep_days` were removed, or the oldest, to keep the file
  under MAX_BYTES (a request is about 380 bytes: 100 million in the retention window were 38 GB);
  the chain continues from them. The service checks every PRUNE_EVERY entries, not only at start.

What the chain cannot do on its own: someone who can write the file can also rewrite it from
some point on, recomputing every hash, or cut off its end. Both are caught only by comparing
with a hash kept elsewhere: `keepmum audit head` prints the latest one, `audit verify --anchor`
checks the log still contains it, and the app keeps one. A keyed signature would not help: the
key would sit in a file readable by the same user (the Keychain cannot be shared by keepmum's
processes without a prompt).
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import shutil
import threading
import time
from pathlib import Path

GENESIS = "0" * 64
KEEP_DAYS = 90
MAX_BYTES = 1 << 30  # the file, at most: the oldest entries go first, down to PRUNE_TO of it
PRUNE_TO = 0.8
PRUNE_EVERY = 10_000  # entries appended between checks for what is old or over MAX_BYTES


def audit_dir() -> Path:
    return Path.home() / ".config" / "keepmum"


def audit_file() -> Path:
    return audit_dir() / "audit.jsonl"


def _canonical(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "surrogatepass")


def entry_hash(entry: dict) -> str:
    """The hash of an entry: SHA-256 of its canonical JSON, without its own `hash`."""
    return hashlib.sha256(_canonical({k: v for k, v in entry.items() if k != "hash"})).hexdigest()


def caller(command: str) -> str:
    """Who made a change: the keepmum command (never its arguments, which may be values), and the
    app when it ran the command for you."""
    via = os.environ.get("KEEPMUM_CALLER", "").strip()
    return f"{command} (from {via})" if via else command


class AuditLog:
    """Appends to the audit log. Never raises: auditing must not stop a request, so a failure to
    write is logged and the request goes on (the gap then shows in `audit verify` as missing seq
    numbers or a missing stop)."""

    def __init__(self, path: Path | None = None, keep_days: int = KEEP_DAYS):
        self.path = path or audit_file()
        self.keep_days = keep_days
        self.max_bytes = MAX_BYTES
        self._lock = threading.Lock()
        # What this process last wrote: the file's identity and size after it, its last entry, and
        # the head's config and identity. While the files are as it left them, the next entry needs
        # neither read; another process appending changes them, and they are read again.
        self._seen: tuple | None = None
        self._appends = 0

    @property
    def head_path(self) -> Path:
        return self.path.with_name(self.path.stem + ".head.json")

    @property
    def lock_path(self) -> Path:
        return self.path.with_name(self.path.stem + ".lock")

    # --- Writing --------------------------------------------------------------------

    def append(self, event: str, **fields) -> dict | None:
        try:
            with self._locked():
                entry = self._append(event, fields)
        except OSError as e:
            import logging

            logging.getLogger("keepmum").error("audit log not written (%s): %s", type(e).__name__, e)
            return None
        self._appends += 1
        if self._appends % PRUNE_EVERY == 0:
            self.prune()
        return entry

    @staticmethod
    def _identity(path: Path) -> tuple | None:
        try:
            st = os.stat(path)
        except OSError:
            return None
        return st.st_ino, st.st_size, st.st_mtime_ns

    def _append(self, event: str, fields: dict, state: dict | None = None, after: dict | None = None) -> dict:
        seen = self._seen if self._seen is not None and self._seen[0] == self._identity(self.path) else None
        last = after if after is not None else seen[1] if seen else self._last()
        entry = {"seq": (last["seq"] + 1) if last else 1, "ts": round(time.time(), 3), "event": event,
                 **{k: v for k, v in fields.items() if v is not None}, "prev": last["hash"] if last else GENESIS}
        entry["hash"] = entry_hash(entry)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "ab") as f:
            if f.tell() and not seen and not self._ends_with_newline():
                f.write(b"\n")  # a torn last line (a crash mid-write) stays where it is, on its own line
            f.write(_canonical(entry) + b"\n")
        if state is not None:
            config = state
        elif seen and seen[3] == self._identity(self.head_path):
            config = seen[2]
        else:
            config = self._head().get("config")
        self._write_head({"seq": entry["seq"], "hash": entry["hash"], "ts": entry["ts"], "config": config})
        self._seen = (self._identity(self.path), entry, config, self._identity(self.head_path))
        return entry

    def note_config(self, cfg, by: str) -> dict | None:
        """Record what changed in the protection settings since the last recorded state. Every
        keepmum process calls this when it sees the file change; only the first records it."""
        try:
            with self._locked():
                return self._note_config_unlocked(cfg, by)
        except OSError:
            return None

    def _note_config_unlocked(self, cfg, by: str) -> dict | None:
        state = config_state(cfg)
        old = self._head().get("config")
        if old == state:
            return None
        # The first record compares with keepmum's defaults: what was turned down before
        # the log began still shows.
        changes = config_changes(old if old is not None else config_state(_defaults()), state)
        if old is None:
            return self._append("config", {"by": by, "baseline": True, "state": state, "changes": changes,
                                           "weakens": any(c["weakens"] for c in changes)}, state)
        return self._append("config", {"by": by, "changes": changes,
                                       "weakens": any(c["weakens"] for c in changes)}, state)

    def prune(self, now: float | None = None) -> int:
        """Drop entries older than keep_days, and the oldest while the file is over max_bytes (down
        to PRUNE_TO of it), then record how many and the hash they ended with, so the chain still
        checks from the first kept entry. Reads line by line: the file is never all in memory.
        Returns how many were dropped."""
        cutoff = (now or time.time()) - self.keep_days * 86400
        try:
            with self._locked():
                try:
                    size = self.path.stat().st_size
                except FileNotFoundError:
                    return 0
                target = int(self.max_bytes * PRUNE_TO) if size > self.max_bytes else None
                drop = offset = 0
                last, reason = None, "age"
                with open(self.path, "rb") as f:
                    for line in f:
                        try:
                            entry = json.loads(line)
                            old = entry["ts"] < cutoff
                        except (ValueError, KeyError, TypeError):
                            break  # never prune past something unreadable: verify must still see it
                        big = target is not None and size - offset > target
                        if not (old or big):
                            break
                        if not old:
                            reason = "size"
                        drop, offset, last = drop + 1, offset + len(line), entry
                if not drop:
                    return 0
                tmp = self.path.with_suffix(".tmp")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with open(self.path, "rb") as src, os.fdopen(fd, "wb") as dst:
                    src.seek(offset)
                    shutil.copyfileobj(src, dst, 1 << 20)
                rest = offset < size
                tmp.replace(self.path)
                self._seen = None
                facts = {"dropped": drop, "through": {"seq": last["seq"], "hash": last["hash"]}, "keep_days": self.keep_days}
                if reason == "size":
                    facts |= {"reason": "size", "max_bytes": self.max_bytes}
                self._append("pruned", facts, after=None if rest else last)
                return drop
        except OSError:
            return 0

    # --- Plumbing -------------------------------------------------------------------

    def _locked(self):
        log = self

        class _Lock:
            def __enter__(self):
                log._lock.acquire()
                try:
                    log.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    self.fd = os.open(log.lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
                    fcntl.flock(self.fd, fcntl.LOCK_EX)
                except BaseException:
                    log._lock.release()
                    raise

            def __exit__(self, *exc):
                try:
                    fcntl.flock(self.fd, fcntl.LOCK_UN)
                    os.close(self.fd)
                finally:
                    log._lock.release()

        return _Lock()

    def _last(self) -> dict | None:
        """The last whole entry in the file: what the next one chains to."""
        try:
            with open(self.path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 65536))
                tail = f.read()
        except FileNotFoundError:
            return None
        for line in reversed(tail.splitlines()):
            try:
                entry = json.loads(line)
                if isinstance(entry, dict) and "hash" in entry and isinstance(entry.get("seq"), int):
                    return entry
            except ValueError:
                continue
        return None

    def _ends_with_newline(self) -> bool:
        with open(self.path, "rb") as f:
            f.seek(-1, os.SEEK_END)
            return f.read(1) == b"\n"

    def _head(self) -> dict:
        try:
            head = json.loads(self.head_path.read_text())
            return head if isinstance(head, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write_head(self, head: dict) -> None:
        tmp = self.head_path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(head, separators=(",", ":")))  # dumps: json.dump writes with the pure-Python encoder
        tmp.replace(self.head_path)


# --- Protection settings ------------------------------------------------------------


def _fingerprint(kind: str, value: str) -> str:
    """A keyed fingerprint of something that may be a value (an allowlist entry, a pattern): it
    shows that an entry was added or removed, and which, without what it says."""
    from .vault import install_salt

    return hmac.new(install_salt(), f"audit\0{kind}\0{value}".encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:12]


def _defaults():
    from .config import Config

    return Config()


def config_state(cfg) -> dict:
    """The settings that decide what is masked and where it goes, with nothing that is a value."""
    return {
        "observe": cfg.observe, "model": cfg.model, "pii": cfg.pii, "strict": cfg.strict,
        "pass": sorted(cfg.pass_types), "rules_off": sorted(cfg.off_rules),
        "mask_rules": sorted(f"{r['name']} ({r['type']}) #{_fingerprint('pattern', r['pattern'])}" for r in cfg.mask_rules),
        "allow_strings": sorted(_fingerprint("string", s) for s in cfg.allow_strings),
        "allow_patterns": sorted(_fingerprint("pattern", p) for p in cfg.allow_patterns),
        "restore": dict(sorted(cfg.restore.items())), "upstream": cfg.upstream,
        "gateways": sorted(f"{name} = {url}" for name, url in cfg.gateways.items()),
        "destinations": sorted(f"{rule} = {h}" for rule, hosts in cfg.destinations.items() for h in hosts),
        "previews": cfg.log_previews, "context": cfg.log_context, "values": cfg.log_values, "keep_days": cfg.audit_keep_days,
        "log_keep_days": cfg.log_keep_days,
        "guard": cfg.guard_injection, "injection_threshold": cfg.guard_injection_threshold,
        "injection_confirm": cfg.guard_injection_confirm, "harm": cfg.guard_harm,
        "harm_sensitivity": cfg.guard_harm_sensitivity, "harm_model": cfg.guard_harm_model,
        "commands": cfg.guard_commands,
        "local_servers": [f"{x.model or '(no model)'} at {x.url}"
                          + ("" if tuple(x.checks) == ("injection", "harm") else f" for {', '.join(x.checks)}")
                          + ("" if x.api == "auto" else f" ({x.api})") for x in cfg.guard_local_servers],
        "local_skills": [x.path + ("" if tuple(x.places) == ("injection", "handback", "harm")
                                   else f" for {', '.join(x.places)}" if x.places else " (parked)")
                         for x in cfg.guard_local_skills],
        "local_handback": cfg.guard_local_handback,
        "local_handback_harm": cfg.guard_local_handback_harm,
        "local_handback_review": (f"{cfg.guard_local_handback_review}, {cfg.guard_local_handback_review_wait} s, "
                                  f"then {cfg.guard_local_handback_review_timeout}"),
        # The instruction in use: the user's own (as a fingerprint), or "" for keepmum's, so turning
        # one's own off and on is a change too.
        "local_handback_instructions": (_fingerprint("string", cfg.guard_local_handback_instructions)
                                        if cfg.guard_local_handback_instructions and not cfg.guard_local_handback_instructions_off
                                        else ""),
        "local_handback_harm_instructions": (_fingerprint("string", cfg.guard_local_handback_harm_instructions)
                                             if cfg.guard_local_handback_harm_instructions
                                             and not cfg.guard_local_handback_harm_instructions_off else ""),
    }


# For each setting: (name shown, which way weakens protection). For a list, "added" means entries
# added to it weaken (types let through, rules turned off, exceptions); "removed" means entries
# removed from it do (your own mask rules).
_SETTINGS = {
    "observe": ("detect.observe", True), "model": ("detect.model", False), "pii": ("detect.pii", False),
    "strict": ("detect.strict", False),
    "pass": ("detect.pass", "added"), "rules_off": ("rules.off", "added"), "mask_rules": ("rules.mask", "removed"),
    "allow_strings": ("allowlist.strings", "added"), "allow_patterns": ("allowlist.patterns", "added"),
    "upstream": ("server.upstream", "any"), "gateways": ("gateways", "added"), "destinations": ("destinations", "added"), "previews": ("log.previews", None), "context": ("log.context", None),
    # Values on puts every masked secret a click away on this Mac: recorded as a weakening.
    "values": ("log.values", True),
    "log_keep_days": ("log.keep_days", None),
    # A second model that must agree with an injection hit: on, fewer false alarms and a few catches fewer.
    "injection_confirm": ("guard.injection_confirm", True),
}
# Settings newer than some logs: missing from a recorded state is not a change.
_ADDED_LATER = {"strict", "context", "values", "log_keep_days", "gateways", "destinations", "guard", "harm", "harm_model", "commands", "local_servers", "local_skills",
                "injection_threshold", "injection_confirm", "harm_sensitivity", "local_handback", "local_handback_instructions",
                "local_handback_review", "local_handback_harm", "local_handback_harm_instructions"}
# Local is below block: a flagged request is answered (on this Mac) rather than refused.
_GUARD_RANK = {"off": 0, "warn": 1, "local": 2, "block": 3}
# After a local turn (handback.py): how little of a flagged result reaches the cloud. A rewrite keeps
# most of it; stay keeps the conversation on this Mac.
_HANDBACK_RANK = {"rewrite": 0, "answer": 1, "summary": 1, "withhold": 2, "stay": 3}


def config_changes(old: dict, new: dict) -> list[dict]:
    """What changed between two config states, each change marked if it weakens protection."""
    out = []
    for key, (name, weak) in _SETTINGS.items():
        a, b = old.get(key), new.get(key)
        if a == b or (key in _ADDED_LATER and key not in old):
            continue
        if isinstance(b, list):
            added = [x for x in b if x not in (a or [])]
            removed = [x for x in (a or []) if x not in b]
            weakens = bool(added) if weak == "added" else bool(removed) if weak == "removed" else False
            out.append({"setting": name, "added": added, "removed": removed, "weakens": weakens})
        else:
            # observe on weakens; model or pii off weakens; any new upstream is flagged for a look.
            weakens = weak == "any" or (isinstance(weak, bool) and b == weak)
            out.append({"setting": name, "from": a, "to": b, "weakens": weakens})
    for key, name in (("guard", "guard.injection"), ("harm", "guard.harm"), ("commands", "guard.commands")):
        if key in old and old[key] != new.get(key):
            # A check that does less than before: block to warn, or either to off.
            out.append({"setting": name, "from": old[key], "to": new.get(key),
                        "weakens": _GUARD_RANK.get(new.get(key), 0) < _GUARD_RANK.get(old[key], 0)})
    a, b = old.get("local_servers"), new.get("local_servers")
    if "local_servers" in old and a != b:
        # Where local mode sends flagged requests: all on this Mac, so no change weakens. The order
        # is the order tried, so a new order is a change too.
        added, removed = [x for x in b or [] if x not in a], [x for x in a if x not in (b or [])]
        out.append({"setting": "guard.local_servers", "added": added, "removed": removed, "weakens": False}
                   if added or removed else {"setting": "guard.local_servers", "from": a, "to": b, "weakens": False})
    a, b = old.get("local_skills"), new.get("local_skills")
    if "local_skills" in old and a != b:
        # What the local model is told on local turns, beside keepmum's note: the user's own text,
        # and the request still never leaves this Mac, so no change weakens.
        out.append({"setting": "guard.local_skills", "added": [x for x in b or [] if x not in a],
                    "removed": [x for x in a if x not in (b or [])], "weakens": False})
    if "local_handback" in old and old["local_handback"] != new.get("local_handback"):
        out.append({"setting": "guard.local_handback", "from": old["local_handback"], "to": new.get("local_handback"),
                    "weakens": _HANDBACK_RANK.get(new.get("local_handback"), 3) < _HANDBACK_RANK.get(old["local_handback"], 3)})
    if "local_handback_harm" in old and old["local_handback_harm"] != new.get("local_handback_harm"):
        # A harm hit's rewrite reaches the cloud (what was flagged taken out); staying keeps it all here.
        out.append({"setting": "guard.local_handback_harm", "from": old["local_handback_harm"],
                    "to": new.get("local_handback_harm"), "weakens": new.get("local_handback_harm") == "rewrite"})
    a, b = old.get("local_handback_review"), new.get("local_handback_review")
    if "local_handback_review" in old and a != b:
        # Reviewing a hand-back before it goes: less of it (off, or rewrites only after all), or sending
        # on no answer, lets more of the local model's text reach the cloud unseen.
        rank = {"turn": 2, "all": 2, "rewrite": 1, "off": 0}
        mode = lambda s: (s or "off").split(",")[0]
        out.append({"setting": "guard.local_handback_review", "from": a, "to": b,
                    "weakens": rank.get(mode(b), 0) < rank.get(mode(a), 0) or (str(b).endswith("send") and not str(a).endswith("send"))})
    a, b = old.get("local_handback_instructions"), new.get("local_handback_instructions")
    if "local_handback_instructions" in old and a != b:
        # The user's own instruction for what the local model hands back: it may keep more of a
        # flagged result than keepmum's, so a new one is marked for a look. Recorded as a fingerprint.
        out.append({"setting": "guard.local_handback_instructions", "from": a or None, "to": b or None, "weakens": bool(b)})
    a, b = old.get("local_handback_harm_instructions"), new.get("local_handback_harm_instructions")
    if "local_handback_harm_instructions" in old and a != b:
        # The user's own instruction for the harm rewrite: what it sends is checked all the same (removal
        # only, and the harm check passes it), but it is marked for a look like the other.
        out.append({"setting": "guard.local_handback_harm_instructions", "from": a or None, "to": b or None, "weakens": bool(b)})
    if "injection_threshold" in old and old["injection_threshold"] != new.get("injection_threshold"):
        # A higher threshold flags less: fewer false alarms, and fewer injections caught.
        out.append({"setting": "guard.injection_threshold", "from": old["injection_threshold"],
                    "to": new.get("injection_threshold"),
                    "weakens": (new.get("injection_threshold") or 0) > old["injection_threshold"]})
    if "harm_sensitivity" in old and old["harm_sensitivity"] != new.get("harm_sensitivity"):
        rank = {"lowest": 0, "low": 1, "medium": 2, "high": 3}
        out.append({"setting": "guard.harm_sensitivity", "from": old["harm_sensitivity"], "to": new.get("harm_sensitivity"),
                    "weakens": rank.get(new.get("harm_sensitivity"), 2) < rank.get(old["harm_sensitivity"], 2)})
    if "harm_model" in old and old["harm_model"] != new.get("harm_model"):
        out.append({"setting": "guard.harm_model", "from": old["harm_model"], "to": new.get("harm_model"),
                    "weakens": False})
    if old.get("keep_days") != new.get("keep_days") and "keep_days" in old:
        # A shorter retention removes evidence sooner.
        out.append({"setting": "audit.keep_days", "from": old["keep_days"], "to": new.get("keep_days"),
                    "weakens": (new.get("keep_days") or 0) < old["keep_days"]})
    a, b = old.get("restore") or {}, new.get("restore") or {}
    for tool in sorted(set(a) | set(b)):
        if a.get(tool) != b.get(tool):
            # A tool that now gets real values it did not get before weakens.
            from .restore import rule_for

            # A key added or removed: what the next broader rule ("mcp__*", the default) gave. Prose keeps
            # secrets unless set (prose.py).
            from .prose import PROSE_KEY

            was = a.get(tool, "keep") if tool == PROSE_KEY else rule_for(tool, a)[1]
            now = b.get(tool, "keep") if tool == PROSE_KEY else rule_for(tool, b)[1]
            out.append({"setting": f"restore.{tool}", "from": a.get(tool), "to": b.get(tool),
                        "weakens": _lets_out_more(was, now)})
    return out


def _lets_out_more(was, now) -> bool:
    """Whether restore setting `now` gives a tool real values `was` did not: keep < own < a list
    of types (more types, more values) < restore."""
    def rank(x):
        return 2 if isinstance(x, list) else {"keep": 0, "own": 1, "restore": 3}.get(x, 3)

    if isinstance(was, list) and isinstance(now, list):
        return bool(set(now) - set(was))
    return rank(now) > rank(was)


# --- Reading and checking -------------------------------------------------------------


def read(path: Path | None = None) -> list[dict]:
    """Every readable entry, oldest first (for listing and export; `verify` reads the raw lines)."""
    path = path or audit_file()
    try:
        lines = path.read_bytes().splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            entry = json.loads(line)
            if isinstance(entry, dict):
                out.append(entry)
        except ValueError:
            continue
    return out


def verify(path: Path | None = None, anchor: str | None = None, export: bool = False) -> dict:
    """Check the chain. Returns {ok, entries, first, last, problems, head}. `anchor` is
    "<seq>:<hash>" from an earlier `keepmum audit head`: the log must still hold that entry.
    `export`: the file is an `audit export`, which starts and ends wherever its period did."""
    log = AuditLog(path)
    problems: list[str] = []
    try:
        lines = log.path.read_bytes().splitlines()
    except FileNotFoundError:
        lines = []
    except OSError as e:
        return {"ok": False, "entries": 0, "first": None, "last": None, "problems": [f"cannot read the log: {e}"], "head": None}
    prev_hash, prev_seq, first, first_prev, last, n = None, None, None, None, None, 0
    vouched: set[str] = set()  # hashes a "pruned" entry says the dropped part ended with
    by_seq: dict[int, str] = {}
    for i, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            seq, h, prev = entry["seq"], entry["hash"], entry["prev"]
        except (ValueError, KeyError, TypeError):
            problems.append(f"line {i}: not a readable entry")
            prev_hash, prev_seq = None, None
            continue
        n += 1
        if entry_hash(entry) != h:
            problems.append(f"seq {seq}: its content does not match its hash (edited)")
        if first is None:
            first, first_prev = {"seq": seq, "hash": h}, prev
        elif prev_hash is not None:
            if prev != prev_hash:
                problems.append(f"seq {seq}: does not follow seq {prev_seq} (an entry was removed, added or changed before it)")
            if seq != prev_seq + 1:
                problems.append(f"seq {seq}: follows seq {prev_seq} (missing or reordered entries)")
        if entry.get("event") == "pruned":
            through = entry.get("through") or {}
            vouched.add(through.get("hash"))
        prev_hash, prev_seq, last = h, seq, {"seq": seq, "hash": h, "ts": entry.get("ts")}
        by_seq[seq] = h
    # A log that starts mid-chain is fine after pruning, which records the hash it cut at.
    if not export and first is not None and first_prev != GENESIS and first_prev not in vouched:
        problems.append(f"the log starts at seq {first['seq']}, and no pruning record covers what came before "
                        "(the start of the log was removed)")
    head = {} if export else log._head()
    if head.get("seq") and last and head["seq"] > last["seq"]:
        problems.append(f"the log ends at seq {last['seq']}, but entries up to seq {head['seq']} were written "
                        "(the end of the log was removed)")
    elif head.get("seq") and not last:
        problems.append(f"the log is empty, but entries up to seq {head['seq']} were written")
    if anchor:
        try:
            a_seq, a_hash = anchor.split(":", 1)
            a_seq = int(a_seq)
        except ValueError:
            problems.append(f"anchor {anchor!r} is not <seq>:<hash>")
        else:
            if by_seq.get(a_seq) is None:
                # Older than the oldest kept entry and covered by a pruning record: retention
                # removed it, which the chain records. It cannot be checked, but nothing is wrong.
                pruned = first is not None and a_seq < first["seq"] and first_prev in vouched
                if not pruned:
                    problems.append(f"anchor seq {a_seq} is not in the log")
            elif len(a_hash) < 12:
                problems.append("anchor hash is too short: give at least 12 characters")
            elif not by_seq[a_seq].startswith(a_hash.lower()):
                problems.append(f"anchor seq {a_seq} has a different hash: the log was rewritten from there or before")
    return {"ok": not problems, "entries": n, "first": first, "last": last, "problems": problems, "head": head or None}


def summary(entry: dict) -> str:
    """One line for `keepmum audit` and the export: what happened, without values. Who did it is
    the entry's `by`; whether it weakened protection, `weakens(entry)`."""
    e = entry.get("event")
    if e == "request":
        masked = sum((entry.get("masked") or {}).values())
        bits = [f"{entry.get('client', '?')} -> {entry.get('provider', '?')}", entry.get("outcome", "?")]
        if masked:
            bits.append(f"masked {masked}" + (f" ({entry['new']} new)" if entry.get("new") else ""))
        tools = entry.get("tools") or []
        kept = [t["tool"] for t in tools if t["action"] == "keep"]
        got = [t["tool"] for t in tools if t["action"] == "restore"]
        if got:
            bits.append("real values to " + ", ".join(got))
        if kept:
            bits.append("placeholders kept for " + ", ".join(kept))
        if entry.get("in_urls"):
            bits.append(f"{sum(entry['in_urls'].values())} kept in web addresses in the reply")
        return "; ".join(bits)
    if e == "config":
        changes = entry.get("changes") or []
        parts = ["settings recorded"] if entry.get("baseline") else []
        for c in changes:
            if "added" in c:
                change = ", ".join([f"+{x}" for x in c["added"]] + [f"-{x}" for x in c["removed"]])
            else:
                change = f"{json.dumps(c.get('from'))} -> {json.dumps(c.get('to'))}"
            # With several changes in one entry, say which of them weakened protection.
            parts.append(f"{c['setting']} {change}" + (" (weakens)" if c["weakens"] and len(changes) > 1 else ""))
        return "; ".join(parts)
    if e == "protect":
        via = entry.get("via") or {}
        return (f"protection {entry.get('action')} for {', '.join(entry.get('clients') or [])}"
                + "".join(f"; {who} through keepmum to {url}" for who, url in sorted(via.items())))
    if e in ("exclude", "include"):
        return f"{entry.get('project')} {'excluded: goes straight to the provider, unscanned' if e == 'exclude' else 'scanned again'}"
    if e == "start":
        return f"keepmum {entry.get('mode')} started (pid {entry.get('pid')}, {entry.get('detector')})"
    if e == "stop":
        return f"keepmum {entry.get('mode')} stopped (pid {entry.get('pid')})"
    if e == "extension_removed":
        return f"{entry.get('agent')} {entry.get('kind')} {entry.get('name')} removed from {entry.get('file')}"
    if e == "extensions_kept" and entry.get("project"):
        return f"{entry.get('count')} thing(s) the project {entry.get('project')} brings kept"
    if e == "extensions_kept":
        return f"{entry.get('count')} new item(s) in coding agents' settings kept"
    if e == "tools":
        changed = entry.get("changed") or []
        return f"{entry.get('server')} trusted again" + (f" after its tools changed ({', '.join(changed)})" if changed else "")
    if e == "pruned":
        if entry.get("reason") == "size":
            return f"{entry.get('dropped')} oldest entries removed to keep the log under {(entry.get('max_bytes') or 0) >> 20} MB"
        return f"{entry.get('dropped')} entries older than {entry.get('keep_days')} days removed"
    if e == "guard":
        hits = entry.get("hits") or []
        if entry.get("check") == "commands":
            cats = sorted({c for h in hits for c in h.get("categories") or []})
            what = f"commands check flagged a {', '.join(sorted({h.get('source') or 'shell' for h in hits}))} command " \
                   f"in the reply ({', '.join(cats)})"
            return (f"{entry.get('client', '?')} -> {entry.get('provider', '?')}; {what}; "
                    + ("the agent got a refusal in its place" if entry.get("action") == "blocked" else "sent with a warning"))
        if entry.get("check") == "script":
            cats = sorted({c for h in hits for c in h.get("categories") or []})
            return (f"{entry.get('client', '?')} -> {entry.get('provider', '?')}; script check flagged a Codex script "
                    f"in the reply ({', '.join(cats)}): values keepmum could not check; sent with a note to the user")
        if entry.get("check") == "harm":
            cats = sorted({c for h in hits for c in h.get("categories") or []})
            what = f"harm check flagged what the user typed ({', '.join(cats) or 'no category'}, " \
                   f"{max(h.get('score', 0) for h in hits):.2f})"
        else:
            what = "possible prompt injection in " + ", ".join(
                f"{h.get('source') or h.get('tool') or 'a tool'} ({h.get('score', 0):.2f})" for h in hits)
        done = {"blocked": "request not sent", "local": "answered by the local model, not sent"}
        return (f"{entry.get('client', '?')} -> {entry.get('provider', '?')}; {what}; "
                + done.get(entry.get("action"), "sent with a warning"))
    if e == "guard-model":
        return f"guard model {entry.get('action')}: {entry.get('model')} ({entry.get('licence')})"
    return e or "?"


def weakens(entry: dict) -> bool:
    """Whether an entry records protection turned down."""
    e = entry.get("event")
    if e == "config":
        return bool(entry.get("weakens"))
    if e == "protect":
        return entry.get("action") == "off"
    if e == "tools":  # changed tool definitions trusted: the server gets real values again
        return bool(entry.get("changed"))
    return e == "exclude"
