"""A live view of an e2e run in the browser: `python -m e2e.dash`, then http://127.0.0.1:8765.

It reads, never writes. A run writes `progress.jsonl` in its results folder (run.py): the runs it
planned, then each result as it lands; the dashboard follows the newest folder's. `--out FILE` reads a
run's printed output instead (a run from before progress.jsonl, or one whose output went to a file),
taking the runs to come from the case files. Besides the run itself it reads:

- the agents running now, from `ps`: each one's case (by its prompt), how long it has run, the files
  it has touched in its workspace so far, and what keepmum has done in it so far (from the files keepmum
  keeps in the case's HOME: requests, the types it masked and the rules that found them, values given
  back to tools, injection and harm checks; counts and types, never a value);
- a run's details on demand: its result, and for a run with recordings (a failed one, or every one
  with --keep) the agent's transcript, each request keepmum sent with the placeholders in it, the
  workspace after the run, and the logs;
- every earlier run's results.json, for the history: pass rate and cost per run, and each case and
  agent's status run after run (a regression shows as one).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import threading
import time
from collections import Counter
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
PROGRESS = "progress.jsonl"
# A result line as run._line prints it: mark, case, agent, mode, #rep, seconds, cost.
LINE = re.compile(r"^([✓✗◌!–])\s+(\S+)\s+(\S+)\s+(live|scripted)\s+#(\d+)\s+([\d.]+)s(?:\s+\$([\d.]+)\+?)?")
STATUS = {"✓": "pass", "✗": "fail", "◌": "gap", "!": "gap-passed", "–": "skip"}
SUMMARY = re.compile(r"^\d+ passed, \d+ failed.*$", re.M)
RUN_NAME = re.compile(r"^(live|scripted)-(\d{8}-\d{6})(?:-\d+)?$")
RUN_DIR = RUN_NAME
PLACEHOLDER = re.compile(r"KEEPMUM_([A-Z]+)_[0-9a-f]{8}(?:[0-9a-f]{4})?")
VERSION = re.compile(r"v?(\d+(?:\.\d+)+)")
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".cache"}
# What a row carries to the page: a result's fields less the bulky ones (sources, values).
ROW_FIELDS = ("case", "agent", "mode", "rep", "status", "seconds", "reason", "known_gap", "findings", "exit",
              "requests", "local_requests", "masked", "usage", "timing", "at", "est")
TEXT_MAX = 6000


def _cost(usage) -> float:
    return float((usage or {}).get("cost") or 0)


def _cut(text: str, n: int = TEXT_MAX, tail: bool = False) -> str:
    if len(text) <= n:
        return text
    return "…" + text[-n:] if tail else text[:n] + "…"


def _run_time(name: str) -> float | None:
    """When a results folder's run started, from its name (live-20261204-005757)."""
    m = RUN_NAME.match(name)
    return time.mktime(time.strptime(m.group(2), "%Y%m%d-%H%M%S")) if m else None


def _row(r: dict, **extra) -> dict:
    row = {k: r[k] for k in ROW_FIELDS if k in r}
    row.setdefault("rep", 1)
    row.setdefault("mode", "live")
    row["cost"] = _cost(r.get("usage")) if r.get("usage") else float(r.get("cost") or 0)
    row.update(extra)
    return row


def _key(r: dict) -> tuple:
    return r["case"], r["agent"], int(r.get("rep") or 1)


# ---- the cases and agents ----------------------------------------------------------------------

_CASES: dict[str, dict] = {}


def cases() -> dict[str, dict]:
    """Each case, as the page shows it. `key`: its prompt's text up to the first template, which an
    agent's command line carries (a running agent's case is found by it)."""
    if not _CASES:
        from .case import load_case
        from .run import uses_models

        for p in sorted((HERE / "cases").glob("*.toml")):
            try:
                c = load_case(p)
            except Exception:
                continue
            literal = re.sub(r"\s+", " ", c.prompt.split("{{")[0]).strip()
            _CASES[c.id] = {
                "id": c.id, "title": c.title, "why": re.sub(r"\s*\n\s*", " ", c.why.strip()), "prompt": c.prompt,
                "agents": c.agents, "modes": c.modes, "needs": c.needs, "mcp": c.mcp,
                "timeout": int(c.raw.get("timeout", 300)), "family": c.id.split("-")[0],
                "values": [{"name": v.name, "kind": v.kind, "must_mask": v.must_mask} for v in c.values.values()],
                "plain": len(c.plain), "files": sorted(c.files), "expect": sorted(c.expect),
                "known_gap": c.known_gap, "isolate": c.isolate, "companion": bool(c.companion),
                "models": uses_models(c), "key": literal[:90] if len(literal) >= 16 else ""}
    return _CASES


def agent_names() -> list[str]:
    from .agents import AGENTS

    return list(AGENTS)


def _pairs_from_cases(mode: str, only: set[str] | None) -> list[dict]:
    """The runs a suite makes, from the case files: what --out has no plan for. Leaves out the MCP cases
    an agent runs in another mode only; other skips (a missing tool) count as runs to come."""
    from .agents import AGENTS

    out = []
    for c in cases().values():
        if mode not in c["modes"]:
            continue
        for name in c["agents"]:
            a = AGENTS.get(name)
            if a and mode in a.modes and not (c["mcp"] and mode not in a.mcp_modes) and (not only or name in only):
                out.append({"case": c["id"], "agent": name, "rep": 1})
    return out


def versions(head: str) -> dict[str, str]:
    """{agent: version} from a run's first line: `keepmum e2e, live (…): codex codex-cli 0.169.0, claude …`."""
    out = {}
    for part in head.partition(": ")[2].split(", "):
        name, _, rest = part.strip().partition(" ")
        if name:
            m = VERSION.search(rest)
            out[name] = m.group(1) if m else rest
    return out


# ---- a run ---------------------------------------------------------------------------------------

def from_progress(path: Path) -> dict:
    """A run as its progress.jsonl tells it: the plan (exact), each result with when it landed, the summary."""
    plan, rows, head, summary, sched = [], [], "", "", {}
    started = path.stat().st_mtime
    for line in path.read_text(errors="replace").splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue  # a line being written
        if "plan" in e:
            plan, head, started = e["plan"], e.get("head", ""), e.get("started", started)
            sched = {k: e[k] for k in ("jobs", "model_jobs", "agent_once") if k in e}
        elif "result" in e:
            rows.append(_row(e["result"], at=e.get("at") or e["result"].get("at")))
        elif "summary" in e:
            summary = e["summary"]
    return {"source": "progress", "head": head, "rows": rows, "plan": plan, "started": started, "sched": sched,
            "summary": summary, "run_dir": path.parent, "mode": "live" if ", live" in head else "scripted"}


# --out: a printed line has no time, so the dashboard notes when it first saw each one. Lines there
# before it started are spread over the run so far, marked estimated.
_SEEN: dict = {"path": None, "at": {}}
_FULL: dict = {"path": None, "mtime": 0.0, "rows": {}}


def _results_json(run_dir: Path | None) -> dict[tuple, dict]:
    """The run's results.json (it lands at the end) by (case, agent, rep), read again only once it changed."""
    f = run_dir / "results.json" if run_dir else None
    if not f or not f.is_file():
        return {}
    mtime = f.stat().st_mtime
    if _FULL["path"] != f or _FULL["mtime"] != mtime:
        try:
            data = json.loads(f.read_text())
        except ValueError:
            return _FULL["rows"] if _FULL["path"] == f else {}
        _FULL.update(path=f, mtime=mtime, rows={_key(r): r for r in data if isinstance(r, dict) and "case" in r})
    return _FULL["rows"]


def from_output(path: Path, now: float | None = None) -> dict:
    """A run as its printed output tells it."""
    now = time.time() if now is None else now
    text = path.read_text(errors="replace") if path.exists() else ""
    head = next((l for l in text.splitlines() if l.startswith("keepmum e2e")), "")
    mode = "live" if ", live" in head else "scripted"
    st = path.stat() if path.exists() else None
    started = getattr(st, "st_birthtime", None) or (st.st_ctime if st else now)
    lines = [m for m in map(LINE.match, text.splitlines()) if m]
    if _SEEN["path"] != path:
        _SEEN.update(path=path, at={})
    seen, first = _SEEN["at"], not _SEEN["at"]
    rows = []
    for i, m in enumerate(lines):
        r = {"status": STATUS[m.group(1)], "case": m.group(2), "agent": m.group(3), "mode": m.group(4),
             "rep": int(m.group(5)), "seconds": float(m.group(6)), "cost": float(m.group(7) or 0)}
        k = _key(r)
        if k not in seen:
            seen[k] = (started + (now - started) * (i + 1) / len(lines), True) if first else (now, False)
        at, est = seen[k]
        rows.append(_row(r, at=at, **({"est": True} if est else {})))
    # This run's results folder: the newest of its mode, made after the run started.
    runs = sorted((d for d in RESULTS.glob(f"{mode}-*") if (_run_time(d.name) or 0) >= started - 300),
                  key=lambda d: d.name)
    run_dir = runs[-1] if runs else None
    full = _results_json(run_dir)
    for r in rows:
        if f := full.get(_key(r)):
            r.update(_row(f, at=r["at"], **({"est": True} if r.get("est") else {})))
    found = SUMMARY.search(text)
    return {"source": "output", "head": head, "rows": rows, "started": started, "mode": mode,
            "plan": _pairs_from_cases(mode, set(versions(head)) or None),
            "summary": found.group(0) if found else "", "run_dir": run_dir}


# ---- the agents running now ----------------------------------------------------------------------

def _etime(s: str) -> int:
    """ps's elapsed time, [[dd-]hh:]mm:ss, in seconds."""
    days, _, rest = s.rpartition("-")
    secs = 0
    for part in rest.split(":"):
        secs = secs * 60 + int(part)
    return secs + int(days or 0) * 86400


def _workspace(scratch: Path, since: float, now: float) -> dict | None:
    """A running case's workspace: how many files, and those touched since the agent started."""
    files = []
    w = scratch / "w"
    try:
        for root, dirs, names in os.walk(w):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for n in names:
                p = Path(root) / n
                try:
                    st = p.stat()
                except OSError:
                    continue
                rel = p.relative_to(w).parts
                files.append((st.st_mtime, "/".join(rel[1:]) or rel[0], st.st_size))
            if len(files) > 3000:
                break
    except OSError:
        return None
    if not files:
        return None
    files.sort(reverse=True)
    touched = [f for f in files if f[0] > since + 2]
    return {"files": len(files), "bytes": sum(f[2] for f in files), "touched": len(touched),
            "recent": [{"path": p, "ago": round(now - t), "size": s} for t, p, s in touched[:8]]}


def _tail_jsonl(path: Path, n: int = 256 * 1024) -> list[dict]:
    """A JSON-lines file's last `n` bytes, line by line (the first, cut, line dropped; a line being
    written skipped)."""
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - n))
            lines = f.read().decode(errors="replace").splitlines()
    except OSError:
        return []
    out = []
    for line in lines[1:] if size > n else lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict):
            out.append(e)
    return out


def keepmum_live(scratch: Path, events: int = 30) -> dict | None:
    """What keepmum has done in a running case so far, from the files it keeps in the case's HOME
    (run.py moves HOME to scratch/home): history.jsonl, a line per request (its outcome, the values new
    in it, the values given back to tools on this Mac and why, the scan's time), and logs.jsonl, a line
    per value masked (its type and the rule that found it) and per injection or harm check. Neither
    holds a value: the page shows types and counts."""
    d = scratch / "home" / ".config" / "keepmum"
    hist, logs = _tail_jsonl(d / "history.jsonl"), _tail_jsonl(d / "logs.jsonl")
    if not hist and not logs:
        return None
    outcomes, types, rules, restored, tools, checks = Counter(), Counter(), Counter(), Counter(), Counter(), []
    scans: list[float] = []
    ev: list[dict] = []
    for h in hist:
        outcomes[h.get("outcome") or "?"] += 1
        restored.update({k: int(v) for k, v in (h.get("restored") or {}).items()})
        if h.get("scan_ms") is not None:
            scans.append(round(float(h["scan_ms"]), 1))
        ev.append({"ts": h.get("ts"), "k": "req", "outcome": h.get("outcome"), "status": h.get("status"),
                   "path": h.get("path"), "new": h.get("new") or 0, "scan_ms": h.get("scan_ms"),
                   "masked": sum((h.get("redacted") or {}).values()), "restored": sum((h.get("restored") or {}).values())})
        for t in h.get("tools") or []:
            tools[(t.get("tool"), t.get("action"), t.get("reason"))] += int(t.get("values") or 0)
            ev.append({"ts": h.get("ts"), "k": "tool", "tool": t.get("tool"), "action": t.get("action"),
                       "reason": t.get("reason"), "values": t.get("values"), "types": t.get("types")})
    for e in logs:
        if e.get("t") == "value":
            types[e.get("type") or "?"] += 1
            rules[e.get("rule") or e.get("detector") or "?"] += 1
            last = ev[-1] if ev else None
            # A request's values land together: one line per type and rule, with a count.
            if last and last["k"] == "value" and last["type"] == e.get("type") and last["rule"] == (e.get("rule") or e.get("detector")) \
                    and abs((last["ts"] or 0) - (e.get("ts") or 0)) < 1:
                last["n"] += 1
            else:
                ev.append({"ts": e.get("ts"), "k": "value", "type": e.get("type"), "n": 1, "outcome": e.get("outcome"),
                           "rule": e.get("rule") or e.get("detector"), "earlier": bool(e.get("earlier"))})
        elif e.get("t") == "check":
            c = {"check": e.get("check"), "score": e.get("score"), "action": e.get("action"), "source": e.get("source"),
                 "threshold": e.get("threshold")}
            checks.append(c)
            ev.append({"ts": e.get("ts"), "k": "check", **c})
    ev = sorted((e for e in ev if e.get("ts")), key=lambda e: e["ts"])[-events:]
    seen: Counter = Counter()
    for e in ev:  # an id that stays the same while the file grows: the page marks only new lines
        base = f"{e['ts']:.3f}:{e['k']}"
        e["id"] = f"{base}:{seen[base]}"
        seen[base] += 1
    return {"requests": len(hist), "outcomes": dict(outcomes), "values": sum(types.values()),
            "new": sum(int(h.get("new") or 0) for h in hist), "types": dict(types.most_common()),
            "rules": dict(rules.most_common(6)), "restored": dict(restored),
            "tools": [{"tool": t, "action": a, "reason": r, "values": n} for (t, a, r), n in tools.most_common(6)],
            "checks": checks[-6:], "scan": {"avg": round(sum(scans) / len(scans), 1) if scans else None,
                                             "max": max(scans) if scans else None, "last": scans[-30:]},
            "events": ev, "last": ev[-1]["ts"] if ev else None}


def runner() -> dict:
    """The scheduler's settings, from the e2e runner's command line (`python -m e2e run … -j 4`), as
    run.py takes them: for a run whose progress.jsonl does not carry them."""
    try:
        ps = subprocess.run(["ps", "-axww", "-o", "args="], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    for args in ps.splitlines():
        if re.search(r"-m e2e run\b", args) and not args.startswith(("op ", "sh ", "/bin/sh", "zsh", "bash")):
            jobs = re.search(r"(?:-j|--jobs)[ =]?(\d+)", args)
            mj = re.search(r"--model-jobs[ =](\d+)", args)
            live = "--mode live" in args or "--mode=live" in args
            n = int(jobs.group(1)) if jobs else 1
            return {"jobs": n, "model_jobs": int(mj.group(1)) if mj else min(n, 3),
                    "agent_once": live and "--isolate" not in args}
    return {}


def queue(plan: list[dict], rows: list[dict], now_running: list[dict], sched: dict) -> dict:
    """Why runs wait: each run to come, by what holds it back now. A run that uses a model on this Mac
    waits for a model slot (--model-jobs), live a run waits for its agent while that agent runs elsewhere
    (its login is the user's own; not in a container), and any run waits for a free slot (-j)."""
    cs = cases()
    jobs, model_jobs, agent_once = sched.get("jobs", 1), sched.get("model_jobs", 1), sched.get("agent_once", False)
    done = {_key(r) for r in rows}
    busy = {(r["case"], r["agent"]) for r in now_running if r["case"]}
    models_now = sum(1 for r in now_running if r["case"] and cs.get(r["case"], {}).get("models"))
    agents_now = {r["agent"] for r in now_running}
    waiting = {"model": 0, "agent": 0, "slot": 0}
    for p in plan:
        if _key(p) in done or (p["case"], p["agent"]) in busy:
            continue
        if cs.get(p["case"], {}).get("models") and models_now >= model_jobs:
            waiting["model"] += 1
        elif agent_once and p["agent"] in agents_now:
            waiting["agent"] += 1
        else:
            waiting["slot"] += 1
    return {"jobs": jobs, "model_jobs": model_jobs, "agent_once": agent_once, "models_now": models_now,
            "running": len(now_running), "waiting": waiting, "known": bool(sched)}


def running(now: float | None = None) -> list[dict]:
    """Each agent running now: in a container of its own (`docker run … keepmum-e2e-<agent>:…`), or on
    this Mac (its binary, with a keepmum-e2e scratch folder in its arguments)."""
    from .agents import AGENTS

    now = time.time() if now is None else now
    binaries = {Path(a.binary).name: n for n, a in AGENTS.items()}
    try:
        ps = subprocess.run(["ps", "-axww", "-o", "pid=,etime=,args="], capture_output=True, text=True,
                            timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    cs = [c for c in cases().values() if c["key"]]
    found: dict = {}
    for line in ps.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3 or "keepmum-e2e-" not in parts[2]:
            continue
        pid, et, args = parts
        agent, isolated = None, False
        if args.startswith("docker run "):
            if m := re.search(r"\skeepmum-e2e-([a-z]+):\S+", args):
                agent, isolated = m.group(1), True
        else:
            for tok in args.split(" ", 3)[:3]:
                if (n := binaries.get(Path(tok).name)) is not None:
                    agent = n
                    break
        if agent not in AGENTS:
            continue
        try:
            elapsed = _etime(et)
        except ValueError:
            continue
        text = re.sub(r"\s+", " ", args.replace("\\012", " "))
        match = max((c for c in cs if c["key"] in text), key=lambda c: len(c["key"]), default=None)
        sm = re.search(r"(/\S*?/keepmum-e2e-[a-z0-9_]{6,})/", args)
        scratch = sm.group(1) if sm else f"pid{pid}"
        k = (scratch, agent)
        if k in found and found[k]["elapsed"] >= elapsed:
            continue
        found[k] = {"agent": agent, "case": match["id"] if match else None, "pid": int(pid),
                    "elapsed": elapsed, "timeout": match["timeout"] if match else 300, "isolated": isolated,
                    "workspace": _workspace(Path(scratch), now - elapsed, now) if sm else None,
                    "keepmum": keepmum_live(Path(scratch)) if sm else None}
    return sorted(found.values(), key=lambda r: -r["elapsed"])


# ---- what the page shows -------------------------------------------------------------------------

def _pct(xs: list[float], q: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else 0.0


def _agent_stats(name: str, mine: list[dict], planned: int, version: str | None) -> dict:
    ran = [r for r in mine if r["status"] != "skip"]
    secs = [r.get("seconds") or 0 for r in ran]
    usage = [r["usage"] for r in ran if r.get("usage")]
    slowest = max(ran, key=lambda r: r.get("seconds") or 0, default=None)
    cost = sum(r["cost"] for r in mine)
    return {
        "expected": planned, "done": len(mine), "version": version,
        "pass": sum(r["status"] in ("pass", "gap-passed") for r in mine),
        "fail": sum(r["status"] == "fail" for r in mine), "gap": sum(r["status"] == "gap" for r in mine),
        "skip": sum(r["status"] == "skip" for r in mine), "cost": round(cost, 4),
        "per_run": round(cost / len(ran), 4) if ran else 0, "avg": round(sum(secs) / len(secs), 1) if secs else 0,
        "p50": _pct(secs, 0.5), "p90": _pct(secs, 0.9),
        "slowest": {"case": slowest["case"], "seconds": slowest.get("seconds")} if slowest else None,
        "tokens": {k: sum(int(u.get(k) or 0) for u in usage) for k in ("calls", "input", "cached", "output")}
        if usage else None,
        "models": sorted({m for u in usage for m in u.get("models") or []}),
    }


def state(run: dict, now: float | None = None, live: bool = True) -> dict:
    """What the page shows, from a run (from_progress or from_output)."""
    now = time.time() if now is None else now
    rows, plan = run["rows"], list(run["plan"])
    done_ = bool(run["summary"])
    now_running = running(now) if live and not done_ else []
    sched = run.get("sched") or (runner() if live and not done_ else {})
    planned_keys = {_key(p) for p in plan}
    plan += [{"case": r["case"], "agent": r["agent"], "rep": r["rep"]} for r in rows if _key(r) not in planned_keys]
    vs = versions(run["head"])
    order = agent_names()
    names = sorted({p["agent"] for p in plan} | {r["agent"] for r in rows},
                   key=lambda n: (order.index(n) if n in order else len(order), n))
    agents = {n: _agent_stats(n, [r for r in rows if r["agent"] == n], sum(p["agent"] == n for p in plan), vs.get(n))
              for n in names}
    counts = {s: sum(r["status"] == s for r in rows) for s in ("pass", "gap-passed", "fail", "gap", "skip")}
    total, finished, done = len(plan), len(rows), bool(run["summary"])
    started = run["started"]
    end = max([r.get("at") or 0 for r in rows] + [started]) if done else now
    elapsed = max(0.0, end - started)
    # The pace of the last ten minutes (estimated times count: they spread the run's own pace), else the run's.
    recent = [r for r in rows if (r.get("at") or 0) >= now - 600]
    window = min(600.0, elapsed)
    rate = len(recent) / window * 60 if window > 120 and recent else (finished / elapsed * 60 if elapsed else 0)
    left = max(0, total - finished)
    eta = left / rate * 60 if rate and not done and left else 0
    cost = sum(r["cost"] for r in rows)
    ran = [r for r in rows if r["status"] != "skip"]
    projected = cost / len(ran) * (total - counts["skip"]) if ran else 0
    run_dir = run["run_dir"]
    return {
        "source": run["source"], "mode": run["mode"], "head": run["head"], "versions": vs, "agents": agents,
        "rows": rows, "plan": plan, "running": now_running, "queue": queue(plan, rows, now_running, sched),
        "total": total,
        "finished": finished, "counts": counts, "cost": round(cost, 4), "projected": round(projected, 4),
        "elapsed": elapsed, "eta": eta, "rate": round(rate, 2), "started": started, "now": now, "done": done,
        "summary": run["summary"], "run_name": run_dir.name if run_dir else "",
        "keys": "API keys" in run["head"], "cheap": "cheapest" in run["head"],
        "run_dir": str(run_dir.relative_to(HERE.parent)) if run_dir and run_dir.is_relative_to(HERE.parent) else "",
    }


def newest_progress() -> Path | None:
    found = sorted(RESULTS.glob(f"*/{PROGRESS}"), key=os.path.getmtime)
    return found[-1] if found else None


def still_going(pid: int | None, mtime: float) -> bool:
    """A run with no summary yet is going while its runner is: a run stopped (TaskStop, Ctrl-C, kill) writes
    none, and was taken for the current run for an hour after (Dec 4). A run from before the runner wrote its
    pid: while some runner is and its progress changed within the hour."""
    ps = ["ps", "-p", str(pid), "-o", "command="] if isinstance(pid, int) else ["ps", "-axo", "command="]
    try:
        cmd = subprocess.run(ps, capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return time.time() - mtime < 3600
    runner = bool(re.search(r"-m e2e run\b", cmd))  # that pid, still a runner (not a reused pid); or any runner
    return runner if isinstance(pid, int) else runner and time.time() - mtime < 3600


def runs_list(limit: int = 20) -> list[dict]:
    """The latest runs with a progress.jsonl, newest first: still going (no summary yet) or ended.
    Several runners side by side (agy beside the others, one per model) each have their own."""
    out = []
    for p in sorted(RESULTS.glob(f"*/{PROGRESS}"), key=os.path.getmtime, reverse=True)[:limit]:
        try:
            lines = p.read_text(errors="replace").splitlines()
            first = json.loads(lines[0]) if lines else {}
        except (OSError, ValueError):
            continue
        done = any(l.startswith('{"summary"') for l in lines[-3:])
        results = sum(1 for l in lines if l.startswith('{"result"'))
        out.append({"name": p.parent.name, "head": first.get("head", ""), "planned": len(first.get("plan", [])),
                    "results": results, "active": not done and still_going(first.get("pid"), p.stat().st_mtime),
                    "mtime": p.stat().st_mtime})
    return out


# ---- earlier runs --------------------------------------------------------------------------------

class History:
    """Every results folder's results.json, summed up, read again only when it changed (in a thread:
    the first read of some hundreds takes a few seconds)."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.runs: dict[str, dict] = {}
        self.pairs: dict[str, dict[str, str]] = {}  # run -> {"case|agent": status}
        self.mtimes: dict[str, float] = {}
        self.ready = False

    def refresh(self) -> None:
        for d in sorted(RESULTS.iterdir()) if RESULTS.is_dir() else []:
            f = d / "results.json"
            when = _run_time(d.name)
            if when is None or not f.is_file():
                continue
            mtime = f.stat().st_mtime
            if self.mtimes.get(d.name) == mtime:
                continue
            try:
                data = json.loads(f.read_text())
            except (ValueError, OSError):
                continue
            if not isinstance(data, list):
                continue
            rs = [r for r in data if isinstance(r, dict) and "case" in r and "agent" in r]
            st = [r.get("status") for r in rs]
            summary = {"name": d.name, "mode": d.name.split("-")[0], "when": when, "runs": len(rs),
                       "pass": st.count("pass") + st.count("gap-passed"), "fail": st.count("fail"),
                       "gap": st.count("gap"), "skip": st.count("skip"),
                       "cost": round(sum(_cost(r.get("usage")) for r in rs), 4),
                       "seconds": round(sum(r.get("seconds") or 0 for r in rs), 1),
                       "agents": sorted({r["agent"] for r in rs}), "cases": len({r["case"] for r in rs})}
            pairs = {f"{r['case']}|{r['agent']}": r.get("status", "?") for r in rs if r.get("status") != "skip"}
            with self.lock:
                self.runs[d.name], self.pairs[d.name], self.mtimes[d.name] = summary, pairs, mtime
        self.ready = True

    def loop(self) -> None:
        while True:
            try:
                self.refresh()
            except Exception:
                pass
            time.sleep(60)

    def data(self, mode: str, current: str = "", limit: int = 60) -> dict:
        """The last runs of a mode, and each pair's status in the latest run before `current`."""
        with self.lock:
            names = sorted(n for n, r in self.runs.items() if r["mode"] == mode and r["runs"])
            runs = [self.runs[n] for n in names[-limit:]]
            prev: dict[str, dict] = {}
            for n in reversed(names):
                if current and n >= current:
                    continue
                for k, s in self.pairs[n].items():
                    prev.setdefault(k, {"status": s, "run": n})
        return {"ready": self.ready, "runs": runs, "prev": prev}

    def pair(self, mode: str, case: str, agent: str, limit: int = 24) -> list[dict]:
        k = f"{case}|{agent}"
        with self.lock:
            names = sorted(n for n, r in self.runs.items() if r["mode"] == mode and k in self.pairs[n])
            return [{"run": n, "status": self.pairs[n][k]} for n in names[-limit:]]


HISTORY = History()


# ---- one run's details ---------------------------------------------------------------------------

def _requests(path: Path) -> tuple[list[dict], dict]:
    out, seen = [], {}
    with path.open(errors="replace") as f:
        for i, line in enumerate(f):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            body, reply = e.get("body") or "", e.get("reply") or ""
            model = None
            try:
                b = json.loads(body)
                model = b.get("model") if isinstance(b, dict) else None
            except ValueError:
                pass
            if not model and (m := re.search(r"/models/([^/:?]+)", e.get("path") or "")):
                model = m.group(1)
            found = {m.group(0): m.group(1) for m in PLACEHOLDER.finditer(body)}
            for ph, cls in found.items():
                seen.setdefault(ph, {"cls": cls, "first": i, "times": 0})["times"] += 1
            if len(out) < 500:
                out.append({"i": i, "target": e.get("target"), "method": e.get("method"), "path": e.get("path"),
                            "status": e.get("status"), "model": model, "bytes": len(body), "reply_bytes": len(reply),
                            "placeholders": len(found)})
    return out, seen


def _recording(run: dict, case: str, agent: str, rep: int, mode: str) -> Path | None:
    run_dir = run["run_dir"]
    if not run_dir:
        return None
    d = (run_dir / f"{case}.{agent}.{mode}.{rep}").resolve()
    return d if d.is_dir() and d.parent == run_dir.resolve() else None


def detail(run: dict, case: str, agent: str, rep: int) -> dict | None:
    cs = cases()
    if case not in cs or agent not in agent_names():
        return None
    row = next((r for r in run["rows"] if _key(r) == (case, agent, rep)), None)
    full = dict(row or {})
    if f := _results_json(run["run_dir"]).get((case, agent, rep)):
        full.update({k: v for k, v in f.items() if k not in ("values",)})
    mode = full.get("mode") or run["mode"]
    info = {k: v for k, v in cs[case].items() if k != "key"}
    out = {"case": info, "agent": agent, "rep": rep, "mode": mode, "result": full or None,
           "version": versions(run["head"]).get(agent), "history": HISTORY.pair(mode, case, agent),
           "recorded": False}
    rec = _recording(run, case, agent, rep, mode)
    if not rec:
        return out
    out["recorded"] = True
    out["dir"] = str(rec.relative_to(HERE.parent)) if rec.is_relative_to(HERE.parent) else str(rec)
    read = lambda n: (rec / n).read_text(errors="replace") if (rec / n).is_file() else ""  # noqa: E731
    stdout, stderr = read("stdout.jsonl"), read("stderr.txt")
    out["stderr"] = _cut(stderr.strip(), 8000, tail=True)
    out["stdout_bytes"] = len(stdout)
    try:
        from .agents import AGENTS

        t = asdict(AGENTS[agent].transcript(stdout, rec))
        cap = {"commands": 120, "tool_inputs": 80, "mcp_inputs": 40, "network_inputs": 40, "shown": 40, "errors": 40}
        for k, n in cap.items():
            t[k] = [_cut(str(x), 3000) for x in (t.get(k) or [])[:n]]
        t["final"] = _cut(t.get("final") or "", 12000)
        out["transcript"] = t
    except Exception as e:  # a recording an agent's parser can't read: show the rest
        out["transcript_error"] = f"{type(e).__name__}: {e}"
    if (rec / "requests.jsonl").is_file():
        out["requests"], seen = _requests(rec / "requests.jsonl")
        out["placeholders"] = [{"ph": ph, **v} for ph, v in sorted(seen.items(), key=lambda kv: kv[1]["first"])]
    try:
        ws = json.loads(read("workspace.json") or "{}")
        out["workspace"] = [{"path": p, "size": len(c), "text": _cut(c, 5000)} for p, c in sorted(ws.items())][:120]
    except ValueError:
        pass
    for name in ("keepmum.log", "mcp.jsonl"):
        if text := read(name):
            out[name] = _cut(text.strip(), 8000, tail=True)
    if (rec / "local.jsonl").is_file():
        out["local_requests"] = sum(1 for _ in (rec / "local.jsonl").open(errors="replace"))
    out["strace"] = (rec / "strace.txt").is_file()
    return out


def request(run: dict, case: str, agent: str, rep: int, i: int) -> dict | None:
    """One request keepmum sent, as recorded (values shown as {{v:name}}): body and reply."""
    if case not in cases() or agent not in agent_names():
        return None
    row = next((r for r in run["rows"] if _key(r) == (case, agent, rep)), None)
    rec = _recording(run, case, agent, rep, (row or {}).get("mode") or run["mode"])
    if not rec or not (rec / "requests.jsonl").is_file():
        return None
    with (rec / "requests.jsonl").open(errors="replace") as f:
        for n, line in enumerate(f):
            if n == i:
                e = json.loads(line)
                body = e.get("body") or ""
                try:
                    body = json.dumps(json.loads(body), indent=1, ensure_ascii=False)
                except ValueError:
                    pass
                return {"i": i, "target": e.get("target"), "path": e.get("path"), "status": e.get("status"),
                        "headers": e.get("headers"), "body": _cut(body, 120000), "reply": _cut(e.get("reply") or "", 60000)}
    return None


# ---- the server ----------------------------------------------------------------------------------

def serve(out: Path | None, port: int) -> None:
    threading.Thread(target=HISTORY.loop, daemon=True).start()

    def current(name: str = "") -> dict | None:
        if out is not None:
            return from_output(out)
        path = RESULTS / name / PROGRESS if RUN_DIR.match(name) else None  # a folder's name, nothing else
        if path is None or not path.is_file():
            active = [r for r in runs_list() if r["active"]]
            path = RESULTS / active[0]["name"] / PROGRESS if active else newest_progress()
        return from_progress(path) if path else None

    def one(q: dict, name: str, default=None):
        return (q.get(name) or [default])[0]

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            try:
                data, code = self.route(u.path, q)
            except Exception as e:  # keep serving: a half-written file, a recording gone
                data, code = {"error": f"{type(e).__name__}: {e}"}, 500
            if isinstance(data, str):
                body, kind = data.encode(), "text/html; charset=utf-8"
            else:
                body, kind = json.dumps(data, ensure_ascii=False).encode(), "application/json"
            self.send_response(code)
            self.send_header("content-type", kind)
            self.send_header("cache-control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def route(self, path: str, q: dict):
            if path == "/":
                return (HERE / "dash.html").read_text(), 200
            if path == "/api/cases":
                return {"cases": {k: {**v, "prompt": None} for k, v in cases().items()}, "agents": agent_names()}, 200
            if path == "/api/runs":
                return {"runs": runs_list() if out is None else []}, 200
            run = current(one(q, "run", ""))
            if run is None:
                return {"none": "no e2e/results/*/progress.jsonl yet: start a run, or pass --out"}, 200
            if path == "/api":
                return state(run), 200
            if path == "/api/history":
                return HISTORY.data(run["mode"], run["run_dir"].name if run["run_dir"] else ""), 200
            case, agent = one(q, "case", ""), one(q, "agent", "")
            try:
                rep, i = int(one(q, "rep", "1")), int(one(q, "i", "0"))
            except ValueError:
                return {"error": "rep and i are numbers"}, 400
            if path == "/api/run":
                d = detail(run, case, agent, rep)
                return (d, 200) if d else ({"error": "no such case or agent"}, 404)
            if path == "/api/request":
                d = request(run, case, agent, rep, i)
                return (d, 200) if d else ({"error": "no such request"}, 404)
            return {"error": "not found"}, 404

        def log_message(self, *a):
            pass

    print(f"keepmum e2e dashboard: http://127.0.0.1:{port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="python -m e2e.dash", description=__doc__.splitlines()[0])
    p.add_argument("--out", type=Path, help="a run's printed output, in place of the newest progress.jsonl")
    p.add_argument("--port", type=int, default=8765)
    args = p.parse_args(argv)
    try:
        serve(args.out, args.port)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
