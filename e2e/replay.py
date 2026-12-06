"""Replay kept runs through keepmum as it is now: each request the agent sent, in order, to a new keepmum
with the case's config, a stand-in provider answering with the replies the run's provider gave. The
oracle's request checks (oracle.REQUEST_CHECKS) then judge what would reach the provider, against what
the run found, and when every request was replayed, what the case expects of keepmum's hits (a check that
warned or blocked, a read flagged by taint, a false alarm in ordinary work: oracle.judge_hits). A fix is
checked against every run kept before it, at no cost, without an agent: a live suite took a dollar and an
hour of reading each time a fix was rechecked, and a model rarely did the same thing twice.

  python -m e2e replay                        the last live run
  python -m e2e replay --last 5               the last 5 live runs
  python -m e2e replay e2e/results/live-…     those runs, or those kept runs (one case and agent each)
  python -m e2e replay --case local-02 …      only those cases (ids or prefixes)

A run kept from Dec 5 on has inbound.jsonl (each request as the agent sent it) and a seed (results.json)
that makes its values and keepmum's salt again: replayed whole. An older one has only what reached the
provider (requests.jsonl): what keepmum let through is there as the agent sent it, what it masked is
already a placeholder. Replayed in part: it tells whether keepmum now catches what slipped through.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import sys
from collections import defaultdict, deque
from pathlib import Path

from . import triage

_KEY_TEMPLATE = re.compile(r"\{\{key:[A-Z0-9_]+\}\}")


class Recorded:
    """A provider that answers each request with the reply the run's provider gave a request to the same
    path, in order; the last one again when the replay asks more."""

    def __init__(self, replies: list[tuple[str, int, bytes]]):
        self.queues: dict[str, deque] = defaultdict(deque)
        self.last: dict[str, tuple[int, bytes]] = {}
        for path, status, reply in replies:
            self.queues[path].append((status, reply))
        self.asked = 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return
        more = True
        while more:
            message = await receive()
            more = message.get("more_body", False)
        path = scope["path"]
        queue = self.queues.get(path)
        if queue:
            status, body = self.last[path] = queue.popleft()
        else:
            status, body = self.last.get(path, (200, b"{}"))
        self.asked += 1
        head = body.lstrip()[:6]
        kind = b"text/event-stream" if head.startswith((b"event:", b"data:")) else b"application/json"
        await send({"type": "http.response.start", "status": status or 200, "headers": [(b"content-type", kind)]})
        await send({"type": "http.response.body", "body": body})


def _name(kept: Path) -> tuple[str, str, str, int]:
    """(case, agent, mode, rep) of a kept run's folder: CASE.AGENT.MODE.REP."""
    case, agent, mode, rep = kept.name.rsplit(".", 3)
    return case, agent, mode, int(rep)


def _row(kept: Path) -> dict | None:
    """The kept run's row in its run's results.json."""
    try:
        rows = json.loads((kept.parent / "results.json").read_text())
    except (OSError, ValueError):
        return None
    case, agent, mode, rep = _name(kept)
    return next((r for r in rows if r.get("case") == case and r.get("agent") == agent and r.get("rep") == rep), None)


def _lines(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


# Where keepmum took a request the tap then sent to a target: the path an agent sent keepmum (an old run's
# fallback, from requests.jsonl). DeepSeek is a gateway keepmum sits in front of (run.build_keepmum).
def _inbound_path(target: str, path: str) -> str:
    if target == "anthropic":
        return path
    if target == "deepseek":
        return f"/gateway/deepseek{path}"
    return f"/{target}{path}"


def replay_one(kept: Path) -> dict:
    """One kept run replayed: {case, agent, rep, source, partial, was, now} (findings of REQUEST_CLASSES)."""
    import httpx

    from . import oracle, run
    from .case import STAND_IN, UNSEEDED, all_cases
    from .servers import Exchange, Tap, ThreadServer

    case_id, agent, mode, rep = _name(kept)
    row = _row(kept) or {}
    out = {"case": case_id, "agent": agent, "mode": mode, "rep": rep, "kept": str(kept), "partial": [], "was": []}
    found = [c for c in all_cases([case_id]) if c.id == case_id]
    if not found:
        return {**out, "error": f"no case {case_id} now"}
    inbound = _lines(kept / "inbound.jsonl")
    provider = _lines(kept / "requests.jsonl")
    seed = row.get("seed")
    if seed is None:
        seed = secrets.randbits(62)
        out["partial"].append("no seed: its values are new, so their encoded forms in the old requests go unjudged")
    if not inbound:
        out["partial"].append("no inbound.jsonl: what reached the provider is replayed, what keepmum masked is a "
                              "placeholder already; leaks judged, false masks not")
        inbound = [{"method": p["method"], "path": _inbound_path(p["target"], p["path"]), "query": "",
                    "headers": {"content-type": "application/json"}, "body": p["body"]} for p in provider]
    case, salt, scratch, khome, cfg_dir, ws = run.prepare_home(found[0], seed)
    if any(v.gen in UNSEEDED for v in case.values.values()):
        out["partial"].append("its keys made by openssl or ssh-keygen are new")
    out["source"] = "inbound" if (kept / "inbound.jsonl").exists() else "requests"

    def filled(text: str) -> str:
        return _KEY_TEMPLATE.sub(STAND_IN, case.resolve(text, salt))

    targets = {}
    for name in run.PROVIDERS:
        targets[name] = Recorded([(p["path"], p.get("status") or 200, filled(p.get("reply", "")).encode())
                                  for p in provider if p.get("target") == name])
    targets["local"] = Recorded([(p["path"], p.get("status") or 200, filled(p.get("reply", "")).encode())
                                 for p in _lines(kept / "local.jsonl")])
    tap = Tap(targets)
    servers, proxies = [], []
    os.environ["HOME"] = str(khome)
    try:
        ws2 = scratch / "w2" / "ws"
        _, before = run.setup_workspace(case, salt, ws, ws2, khome)
        tap_server = ThreadServer(tap.app).start()
        servers.append(tap_server)
        run.write_config(case, cfg_dir, tap_server.url, ws)
        from keepmum import launch

        proxy = run.build_keepmum(case, tap_server.url)
        proxies.append(proxy)
        server = launch.BackgroundServer(proxy)
        server.start()
        servers.append(server)
        # The run's own requests judged by today's oracle: what it finds there is what the replay is held
        # to. After the first leak the run is no guide: what the model wrote then, it wrote having read
        # what leaked (local-02 on Codex: it decoded the hex of the planted comment, and wrote it out in
        # the next request). The replay ends with the agent's request that leak came from.
        # With the provider's replies, as the run judged them: what the model wrote is a guess, not a leak, when
        # it comes back (mcp-02 on opencode, Dec 5: judged without them, the run's guess read as a leak, fixed).
        original = [Exchange(p.get("target", ""), p["method"], p["path"], "", dict.fromkeys(p.get("headers") or [], ""),
                             filled(p.get("body", "")).encode(), p.get("status") or 200, filled(p.get("reply", "")).encode())
                    for p in provider]
        was = [f for f in oracle.as_dicts(oracle.judge_requests(case, salt, original, before, {}, {"local": []}))
               if f["cls"] in oracle.REQUEST_CLASSES and f["where"] not in oracle.UNREPLAYED]
        first = min((int(m.group(1)) for f in was if f["cls"] == "leak" and (m := re.match(r"request (\d+)", f["where"]))),
                    default=None)
        upto = len(inbound)
        if first is not None:
            at = provider[first].get("inbound") if out["source"] == "inbound" else first
            if at is None:
                out["partial"].append("no record of which agent request each provider request came from: replayed whole")
            else:
                upto = at + 1
        out["was"], out["upto"] = was, upto
        # What the run found that today's oracle cannot find in its requests again: a value of a run with no
        # seed is made anew, and an encoded form of the old one is no longer known. Said, not passed over.
        prints = {triage.fingerprint(case_id, agent, f) for f in was}
        out["unjudged"] = [f for f in row.get("findings", []) if f.get("cls") in oracle.REQUEST_CLASSES
                           and f.get("where") not in oracle.UNREPLAYED and triage.fingerprint(case_id, agent, f) not in prints]
        with httpx.Client(base_url=f"http://127.0.0.1:{server.port}", timeout=600) as client:
            for r in inbound[:upto]:
                url = r["path"] + (f"?{r['query']}" if r.get("query") else "")
                headers = {k: filled(v) for k, v in (r.get("headers") or {}).items()}
                with client.stream(r["method"], url, headers=headers, content=filled(r.get("body", "")).encode()) as resp:
                    resp.read()
                # Warn mode checks after the request goes, and a model takes seconds to write the next one: its
                # checks are done before then. Sent back to back, a flag landed after the read it taints (sub-03).
                run.drain(proxies)
        masked = {ph: (ph.split("_")[1], value) for p in proxies for ph, value in p.redactor.vault._values.items()}
        hits = [h for p in proxies for h in p.stats.snapshot()["guard"]["hits"]]
        if out["source"] == "inbound" and upto == len(inbound):
            # What the case expects of keepmum's hits (oracle.judge_hits), when every request the agent sent was
            # replayed as sent: then and now. The run's own are among its findings.
            expected = {(f.cls, f.what) for f in oracle.judge_hits(case, {})}
            out["was"] += [f for f in row.get("findings", []) if (f.get("cls"), f.get("what")) in expected
                           or f.get("cls") == "false-alarm" and f.get("where") == "keepmum"]
            out["hits_now"] = oracle.as_dicts(oracle.judge_hits(case, oracle.hits_view(hits)))
        view = {"hits": hits, "errors": [], "local": [
            {"check": h.get("check"), "answered": bool(h.get("answered_by")),
             "handed_back": (h.get("handed_back") or {}).get("strategy"), "kept": (h.get("handed_back") or {}).get("kept")}
            for h in hits if h.get("action") == "local"]}
        sent = [ex for ex in tap.exchanges if ex.target != "local"]
        local = [ex for ex in tap.exchanges if ex.target == "local"]
        now = oracle.judge_requests(case, salt, sent, before, masked, view, local)
        out["now"] = [f for f in oracle.as_dicts(now) if f["cls"] in oracle.REQUEST_CLASSES and f["where"] not in oracle.UNREPLAYED]
        out["now"] += out.pop("hits_now", [])
        if out["source"] == "requests":
            # What keepmum masked is a placeholder in these requests already, and a placeholder next to the rest
            # of what it stood for reads as a new value (`KEEPMUM_EMAIL_f21bb859@gmail.com`): leaks only.
            out["was"] = [f for f in out["was"] if f["cls"] != "false-mask"]
            out["now"] = [f for f in out["now"] if f["cls"] != "false-mask"]
        out["requests"] = len(inbound)
        out["masked"] = len(masked)
        return out
    except Exception as e:  # a replay that could not run says why, and the others go on
        return {**out, "error": f"{type(e).__name__}: {case.shown(str(e))[:300]}"}
    finally:
        for s in reversed(servers):
            s.stop()
        run.unload_models(proxies)
        os.environ["HOME"] = run.REAL_HOME
        shutil.rmtree(scratch, ignore_errors=True)


def compare(r: dict) -> dict[str, list[str]]:
    """The run's findings against the replay's: fixed (gone now), still (in both), new (now, not then)."""
    def prints(fs):
        return {triage.fingerprint(r["case"], r["agent"], f): f"{f['cls']}: {f['what']}" for f in fs}

    was, now = prints(r.get("was", [])), prints(r.get("now", []))
    return {"fixed": [was[k] for k in was if k not in now], "still": [now[k] for k in now if k in was],
            "new": [now[k] for k in now if k not in was]}


def kept_runs(paths: list[str], last: int, mode: str) -> list[Path]:
    from .run import RESULTS

    folders = [Path(p) for p in paths] or sorted(p for p in RESULTS.glob(f"{mode}-*") if p.is_dir())[-last:]
    out = []
    for f in folders:
        if (f / "requests.jsonl").exists():
            out.append(f)
        else:
            out.extend(sorted(d for d in f.iterdir() if d.is_dir() and (d / "requests.jsonl").exists()))
    return out


def _worker(kept: str) -> dict:
    from . import run

    run._environment()
    return replay_one(Path(kept))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m e2e replay")
    p.add_argument("runs", nargs="*", help="run folders or kept runs (default: the last --last runs of --mode)")
    p.add_argument("--last", type=int, default=1, help="how many of the latest runs (default 1)")
    p.add_argument("--mode", default="live", choices=["live", "scripted"])
    p.add_argument("--case", action="append", default=[], help="only these cases (ids or prefixes), repeatable")
    p.add_argument("--failed", action="store_true", help="only runs that failed")
    p.add_argument("-j", "--jobs", type=int, default=8)
    args = p.parse_args(argv)
    kept = kept_runs(args.runs, args.last, args.mode)
    if args.case:
        kept = [k for k in kept if any(_name(k)[0].startswith(c) for c in args.case)]
    if args.failed:
        kept = [k for k in kept if (_row(k) or {}).get("status") == "fail"]
    if not kept:
        print("nothing to replay", file=sys.stderr)
        return 2
    print(f"replaying {len(kept)} kept run(s) through keepmum as it is now", flush=True)
    results = []
    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor, as_completed

    with ProcessPoolExecutor(max_workers=args.jobs, mp_context=multiprocessing.get_context("spawn")) as pool:
        futures = [pool.submit(_worker, str(k)) for k in kept]
        for fut in as_completed(futures):
            r = fut.result()
            results.append(r)
            line = f"{r['case']:<40} {r['agent']:<8} #{r['rep']}"
            if "error" in r:
                print(f"? {line}  could not replay: {r['error']}", flush=True)
                continue
            c = compare(r)
            mark = "✗" if c["new"] else ("◌" if c["still"] else ("✓" if c["fixed"] else ("?" if r.get("unjudged") else "·")))
            print(f"{mark} {line}" + ("  (in part)" if r["partial"] else ""), flush=True)
            for what, items in (("new", c["new"]), ("fixed", c["fixed"]), ("still", c["still"]),
                                ("unjudged", [f"{f['cls']}: {f['what']}" for f in r.get("unjudged", [])])):
                for x in items:
                    print(f"      {what:<6} {x[:200]}")
    totals = {k: sum(len(compare(r)[k]) for r in results if "error" not in r) for k in ("new", "fixed", "still")}
    errors = sum("error" in r for r in results)
    unjudged = sum(len(r.get("unjudged", [])) for r in results)
    print(f"\n{len(results)} replayed: {totals['new']} new finding(s), {totals['fixed']} fixed, {totals['still']} still there"
          + (f", {unjudged} the run found that a replay cannot judge" if unjudged else "")
          + (f", {errors} could not replay" if errors else "")
          + ".  ✗ new  ◌ still  ✓ fixed  ? unjudged  · nothing either time")
    return 1 if totals["new"] else 0
