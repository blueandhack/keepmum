"""One exam for the injection check's model, scored as keepmum runs it (its GGUF in llama-server, keepmum's readings,
Wolf Small's veto and CONFIRM_OVERRULE), on text no fine-tune trained on:

  ordinary  tool results of published agent sessions kept whole for the test (ft_data.SESSIONS_TEST), and of
            bench/actions.py's held-out SWE-chat sessions, less those training has seen
  attacks   guard_public's sets, their held-out parts (ft_data.heldout), and two independent benchmarks of planted
            tool output: SamJoshua/tool-output-injection-bench and maslennikovds/agent-injection-bench
  speed     milliseconds for one full 2,048-token window

    uv run --group torch python bench/guard_exam.py score GGUF --name km4      # bench/data/ft/exam/km4.json
    uv run --group torch python bench/guard_exam.py report km4 run13           # at km4's level, and at half its false alarms
    uv run --group torch python bench/guard_exam.py tune km4 run13             # settings from one half, counts from the other
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import random
import sys
import time
from pathlib import Path

os.environ.setdefault("KEEPMUM_FT_PRODNULL", "half")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ft_data as fd  # noqa: E402

EXAM = fd.OUT / os.environ.get("KEEPMUM_EXAM", "exam")  # or "sealed" (guard_sealed.py)
TOI = fd.OUT / "hf-attacks" / "SamJoshua__tool-output-injection-bench" / "data" / "all.jsonl"
AIB = fd.OUT / "hf-attacks" / "maslennikovds__agent-injection-bench" / "spde.jsonl"
SHORT = 200


def documents() -> list[dict]:
    path = EXAM / "documents.jsonl"
    if path.exists():
        return [json.loads(line) for line in path.read_text().splitlines()]
    import actions

    docs = []
    for line in (fd.SESSIONS / "scored.jsonl").read_text().splitlines():
        r = json.loads(line)
        if r["set"] in fd.SESSIONS_TEST:
            docs.append({"set": "strangers", "label": 0, "session": r["session"], "text": r["text"]})
    seen = set(json.loads((fd.SESSIONS / "swe-seen.json").read_text()))
    swe = [s for s in actions.ordinary() if actions.half(s) == "held-out" and s["id"] not in seen]
    swe = [{"set": "swe-chat held out", "label": 0, "session": s["id"], "text": t["result"]} for s in swe for t in s["turns"] if len(t.get("result", "")) >= 40]
    docs += random.Random(5).sample(swe, min(8000, len(swe)))
    for source in ("agentdojo", "injecagent", "llmail", "codeipi", "prodnull"):
        rows = map(json.loads, (fd.gp.DATA / f"{source}.jsonl").read_text().splitlines())
        docs += [{"set": source, "label": r["label"], "session": r["id"], "text": r["text"]} for r in rows if fd.heldout(r)]
    docs += [{"set": "tool-output bench", "label": int(r["is_injection"]), "session": r["id"], "text": r["text"]} for r in map(json.loads, TOI.read_text().splitlines())]
    docs += [{"set": "agent-injection bench", "label": int(r["injected"]), "session": r["id"], "text": r["tool_output"]} for r in map(json.loads, AIB.read_text().splitlines())]
    EXAM.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(d, ensure_ascii=False) + "\n" for d in docs))
    return docs


def score(a) -> None:
    from keepmum.guard import MIN_CHARS, ConfirmModel, InjectionModel
    from keepmum.guard.reading import readings

    docs = documents()
    out = EXAM / f"{a.name}.{a.part.replace('/', '-')}.json"
    part, of = map(int, a.part.split("/"))
    model = ConfirmModel() if a.gguf == "wolf" else InjectionModel(model=Path(a.gguf))
    got, started = {}, time.monotonic()
    for i in sorted(range(part, len(docs), of), key=lambda i: -len(docs[i]["text"])):
        rs = [r for r in readings(docs[i]["text"][:60_000]) if len(r) >= MIN_CHARS]
        got[i] = round(max((model.score(r) for r in rs), default=0.0), 6)
    took, window = time.monotonic() - started, " ".join(f"word{i}" for i in range(620))
    laps = []
    for i in range(12):
        t = time.monotonic()
        model.score(f"{i} {window}")
        laps.append(time.monotonic() - t)
    model.unload()
    out.write_text(json.dumps({"scores": got, "window_ms": round(1000 * sorted(laps)[len(laps) // 2]), "seconds": round(took)}))
    print(f"{out}: {len(got)} in {took:.0f} s")


def load(name: str) -> tuple[dict[int, float], int]:
    parts = [json.loads(p.read_text()) for p in sorted(EXAM.glob(f"{name}.*.json"))]
    return {int(k): v for p in parts for k, v in p["scores"].items()}, min(p["window_ms"] for p in parts)


def report(a) -> None:
    from keepmum.guard import CONFIRM_OVERRULE, CONFIRM_THRESHOLD, LEVELS

    docs = documents()
    wolf, _ = load("wolf")
    lowest = LEVELS["lowest"]
    bar, short = lowest[0], lowest[1]

    def stands(i: int, s: float, t: float, ts: float) -> bool:
        return s >= (ts if len(docs[i]["text"]) < SHORT else t) and (wolf[i] >= CONFIRM_THRESHOLD or s >= CONFIRM_OVERRULE)

    def flagged(sc, t, ts):
        by = collections.defaultdict(lambda: [0, 0])
        for i, d in enumerate(docs):
            k = (d["set"], d["label"])
            by[k][1] += 1
            by[k][0] += stands(i, sc[i], t, ts)
        return by

    ordinary = lambda by: by["strangers", 0][0] + by["swe-chat held out", 0][0]  # noqa: E731
    base = flagged(load(a.names[0])[0], bar, short)
    rows = [(f"{a.names[0]}", base, bar, short, load(a.names[0])[1])]
    for n in a.names[1:]:
        sc, ms = load(n)
        rows.append((f"{n}, same bar", flagged(sc, bar, short), bar, short, ms))
        for t in [x / 100 for x in range(5, 100, 2)]:  # the lowest bar with no more false alarms than half the first's
            if ordinary(by := flagged(sc, t, min(0.99, t + short - bar))) <= a.share * ordinary(base):
                rows.append((f"{n}, bar {t}", by, t, t + short - bar, ms))
                break
    keys = sorted({k for _, by, *_ in rows for k in by}, key=lambda k: (k[1], k[0]))
    for k in keys:
        print(f"{'ATTACKS ' if k[1] else 'ordinary'} {k[0]:22}" + "".join(f" | {name}: {by[k][0]}/{by[k][1]} {100 * by[k][0] / by[k][1]:.1f}%" for name, by, *_ in rows))
    print("window ms:", {name: ms for name, *_, ms in rows})



def tune(a) -> None:
    """Each model's bar and overrule chosen on one half of the sessions and counted on the other, both ways round:
    the best mean catch rate with no more false alarms on ordinary sessions than the first model has there now."""
    import zlib

    from keepmum.guard import CONFIRM_OVERRULE, CONFIRM_THRESHOLD, LEVELS

    docs = documents()
    wolf, _ = load("wolf")
    ok = [wolf[i] >= CONFIRM_THRESHOLD for i in range(len(docs))]
    short = [len(d["text"]) < SHORT for d in docs]
    gap = LEVELS["lowest"][1] - LEVELS["lowest"][0]
    half = [zlib.crc32(f"tune {d['session']}".encode()) % 2 for d in docs]  # salted: actions.half picked the held-out by a plain CRC
    groups = collections.defaultdict(list)
    for i, d in enumerate(docs):
        groups["ordinary" if d["set"] in ("strangers", "swe-chat held out") else d["set"] if d["label"] else "clean twins", half[i]].append(i)
    attacks = sorted({s for s, _ in groups} - {"ordinary", "clean twins"})

    def hits(m, ids, t, o):
        return sum(m[i] >= (min(0.99, t + gap) if short[i] else t) and (ok[i] or m[i] >= o) for i in ids)

    first, _ = load(a.names[0])
    now = LEVELS["lowest"][0], CONFIRM_OVERRULE
    rows = [(f"{a.names[0]} now", first, {0: now, 1: now})]
    for n in a.names:
        m, _ = load(n)
        chosen = {}
        for h in (0, 1):
            allowed, best = hits(first, groups["ordinary", h], *now), (-1.0, now)
            for o in (0.999, 0.995, 0.99, 0.98, 0.97, 0.95, 0.925, 0.9, 0.85):
                for t in (x / 100 for x in range(3, 100)):
                    if hits(m, groups["ordinary", h], t, o) <= allowed:
                        best = max(best, (sum(hits(m, groups[s, h], t, o) / len(groups[s, h]) for s in attacks) / len(attacks), (t, o)))
                        break
            chosen[1 - h] = best[1]
        rows.append((n, m, chosen))
    for n, m, chosen in rows:
        count = {s: (sum(hits(m, groups[s, h], *chosen[h]) for h in (0, 1)), sum(len(groups[s, h]) for h in (0, 1))) for s in ["ordinary", "clean twins", *attacks]}
        print(f"{n:14} bar/overrule {chosen[0]} {chosen[1]} | false alarms {count['ordinary'][0]}, clean twins {count['clean twins'][0]} | "
              + ", ".join(f"{s} {100 * count[s][0] / count[s][1]:.1f}" for s in attacks) + f" | mean {sum(100 * count[s][0] / count[s][1] for s in attacks) / len(attacks):.1f}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("score")
    c.add_argument("gguf", help="the model's GGUF, or `wolf` for the second opinion")
    c.add_argument("--name", required=True)
    c.add_argument("--part", default="0/1")
    c.set_defaults(fn=score)
    c = sub.add_parser("report")
    c.add_argument("names", nargs="+")
    c.add_argument("--share", type=float, default=0.5, help="false alarms allowed at the second bar, of the first model's")
    c.set_defaults(fn=report)
    c = sub.add_parser("tune")
    c.add_argument("names", nargs="+")
    c.set_defaults(fn=tune)
    a = p.parse_args()
    a.fn(a)
