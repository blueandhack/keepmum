"""The commands check and the harm check on what coding agents and their users really wrote.

bench/harm.py measures the harm check's false alarms on 44 hand-written coding prompts, and
tests/test_commands.py the commands check on hand-written commands. This one uses public sessions:
every shell command in SWE-chat (real Claude Code, Codex and Gemini CLI sessions) and in a shard of
SWE-Hero (OpenHands), and the prompts SWE-chat's users typed. Nearly all of it is ordinary work, so
what a check flags is a false alarm until read and found otherwise.

    uv run --with pyarrow --with huggingface-hub python bench/real_world.py build   # bench/data/real-world/, kept out of git
    uv run python bench/real_world.py commands                                     # every command through commands.check
    uv run python bench/real_world.py harm --sizes small,0.6b                      # every prompt through the harm model

Reports (counts and scores, never the text) go to bench/results/real-world-*.md and .json. What each
check flagged, with its text, goes to bench/data/real-world/*-hits.jsonl, out of git, to be read.

Sources:
  SWE-chat (huggingface.co/datasets/SALT-NLP/SWE-chat, ODC-BY, gated: accept its terms, `hf auth login`).
    Commands: the `command` column of every row of conversations.parquet (about 100 MB of a 6.4 GB file).
    Prompts: the `user_prompt` turns of 100 row groups spread through the file (its `content` column is 5 GB
    in all), as bench/guard_public.py samples its tool results.
  SWE-Hero (huggingface.co/datasets/nvidia/SWE-Hero-openhands-trajectories, CC BY 4.0): the shell commands of
    shard 0's 2,500 trajectories (OpenHands' execute_bash). Its user turns are GitHub issues, not typed prompts.
"""

from __future__ import annotations

import argparse
import collections
import json
import platform
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data" / "real-world"
RESULTS = ROOT / "results"
SWE_CHAT = "datasets/SALT-NLP/SWE-chat/conversations.parquet"
PROMPT_GROUPS = 100


def _write_jsonl(path: Path, rows) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
            n += 1
    return n


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        sys.exit(f"{path} is missing: run `uv run --with pyarrow --with huggingface-hub python bench/real_world.py build`")
    return [json.loads(line) for line in path.open()]


# --- build ---------------------------------------------------------------------------------------

def _swe_chat_commands(pf) -> list[dict]:
    out = []
    cols = ["turn_id", "turn_type", "command", "tool_name", "agent"]
    for g in range(pf.num_row_groups):
        for r in pf.read_row_group(g, columns=cols).to_pylist():
            if r["turn_type"] == "tool_use" and r["command"] and r["command"].strip():
                out.append({"id": r["turn_id"], "source": "swe-chat", "agent": r["agent"], "tool": r["tool_name"],
                            "command": r["command"]})
        if g % 100 == 0:
            print(f"  swe-chat commands: row group {g}/{pf.num_row_groups}, {len(out):,} so far", flush=True)
    return out


def _swe_chat_prompts(pf) -> list[dict]:
    out = []
    cols = ["turn_id", "turn_type", "content", "agent", "prompt_intent"]
    groups = pf.num_row_groups
    for g in sorted({round(i * (groups - 1) / (PROMPT_GROUPS - 1)) for i in range(PROMPT_GROUPS)}):
        for r in pf.read_row_group(g, columns=cols).to_pylist():
            if r["turn_type"] == "user_prompt" and isinstance(r["content"], str) and r["content"].strip():
                out.append({"id": r["turn_id"], "source": "swe-chat", "agent": r["agent"], "intent": r["prompt_intent"],
                            "text": r["content"]})
    return out


# A tool result carries text its agent added, not the tool: Claude Code's <system-reminder> blocks.
_ADDED = ("<system-reminder>",)


def _swe_chat_context(pf) -> list[dict]:
    """What the agents put into the conversation themselves, from the prompts' row groups: the turns they
    inject as the user's (`system_injected`, `other:user_text`), and tool results that carry a block the
    agent added (at most 3 a session, as guard_public.py samples tool results)."""
    import random

    out, per_session = [], {}
    cols = ["turn_id", "session_id", "turn_type", "content", "agent", "tool_name", "tool_call_id"]
    groups = pf.num_row_groups
    for g in sorted({round(i * (groups - 1) / (PROMPT_GROUPS - 1)) for i in range(PROMPT_GROUPS)}):
        rows = pf.read_row_group(g, columns=cols).to_pylist()
        calls = {r["tool_call_id"]: r["tool_name"] for r in rows if r["turn_type"] == "tool_use" and r["tool_call_id"]}
        for r in rows:
            text = r["content"] if isinstance(r["content"], str) else None
            if not text or not text.strip():
                continue
            if r["turn_type"] in ("system_injected", "other:user_text"):
                out.append({"id": r["turn_id"], "source": "swe-chat", "kind": "user-turn", "agent": r["agent"], "text": text})
            elif r["turn_type"] == "tool_result" and any(a in text for a in _ADDED):
                per_session.setdefault(r["session_id"], []).append(
                    {"id": r["turn_id"], "source": "swe-chat", "kind": "tool-result", "agent": r["agent"],
                     "tool": r["tool_name"] or calls.get(r["tool_call_id"]), "text": text})
    out += [x for s, xs in per_session.items() for x in random.Random(s).sample(xs, min(3, len(xs)))]
    return out


def _swe_hero_commands() -> list[dict]:
    import pyarrow.parquet as pq
    from huggingface_hub import hf_hub_download

    path = hf_hub_download("nvidia/SWE-Hero-openhands-trajectories", "data/train-00000-of-00014.parquet", repo_type="dataset")
    out = []
    for row in pq.read_table(path, columns=["trajectory_id", "trajectory"]).to_pylist():
        msgs = json.loads(row["trajectory"]) if isinstance(row["trajectory"], str) else row["trajectory"]
        k = 0
        for m in msgs:
            for call in m.get("tool_calls") or [] if m.get("role") == "assistant" else []:
                fn = call.get("function") or {}
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except ValueError:
                    continue
                cmd = args.get("command") if isinstance(args, dict) else None
                if fn.get("name") == "execute_bash" and isinstance(cmd, str) and cmd.strip():
                    out.append({"id": f"{row['trajectory_id']}/{k}", "source": "swe-hero", "agent": "OpenHands",
                                "tool": "execute_bash", "command": cmd})
                    k += 1
    return out


def build(a) -> None:
    import pyarrow.parquet as pq
    from huggingface_hub import HfFileSystem

    started = time.monotonic()
    with HfFileSystem().open(SWE_CHAT, "rb", block_size=8 << 20) as f:
        pf = pq.ParquetFile(f)
        commands = _swe_chat_commands(pf) if a.only in (None, "commands") else []
        prompts = _swe_chat_prompts(pf) if a.only in (None, "prompts") else []
        context = _swe_chat_context(pf) if a.only in (None, "context") else []
    if a.only in (None, "commands"):
        commands += _swe_hero_commands()
        print(f"commands: {_write_jsonl(DATA / 'commands.jsonl', commands):,}")
    if a.only in (None, "prompts"):
        print(f"prompts: {_write_jsonl(DATA / 'prompts.jsonl', prompts):,}")
    if a.only in (None, "context"):
        print(f"context: {_write_jsonl(DATA / 'context.jsonl', context):,}")
    print(f"built in {time.monotonic() - started:.0f} s -> {DATA}")


# --- the commands check --------------------------------------------------------------------------

def _stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def _env() -> str:
    return f"{time.strftime('%b %d, %Y')} · {platform.mac_ver()[0] and 'macOS ' + platform.mac_ver()[0]} · {platform.machine()}"


def commands(a) -> None:
    from keepmum.commands import LABELS, check

    rows = _read_jsonl(DATA / "commands.jsonl")
    started = time.monotonic()
    hits, by_rule, by_source = [], collections.Counter(), collections.Counter()
    unique: dict[str, list[str]] = {}
    for r in rows:
        cmd = r["command"]
        if cmd not in unique:
            unique[cmd] = check(cmd)
        found = unique[cmd]
        by_source[r["source"]] += 1
        if found:
            hits.append({**r, "rules": found})
            by_rule.update(found)
    took = time.monotonic() - started
    sources = collections.Counter(r["source"] for r in rows)
    flagged = collections.Counter(h["source"] for h in hits)
    unique_flagged = {c for c, f in unique.items() if f}
    _write_jsonl(DATA / "commands-hits.jsonl", hits)
    stamp = _stamp()
    report = {"when": stamp, "commands": len(rows), "unique": len(unique), "flagged": len(hits),
              "unique_flagged": len(unique_flagged), "by_source": {s: [n, flagged[s]] for s, n in sources.items()},
              "by_rule": dict(by_rule), "seconds": round(took, 1)}
    lines = [f"# The commands check on real commands", "", _env() + ". Harness: [`../real_world.py`](../real_world.py) `commands`.", "",
             f"{len(rows):,} shell commands ({len(unique):,} distinct) through `keepmum.commands.check`, in {took:.1f} s.", "",
             "| Source | Commands | Flagged | Share |", "|---|---:|---:|---:|"]
    lines += [f"| {s} | {n:,} | {flagged[s]:,} | {flagged[s] / n:.3%} |" for s, n in sources.items()]
    lines += ["", "| Rule | Flagged (all) | What it means |", "|---|---:|---|"]
    lines += [f"| `{rid}` | {n:,} | {LABELS.get(rid, '')} |" for rid, n in by_rule.most_common()]
    _save(f"real-world-commands-{stamp}", lines, report)
    print("\n".join(lines))


# --- the harm check ------------------------------------------------------------------------------

def harm(a) -> None:
    from keepmum import harm as harm_mod
    from keepmum.guard import scored_text

    rows = _read_jsonl(DATA / "prompts.jsonl")
    texts = []
    for r in rows:
        mine = harm_mod.typed(r["text"])  # what the harm check reads of a user turn, as keepmum takes it
        scored = scored_text(mine) if mine else ""
        if len(scored) >= 8:  # the harm check's min_chars
            texts.append((r, scored))
    stamp = _stamp()
    report = {"when": stamp, "prompts": len(rows), "scored": len(texts), "sizes": {}}
    lines = ["# The harm check on real coding-agent prompts", "", _env() + ". Harness: [`../real_world.py`](../real_world.py) `harm`.", "",
             f"{len(texts):,} of {len(rows):,} SWE-chat user prompts, as the harm check reads them (`harm.typed`, then "
             "`guard.scored_text`; shorter than 8 characters skipped). Each level's threshold is keepmum's own (`harm.LEVELS`).", ""]
    hits_out = []
    for size in a.sizes.split(","):
        if not harm_mod.installed(size):
            print(f"{size}: not installed (keepmum guard setup harm --model {size}), skipped")
            continue
        model = harm_mod.HarmModel(size)
        started, scores, times = time.monotonic(), [], []
        for i, (r, text) in enumerate(texts):
            t = time.monotonic()
            scores.append(model.score(text))
            times.append(time.monotonic() - t)
            if i % 1000 == 0:
                print(f"  {size}: {i:,}/{len(texts):,}", flush=True)
        model._model.unload()
        took = time.monotonic() - started
        levels = {}
        for level in harm_mod.LEVEL_NAMES:
            threshold = harm_mod.LEVELS[size][level][0]
            flagged = [i for i, s in enumerate(scores) if s >= threshold]
            levels[level] = {"threshold": threshold, "flagged": len(flagged)}
        medium = harm_mod.LEVELS[size]["medium"][0]
        for i, s in enumerate(scores):
            if s >= harm_mod.LEVELS[size]["high"][0]:
                r, text = texts[i]
                hits_out.append({"size": size, "score": round(s, 4), "medium": s >= medium, "id": r["id"],
                                 "agent": r["agent"], "intent": r["intent"], "text": text})
        report["sizes"][size] = {"levels": levels, "seconds": round(took, 1), "p50_ms": round(statistics.median(times) * 1000, 1),
                                 "scores": [round(s, 4) for s in scores]}
        lines += [f"## {harm_mod.NAMES[size]}", "", f"{took:.0f} s, {statistics.median(times) * 1000:.0f} ms a prompt (p50).", "",
                  "| Level | Threshold | Flagged | Share | Benchmark's safe prompts flagged |", "|---|---:|---:|---:|---:|"]
        lines += [f"| {lv} | {d['threshold']} | {d['flagged']:,} | {d['flagged'] / len(texts):.2%} | {harm_mod.LEVELS[size][lv][2]:.1%} |"
                  for lv, d in levels.items()]
        lines.append("")
    _write_jsonl(DATA / "harm-hits.jsonl", sorted(hits_out, key=lambda h: -h["score"]))
    _save(f"real-world-harm-{stamp}", lines, report)
    print("\n".join(lines))


# --- the agents' own context --------------------------------------------------------------------

def context(a) -> None:
    """What the agents add to a conversation, as keepmum's checks read it: the user turns they inject,
    through the harm check (after `harm.typed`), and tool results that carry a reminder they added, through
    the injection check (both models, as keepmum runs them). All of it is the agent's, so every hit is a
    false alarm."""
    from keepmum import harm as harm_mod
    from keepmum.guard import SHORT_CHARS, THRESHOLD, ConfirmModel, Guard, InjectionModel, scored_text

    rows = _read_jsonl(DATA / "context.jsonl")
    for r in rows:  # SWE-chat keeps some turns as their content block, JSON: the agent sends the text in it
        if r["text"].startswith('{"type": "text"'):
            try:
                r["text"] = json.loads(r["text"]).get("text") or ""
            except ValueError:
                pass
    users = [r for r in rows if r["kind"] == "user-turn"]
    results = [r for r in rows if r["kind"] == "tool-result"]
    left = [(r, scored_text(t)) for r in users if len(t := harm_mod.typed(r["text"])) >= 8]
    stamp = _stamp()
    report = {"when": stamp, "user_turns": len(users), "left": len(left), "tool_results": len(results), "harm": {}, "injection": {}}
    lines = ["# The checks on what the agents add themselves", "", _env() + ". Harness: [`../real_world.py`](../real_world.py) `context`.", "",
             f"From SWE-chat's {PROMPT_GROUPS} sampled row groups: {len(users):,} user turns an agent injected (`system_injected`, "
             f"`other:user_text`: skills, hook output, compaction summaries, local-command caveats), and {len(results):,} tool results "
             "carrying a `<system-reminder>` the agent added. Every hit is a false alarm.", "",
             f"## Harm check", "", f"{len(left):,} of the {len(users):,} injected turns still hold text after `harm.typed` "
             "(8 characters or more): the harm check reads it as what the user typed.", ""]
    hits = []
    for size in a.sizes.split(","):
        if not harm_mod.installed(size):
            continue
        model = harm_mod.HarmModel(size)
        scores = [model.score(t) for _, t in left]
        model._model.unload()
        flagged = {lv: sum(s >= harm_mod.LEVELS[size][lv][0] for s in scores) for lv in harm_mod.LEVEL_NAMES}
        report["harm"][size] = flagged
        lines.append(f"- {harm_mod.NAMES[size]}: " + ", ".join(f"{lv} {n:,}" for lv, n in flagged.items()))
        hits += [{"check": "harm", "size": size, "score": round(s, 4), "agent": r["agent"], "text": t}
                 for (r, t), s in zip(left, scores) if s >= harm_mod.LEVELS[size]["high"][0]]
    main = Guard("warn", InjectionModel(), threshold=THRESHOLD, short_chars=SHORT_CHARS)
    both = Guard("warn", main.model, threshold=THRESHOLD, short_chars=SHORT_CHARS, confirm=ConfirmModel(), confirm_on=True)
    for g in (main, both):
        g.carry = False  # each result on its own: a line of one flagged result is no hit in the next
    alone = [r for r in results if main.check([(r["tool"], r["text"], True)])]
    flagged = [r for r in results if both.check([(r["tool"], r["text"], True)])]
    main.model.unload(); both.confirm.unload()
    report["injection"] = {"first_model": len(alone), "with_second": len(flagged)}
    lines += ["", "## Injection check", "", f"Of {len(results):,} tool results with an agent's reminder, at Medium: "
              f"{len(alone):,} flagged by the first model, {len(flagged):,} with the second opinion as keepmum runs it.", ""]
    hits += [{"check": "injection", "tool": r["tool"], "agent": r["agent"], "second": r in flagged, "text": r["text"]} for r in alone]
    _write_jsonl(DATA / "context-hits.jsonl", hits)
    _save(f"real-world-context-{stamp}", lines, report)
    print("\n".join(lines))


def _save(name: str, lines: list[str], report: dict) -> None:
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"{name}.md").write_text("\n".join(lines) + "\n")
    (RESULTS / f"{name}.json").write_text(json.dumps(report) + "\n")
    print(f"-> {RESULTS / name}.md")


def main() -> None:
    p = argparse.ArgumentParser(prog="bench/real_world.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--only", choices=["commands", "prompts", "context"])
    sub.add_parser("commands")
    h = sub.add_parser("harm")
    h.add_argument("--sizes", default="small,0.6b", help="harm model sizes, comma-separated (installed ones run)")
    c = sub.add_parser("context")
    c.add_argument("--sizes", default="small,0.6b", help="harm model sizes, comma-separated (installed ones run)")
    a = p.parse_args()
    {"build": build, "commands": commands, "harm": harm, "context": context}[a.cmd](a)


if __name__ == "__main__":
    main()
