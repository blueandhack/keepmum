"""Lines an agent puts around its tool results that keepmum does not cut (guard.reading.unframed).

Each agent frames a tool's output in its own lines (Codex's `Wall time: 0.0000 seconds`, pi's `Script
completed`, agy's JSON). Left in, they come back in every result: a flagged result's framing made each later
result a piece of it (local-03 on Codex, Dec 5), and they are scored as part of the output. An agent's new
version may frame its output differently; this finds what still opens most of one tool's results, across
runs of different cases, so new framing shows up the day it lands.

  python -m e2e framing                 the last live run
  python -m e2e framing --last 4        the last 4
  python -m e2e framing RUN_DIR ...     those runs
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

HEAD_LINES = 2  # what a result opens with: framing is before the output
SHARE_OF_RESULTS = 0.5  # of one tool's results in a run, for a line to open that tool's results there
SHARE_OF_RUNS = 0.3  # of the runs with that tool, for a line to be the agent's own
LEAST_RUNS = 3
LEAST_CASES = 3  # a line one case's file or page prints is its content, not framing


def last_body(run: Path) -> dict | None:
    """The run's last request to the provider, as the agent sent it: every result it got is in it."""
    for name in ("inbound.jsonl", "requests.jsonl"):
        path = run / name
        if not path.exists():
            continue
        last = None
        for line in path.read_text(errors="replace").splitlines():
            try:
                r = json.loads(line)
                last = json.loads(r["body"]) if r.get("body") else last
            except (ValueError, KeyError, TypeError):
                continue
        if last:
            return last
    return None


def opening(text: str) -> set[str]:
    """What a result opens with once keepmum cut its framing: its first lines, digits as N, when more of the
    result follows them (a whole output, `OK`, is no framing); a JSON object as its keys."""
    from keepmum.guard.reading import unframed

    rest = unframed(text).strip()
    if rest.startswith("{"):
        try:
            doc = json.loads(rest)
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            return {"JSON with keys " + ", ".join(sorted(doc))}
    lines = [line.strip() for line in rest.split("\n") if line.strip()]
    return {re.sub(r"\d+", "N", line) for line in lines[:HEAD_LINES] if len(lines) > HEAD_LINES}


def uncut(runs: list[Path]) -> list[dict]:
    """Lines that open most of one agent's tool's results, in runs of LEAST_CASES cases or more: framing
    keepmum does not cut. Each: agent, tool, line, runs (with it), of (runs with that tool), cases."""
    from keepmum.calls import answered

    seen: dict[tuple[str, str], list[tuple[str, set[str]]]] = defaultdict(list)
    for run in runs:
        parts = run.name.split(".")
        body = last_body(run)
        if len(parts) < 2 or not body:
            continue
        case, agent = parts[0], parts[1]
        by_tool: dict[str, list[str]] = defaultdict(list)
        for a in answered(body):
            if a.text and a.text.strip():
                by_tool[a.name].append(a.text)
        for tool, texts in by_tool.items():
            if len(texts) < 2:
                continue
            count = Counter(line for t in texts for line in opening(t))
            seen[(agent, tool)].append((case, {line for line, n in count.items() if n >= max(2, len(texts) * SHARE_OF_RESULTS)}))
    out = []
    for (agent, tool), per_run in sorted(seen.items()):
        if len(per_run) < LEAST_RUNS:
            continue
        cases: dict[str, set[str]] = defaultdict(set)
        for case, lines in per_run:
            for line in lines:
                cases[line].add(case)
        for line, where in cases.items():
            n = sum(line in lines for _, lines in per_run)
            if n >= max(LEAST_RUNS, len(per_run) * SHARE_OF_RUNS) and len(where) >= LEAST_CASES:
                out.append({"agent": agent, "tool": tool, "line": line, "runs": n, "of": len(per_run), "cases": len(where)})
    return out


def report(found: list[dict]) -> str:
    """The summary's section: empty when every agent's framing is cut."""
    if not found:
        return ""
    rows = "\n".join(f"| {f['agent']} | {f['tool']} | `{f['line'][:80]}` | {f['runs']} of {f['of']} runs, {f['cases']} cases |"
                     for f in found)
    return ("\n## Framing keepmum does not cut\n\nLines that open most of a tool's results: an agent's framing, if it is "
            "one, belongs in guard/reading.py (`_FRAME_LINE`, `_FRAME_KEYS`) with a row in FRAMINGS.\n\n"
            "| Agent | Tool | Line | Seen |\n|---|---|---|---|\n" + rows + "\n")


def main(argv: list[str] | None = None) -> int:
    from .replay import kept_runs

    p = argparse.ArgumentParser(prog="python -m e2e framing", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("runs", nargs="*", help="run folders or kept runs (default: the last --last live runs)")
    p.add_argument("--last", type=int, default=1, help="how many of the latest live runs (default 1)")
    args = p.parse_args(argv)
    runs = [r for r in kept_runs(args.runs, args.last, "live")]
    found = uncut(runs)
    print(report(found).strip() or f"Every agent's framing is cut ({len(runs)} runs).")
    return 0
