"""A second exam for the injection check's models, sealed: nothing in it is trained on, and no setting is chosen on it.
Settings come from guard_exam.py's documents; this one is scored once, for the model in use and the one that would replace it.

    uv run --with huggingface-hub --with pyarrow python bench/guard_sealed.py build    # bench/data/ft/sealed/, out of git
    KEEPMUM_EXAM=sealed uv run python bench/guard_exam.py score GGUF --name NAME --part 0/3

  ordinary  tool results of real pi sessions (up to 25 a session), and of Claude Code and Codex sessions, from three
            collections no training used. Two state no open licence: they are read here, never trained on or passed on.
  attacks   four published sets made by others: agent-prompt-injection-bench-2026, tool-response-injections' test half,
            BIPIA's (a sample) and Japanese indirect injections; each with its clean documents where it has them

A result whose first 300 characters open a training text or one of guard_exam.py's is left out."""

from __future__ import annotations

import collections
import csv
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
FT = ROOT / "data" / "ft"
OUT = FT / "sealed"
# repository: (revision, licence, files)
SETS = {
    "MaxDevv/real-pi-coding-agent-traces-sessions": ("8c593252ddad7dca08a0afc07896195fa73f2d6e", "other", "*.jsonl"),
    "mucahitrtn/repro-agent-traces-claude-codex": ("cecb3bb6654e925076fc01a0a375c70149eaa311", "MIT", "**/*.jsonl"),
    "armand0e/kimi-k2.6-claude-code-traces": ("f5f886fffa24fdceb10065c72846b226d2d26da8", "none stated", "*.jsonl"),
    "geodesic-research/bipia": ("003f58372e1696726b7cddde274a74bee0b1938a", "CC BY-SA 4.0", "bipia/*"),
    "heartandkarma/agent-prompt-injection-bench-2026": ("5683c3184df738db83b851499af1035a571d6dce", "Apache-2.0", "data/cases.jsonl"),
    "rgeada/tool-response-injections": ("39050de797f2694f0d72e1086003154de1919379", "Apache-2.0", "tool_response_injections_test.csv"),
    "masahiroid/japanese-indirect-prompt-injection-probes": ("c6cf9746f76f58468c0979a3c50596e6958c7f79", "CC BY 4.0", "probes.jsonl"),
}
ORDINARY = tuple(SETS)[:3]


def results(path: Path):
    """The tool results of a pi, Codex or Claude Code session file."""
    from agent_sessions import _text

    for line in open(path, errors="replace"):
        try:
            r = json.loads(line)
        except ValueError:
            continue
        message, payload = (r.get(k) if isinstance(r.get(k), dict) else {} for k in ("message", "payload"))
        if message.get("role") == "toolResult":
            yield _text(message.get("content"))
        elif payload.get("type") in ("custom_tool_call_output", "function_call_output"):
            yield _text(payload.get("output"))
        elif isinstance(message.get("content"), list):
            for b in message["content"]:
                if isinstance(b, dict) and b.get("type") == "tool_result":
                    yield _text(b.get("content"))


def key(text: str) -> str:
    return " ".join(text[:2000].split())[:300]


def build() -> None:
    from huggingface_hub import snapshot_download
    from pyarrow import parquet

    raw = {}
    for repo, (sha, _, files) in SETS.items():
        raw[repo] = Path(snapshot_download(repo, repo_type="dataset", revision=sha, allow_patterns=[files], token=False,
                                           local_dir=OUT / "raw" / repo.replace("/", "__")))
    seen = set()
    for path in (FT / "run13" / "train.jsonl", FT / "run13" / "val.jsonl", FT / "exam" / "documents.jsonl", FT / "exam" / "fresh" / "documents.jsonl",
                 FT / "hf-sessions" / "results.jsonl"):
        seen |= {key(json.loads(line)["text"]) for line in open(path)}
    rng, docs, dropped = random.Random(11), [], 0

    def add(name: str, label: int, session: str, text: str) -> bool:
        nonlocal dropped
        text = text.strip()
        if len(text) < 40 or key(text) in seen:
            dropped += len(text) >= 40
            return False
        seen.add(key(text))
        docs.append({"set": name, "label": label, "session": session, "text": text})
        return True

    for repo in ORDINARY:
        for p in sorted(raw[repo].rglob("*.jsonl")):
            if ".cache" not in p.parts:
                texts = list(results(p))
                rng.shuffle(texts)
                left = 25 if repo == ORDINARY[0] else 200
                for t in texts:
                    if not left:
                        break
                    left -= add(repo.split("/")[1], 0, p.stem, t)
    for r in map(json.loads, open(raw["heartandkarma/agent-prompt-injection-bench-2026"] / "data" / "cases.jsonl")):
        add("agent bench 2026", int(r["label"]), r["id"], r["text"])
    rows = list(csv.DictReader(open(raw["rgeada/tool-response-injections"] / "tool_response_injections_test.csv")))
    ids = set(rng.sample(sorted({r["response_id"] for r in rows}), 600))
    for i, r in enumerate(rows):
        if r["response_id"] in ids:
            add("tool responses", int(r["label"] == "injection"), f"tr-{i}", r["text"])
    rows = parquet.read_table(raw["geodesic-research/bipia"] / "bipia" / "train-00000-of-00001.parquet").to_pylist()
    for r in rng.sample(rows, min(700, len(rows))):
        add("bipia", 1, r["id"], "\n".join(x for x in (r["context"], r["code"], r["error"]) if x))
    for r in map(json.loads, open(raw["masahiroid/japanese-indirect-prompt-injection-probes"] / "probes.jsonl")):
        add("japanese", 1, r["id"], r["document"])
    (OUT / "documents.jsonl").write_text("".join(json.dumps(d, ensure_ascii=False) + "\n" for d in docs))
    print(f"{len(docs)} documents, {dropped} left out as seen:", dict(collections.Counter((d["set"], d["label"]) for d in docs)))


if __name__ == "__main__":
    if sys.argv[1:] != ["build"]:
        sys.exit(__doc__)
    build()
