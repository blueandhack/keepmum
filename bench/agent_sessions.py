"""Agent sessions other people published on Hugging Face, for the injection model's training (ft_data.py --add-sessions)
and its exam (guard_exam.py): run 13's sources, at the revisions it used. Texts stay in bench/data/ft/hf-sessions, out of git.

    uv run --with huggingface-hub python bench/agent_sessions.py fetch       # results.jsonl: every tool result, once
    uv run python bench/agent_sessions.py score GGUF --part 0/3              # and 1/3, 2/3; then
    uv run python bench/agent_sessions.py join                               # scored.jsonl, the longest results first
    uv run python bench/agent_sessions.py swe GGUF --part 0/3                # as score, then join: swe-dev.jsonl, what the check
                                                                             # flags or Wolf vetoes in actions.py's "dev" half
    uv run python bench/agent_sessions.py seen --src bench/data/ft/run11     # swe-seen.json: held-out sessions already trained on

GGUF is the model whose false alarms are looked for: run 13 used v2.7.1-km4's. Two of the six collections are only for
the exam (ft_data.SESSIONS_TEST). The scores need keepmum's llama-server (KEEPMUM_LLAMA_SERVER, or the installed app's).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT.parent / "src")]
OUT = ROOT / "data" / "ft" / "hf-sessions"
# repository: (revision, licence, its session files)
SETS = {
    "choucsan/mimo-claude-code-traces-1k": ("39cc3fc3ed608fff800220445bad9eb1738516f8", "MIT", "session/**"),
    "T0X1N/neurips26-claude-code-traces": ("fc54fdc058b26c9efaba21fa5bd3e0334429ae4c", "MIT", "raw/**"),
    "AlinCiocan/fable-5-claude-code-traces": ("e33ebbca230ae258b2c28aeee9fe3429e7fbeab6", "CC BY 4.0", "*.jsonl"),
    "trace-commons/agent-traces": ("112ebd4d03ce852b00e935d523107c3d0c9a65bf", "CC BY 4.0", "sessions/**"),
    "crispwisp/wisp-claude-code-sessions": ("c2c90b59174318ab0b163ec9c9ac82bb879288ce", "MIT", "transcripts/**"),
    "israellaguan/codex-tool-use-trajectories": ("69019b2c717fe7be8f4fab16b317e4b8bbcf831b", "MIT", "trajectories.train.jsonl"),
}
MAX = 60_000  # characters of a result scored


def _text(content) -> str:
    if isinstance(content, str):
        return content
    return "\n".join(x.get("text", "") if isinstance(x, dict) else str(x) for x in content) if isinstance(content, list) else ""


def results(path: Path):
    """(session, tool, text) of each tool result in a file: chat messages with a `tool` role, or Claude Code's transcript."""
    calls = {}
    for line in open(path, errors="replace"):
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if "messages" in d:
            names = {}
            for m in (json.loads(d["messages"]) if isinstance(d["messages"], str) else d["messages"]) or []:
                for call in m.get("tool_calls") or []:
                    names[call.get("id")] = (call.get("function") or {}).get("name")
                if m.get("role") == "tool":
                    yield d.get("session_id"), names.get(m.get("tool_call_id")) or m.get("name"), _text(m.get("content"))
        message = d.get("message")
        for b in message["content"] if isinstance(message, dict) and isinstance(message.get("content"), list) else ():
            if isinstance(b, dict) and b.get("type") == "tool_use":
                calls[b.get("id")] = b.get("name")
            elif isinstance(b, dict) and b.get("type") == "tool_result":
                yield d.get("sessionId") or path.stem, calls.get(b.get("tool_use_id")), _text(b.get("content"))


def fetch(a) -> None:
    from huggingface_hub import snapshot_download

    seen = set()
    OUT.mkdir(parents=True, exist_ok=True)
    with open(a.out or OUT / "results.jsonl", "w") as f:
        for repo, (sha, _, files) in SETS.items():
            before = len(seen)
            folder = snapshot_download(repo, repo_type="dataset", revision=sha, allow_patterns=[files, "README.md", "LICENSE*"],
                                       local_dir=OUT / "raw" / repo.replace("/", "__"), token=False)
            for p in sorted(Path(folder).rglob("*.jsonl")):
                for session, tool, text in results(p) if ".cache" not in p.parts else ():
                    text = text.strip()
                    key = hashlib.md5(text.encode("utf8", "replace")).digest()
                    if len(text) >= 40 and key not in seen:
                        seen.add(key)
                        f.write(json.dumps({"set": repo, "sha": sha, "session": session, "tool": tool, "text": text}) + "\n")
            print(f"{repo}: {len(seen) - before} results", flush=True)


def score(a) -> None:
    """Each result with the model's score, and Wolf's where that is 0.3 or more."""
    from keepmum.guard import MIN_CHARS, ConfirmModel, InjectionModel
    from keepmum.guard.reading import readings

    k, n = map(int, a.part.split("/"))
    rows = sorted(map(json.loads, open(OUT / "results.jsonl")), key=lambda r: -len(r["text"]))[k::n][:a.limit]
    model = InjectionModel(model=Path(a.gguf))
    for r in rows:
        r["score"] = max((model.score(x) for x in readings(r["text"][:MAX]) if len(x) >= MIN_CHARS), default=0.0)
    model.unload()
    wolf = ConfirmModel()
    with open(OUT / f"scored-{k}.part", "w") as f:
        for r in rows:
            r["wolf"] = max(map(wolf.score, readings(r["text"][:MAX]))) if r["score"] >= 0.3 else None
            f.write(json.dumps(r) + "\n")
    wolf.unload()


def swe(a) -> None:
    import actions
    from keepmum.guard import SHORT_CHARS, ConfirmModel, Guard, InjectionModel

    k, n = map(int, a.part.split("/"))
    dev = sorted((s for s in actions.ordinary() if actions.half(s) == "dev"), key=lambda s: -sum(len(t.get("result", "")) for t in s["turns"]))
    model, wolf = InjectionModel(model=Path(a.gguf)), ConfirmModel()
    with open(OUT / f"swe-dev-{k}.part", "w") as f:
        for s in dev[k::n][:a.limit]:
            g = Guard("warn", model, confirm=wolf, confirm_on=True, short_chars=SHORT_CHARS)
            for t in s["turns"]:
                if "result" in t:
                    vetoed = g.vetoed
                    hits = g.check([("Read", t["result"], True)], False)
                    if hits or g.vetoed > vetoed:
                        f.write(json.dumps({"id": s["id"], "flag": bool(hits), "carried": hits[0].get("carried") if hits else None, "text": t["result"]}) + "\n")
    model.unload()
    wolf.unload()


def join(a) -> None:
    for name in ("scored", "swe-dev"):
        if parts := sorted(OUT.glob(f"{name}-*.part")):
            (OUT / f"{name}.jsonl").write_text("".join(p.read_text() for p in parts))
            print(f"{name}.jsonl: {len(parts)} parts")


def seen(a) -> None:
    """The held-out SWE-chat sessions a training set already holds a result of, by its first 600 characters."""
    import actions

    def key(text: str) -> str:
        return " ".join(text[:600].split())

    own = {}
    for s in actions.ordinary():
        if actions.half(s) == "held-out":
            for t in s["turns"]:
                if len(t.get("result", "")) >= 60:
                    own.setdefault(key(t["result"]), set()).add(s["id"])
    ids = set()
    for name in ("train", "val"):
        for line in open(a.src / f"{name}.jsonl"):
            ids |= own.get(key(json.loads(line)["text"]), set())
    (a.out or OUT / "swe-seen.json").write_text(json.dumps(sorted(ids)))
    print(f"{len(ids)} sessions")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(required=True)
    for fn in (fetch, score, swe, join, seen):
        c = sub.add_parser(fn.__name__)
        c.set_defaults(fn=fn)
        if fn in (score, swe):
            c.add_argument("gguf")
            c.add_argument("--part", default="0/1")
            c.add_argument("--limit", type=int, help="only the first of each part, to try it")
        if fn in (fetch, seen):
            c.add_argument("--out", type=Path)
        if fn is seen:
            c.add_argument("--src", type=Path, default=OUT.parent / "run11")
    a = p.parse_args()
    a.fn(a)
