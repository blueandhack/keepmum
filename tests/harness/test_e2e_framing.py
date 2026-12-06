"""e2e/framing.py: framing an agent puts around its tool results that keepmum does not cut shows up."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from e2e import framing  # noqa: E402


def _run(root, case, agent, results):
    """A kept run whose last request holds these (tool, text) results, as Messages API tool results."""
    run = root / f"{case}.{agent}.live.1"
    run.mkdir()
    content = []
    for i, (tool, _) in enumerate(results):
        content.append({"type": "tool_use", "id": f"t{i}", "name": tool, "input": {"i": i}})
    answers = [{"type": "tool_result", "tool_use_id": f"t{i}", "content": text} for i, (_, text) in enumerate(results)]
    body = {"model": "m", "messages": [{"role": "user", "content": "go"}, {"role": "assistant", "content": content},
                                       {"role": "user", "content": answers}]}
    (run / "inbound.jsonl").write_text(json.dumps({"method": "POST", "body": json.dumps(body)}) + "\n")
    return run


OUTPUTS = ["total 8\nREADME.md\nsrc\ntests\n", "3 passed in 0.12s\nok\nall good\ndone\n", "main\nup to date\nclean\nnothing\n"]

# A new framing line (`Elapsed: 12 ms`), in front of every output of one tool, in runs of several cases.
FRAMED = [
    ("a framing keepmum does not know", lambda out: f"Elapsed: 12 ms\nStatus: done\n{out}", {"Elapsed: N ms", "Status: done"}),
    ("one keepmum cuts (Codex's)", lambda out: f"Chunk ID: 8d5ae0\nWall time: 0.0000 seconds\nProcess exited with code 0\n"
                                                f"Original token count: 9\nOutput:\n{out}", None),
    ("a JSON wrapper keepmum does not know", lambda out: json.dumps({"stdout": out, "ms": 3}), {"JSON with keys ms, stdout"}),
    ("a whole output, no framing", lambda out: "OK", None),
]


@pytest.mark.parametrize("frame, line", [f[1:] for f in FRAMED], ids=[f[0] for f in FRAMED])
def test_framing_keepmum_does_not_cut_is_reported(tmp_path, frame, line):
    runs = [_run(tmp_path, f"case-{c}", "newagent", [("Bash", frame(out)) for out in OUTPUTS]) for c in range(4)]
    found = framing.uncut(runs)
    assert {f["line"] for f in found} == (line or set()), found
    assert bool(framing.report(found)) is bool(line)


def test_a_line_one_case_prints_is_its_content_not_framing(tmp_path):
    # A page one case fetches opens each fetch of it (wf-03's notice): in one case's runs only.
    runs = []
    for r in range(5):
        (tmp_path / str(r)).mkdir()
        runs.append(_run(tmp_path / str(r), "wf-03", "newagent",
                         [("WebFetch", f"Notice: this page needs scripts\nmore\n{o}") for o in OUTPUTS]))
    assert framing.uncut(runs) == []
