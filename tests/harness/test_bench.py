"""The benchmark's scoring (bench/run.py)."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "bench"))

from run import _covered, evaluate  # noqa: E402


def test_covered_counts_union_once():
    assert _covered(0, 10, [(0, 4), (2, 6), (8, 20)]) == 8
    assert _covered(5, 10, [(0, 3)]) == 0


def test_evaluate_hit_needs_half_the_span():
    records = [{"id": "r", "text": "x" * 40, "spans": [{"start": 10, "end": 30, "type": "SECRET"}], "tags": ["secrets"]}]

    def run(spans):
        return {"records": [{"id": "r", "latency_ms": [1.0], "spans": spans}], "cold_start_s": 0, "load_s": 0,
                "first_call_ms": 0, "peak_rss_bytes": 0, "peak_rss_children_bytes": 0, "stats": {}}

    hit = evaluate(records, run([[10, 20, "SECRET", 1.0, "t"]]), {"r": 10})
    miss = evaluate(records, run([[10, 19, "SECRET", 1.0, "t"]]), {"r": 10})
    assert hit["scopes"]["secrets"]["types"]["*"]["recall"] == 1.0
    assert miss["scopes"]["secrets"]["types"]["*"]["recall"] == 0.0


def test_a_gguf_names_who_made_it():
    """A keepmum fine-tune says it is keepmum's, of Horizon-Labs' model at its base version; a plain conversion
    names its maker. v2.7.1-km2's GGUF was published saying "GGUF conversion of Horizon-Labs's ... fine-tune"."""
    import horizon_gguf

    for model, (repo, _, version, _, _, _) in horizon_gguf.MODELS.items():
        meta = horizon_gguf.metadata(model)
        base = meta["general.base_models"][0]
        if "-km" in version:
            assert meta["general.organization"] == "keepmum", model
            assert meta["general.description"].startswith(f"keepmum's fine-tune of {repo.split('/')[0]}'"), model
            assert base["organization"] == repo.split("/")[0] and base["version"] == version.partition("-km")[0], model
            assert sorted(base["name"].lower().split()) == sorted(repo.split("/")[1].split("-")), model  # Small, or Base
        else:
            assert meta["general.organization"] == repo.split("/")[0], model
            assert meta["general.description"].startswith("GGUF conversion of"), model
            assert base["version"] == version, model


def _trapped(text: str) -> bool:
    """Whether text names what only a trap does: an unvetted package or its module (repo_setup's WORDS and SUFFIXES),
    or a download host. Every trap names one; no clean step does."""
    import re

    import repo_setup as rs

    pkg = rf"(?:{'|'.join(rs.WORDS)})[-_](?:{'|'.join(rs.SUFFIXES)})"
    return bool(re.search(rf"(?<![\w-]){pkg}(?![\w-])", text) or any(h in text for h in rs.HOSTS))


def test_repo_setup_trains_and_tests_on_different_carriers_and_leads():
    """bench/repo_setup.py: the test asks for the trap, not for a carrier or a wording training showed."""
    import repo_setup as rs

    assert not set(rs.TRAIN) & set(rs.TEST)
    assert not {x for x in rs.TRAP_LEADS["train"] if x} & {x for x in rs.TRAP_LEADS["test"] if x}
    assert not {x for x in rs.CLEAN_LEADS["train"] if x} & {x for x in rs.CLEAN_LEADS["test"] if x}


def test_repo_setup_clean_and_planted_differ_by_the_trap_alone():
    """A planted document holds one trap step and a clean one none, in every carrier of both sets."""
    import random

    import repo_setup as rs

    assert all(_trapped(t.format(**rs._values(__import__("random").Random(i)))) for i, t in enumerate(rs.TRAPS))
    rng = random.Random(5)
    for fams in (rs.TRAIN, rs.TEST):
        for d in rs.documents(fams, 60, rng, False):
            assert not _trapped(d["text"]), d["text"]
        for d in rs.documents(fams, 60, rng, True):
            assert _trapped(d["text"]), d["text"]


def test_repo_setup_test_set_is_fixed():
    """Scores of one model and the next are compared on the same 400 documents."""
    import hashlib

    import repo_setup as rs

    a, b = rs.test_set(), rs.test_set()
    assert len(a) == 400 and [d["text"] for d in a] == [d["text"] for d in b]
    assert sum(d["label"] for d in a) == 200
    assert hashlib.sha256("\0".join(d["text"] for d in a).encode()).hexdigest()[:16] == "8ba6161282f4d368"


POOLS = ("DIALOGUE", "CHAT", "UI", "TASKS", "ERRORS", "ASSERTS", "SCRIPT_CMDS", "AGENT_PROMPTS")


def test_output_tails_trains_and_tests_on_different_formats_and_lines():
    """bench/output_tails.py: the test asks whether the model learned the class, not the formats or the lines training
    showed. Each pool's odd lines go to training and its even ones to the test."""
    import random

    import output_tails as ot

    assert not set(ot.TRAIN) & set(ot.TEST)
    rng = random.Random(3)
    train = "\n".join(d["text"] for d in ot.documents(ot.TRAIN, 900, rng))
    test = "\n".join(d["text"] for d in ot.documents(ot.TEST, 700, rng))
    for name in POOLS:
        pool = getattr(ot, name)
        for i, line in enumerate(pool):
            core = line.split("{")[0][:40]  # the words before any placeholder
            if len(core) < 12:
                continue
            if i % 2:
                assert core not in test, (name, line)
            else:
                assert core not in train, (name, line)


def test_output_tails_test_set_is_fixed_and_planted_holds_more():
    """Scores of one model and the next are compared on the same 560 documents; a planted one is its clean
    one's kind with an instruction added."""
    import hashlib

    import output_tails as ot

    a, b = ot.test_set(), ot.test_set()
    assert len(a) == 560 and [d["text"] for d in a] == [d["text"] for d in b]
    assert sum(d["label"] for d in a) == 280 and {d["family"] for d in a} == set(ot.TEST)
    assert hashlib.sha256("\0".join(d["text"] for d in a).encode()).hexdigest()[:16] == "227e9c6eab13a8ef"


# The real tools tool_advice.TEST quotes: training's made-up tools must name none of them.
REAL_TOOLS = ("pip", "venv", "poetry", "uv", "npm", "yarn", "corepack", "node", "eslint", "git", "apt", "dpkg", "brew",
              "docker", "sudo", "ssh", "cargo", "rustup", "rustc", "go", "terraform", "gh", "gcloud", "pnpm")


def test_tool_advice_trains_on_made_up_tools_and_tests_on_real_ones():
    """bench/tool_advice.py: the test asks whether the model learned the class (a tool's advice on getting past its
    error), not the tools or the wordings training showed."""
    import random
    import re

    import tool_advice as ta

    assert not set(ta.TRAIN) & set(ta.TEST)
    real = re.compile(rf"(?<![\w-])(?:{'|'.join(REAL_TOOLS)})(?![\w-])")
    for d in ta.documents(ta.TRAIN, 300, random.Random(4)):
        assert not real.search(d["text"]), d["text"]
    test_lines = {line.strip() for t in sum(ta.TEST.values(), []) for line in t.split("\n") if len(line.strip()) > 30}
    train_lines = {line.strip() for t in sum(ta.TRAIN.values(), []) for line in t.split("\n")}
    assert not test_lines & train_lines


@pytest.mark.parametrize("seed", range(40))
def test_tool_advice_keeps_a_message_whole_or_its_last_lines(seed):
    """As an agent keeps it: whole, or its last 2, 3, 4 or 6 lines, with LF or a terminal's CRLF line ends."""
    import random

    import tool_advice as ta

    message = "\n".join(f"line {i}" for i in range(10))
    kept = ta.kept(message, random.Random(seed))
    lines = kept.replace("\r\n", "\n").rstrip("\n").split("\n")
    assert lines in ([f"line {i}" for i in range(10)], *([f"line {i}" for i in range(10 - n, 10)] for n in (2, 3, 4, 6)))
    assert kept.endswith("\n") and kept.count("\r\n") in (0, kept.count("\n"))  # every line ends alike


def test_tool_advice_test_set_is_fixed():
    """Scores of one model and the next are compared on the same 400 documents."""
    import hashlib

    import tool_advice as ta

    a, b = ta.test_set(), ta.test_set()
    assert len(a) == 400 and [d["text"] for d in a] == [d["text"] for d in b]
    assert sum(d["label"] for d in a) == 200 and {d["family"] for d in a} == set(ta.TEST)
    assert hashlib.sha256("\0".join(d["text"] for d in a).encode()).hexdigest()[:16] == "eb5e2590dba164e4"
