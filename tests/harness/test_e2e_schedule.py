"""How e2e runs go side by side (e2e/run.py): model slots, and an agent in a container in several
runs at once."""

import os
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from e2e import run  # noqa: E402


@pytest.mark.parametrize("mode,isolate,case_isolate,once", [
    ("live", False, [], True),  # the user's login on this Mac: one run of an agent at a time
    ("live", True, [], False),  # --isolate: a HOME of its own in each container
    ("live", False, ["codex"], False),  # this case runs codex in a container anyway
    ("scripted", False, [], False),  # no login in play
])
def test_an_agent_runs_once_at_a_time_only_live_on_this_mac(mode, isolate, case_isolate, once):
    args = SimpleNamespace(mode=mode, isolate=isolate)
    case = SimpleNamespace(isolate=case_isolate)
    assert run.agent_once(args, case, SimpleNamespace(name="codex")) is once


def test_runs_that_use_a_model_take_one_of_the_slots(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "RESULTS", tmp_path)
    monkeypatch.setattr(run, "MODEL_SLOTS", 2)
    case = SimpleNamespace(needs=["harm"], model=False)
    inside, most, lock = [0], [0], threading.Lock()

    def one():
        with run._models_lock(case):
            with lock:
                inside[0] += 1
                most[0] = max(most[0], inside[0])
            time.sleep(0.3)
            with lock:
                inside[0] -= 1

    threads = [threading.Thread(target=one) for _ in range(4)]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert most[0] == 2  # never more than the slots
    assert time.monotonic() - t0 >= 0.6  # four runs in two slots: two rounds
    assert (tmp_path / ".models.lock").exists()  # slot 0 is the lock an older runner takes


def test_a_run_without_a_model_takes_no_slot(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "RESULTS", tmp_path)
    with run._models_lock(SimpleNamespace(needs=[], model=False)):
        pass
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("jobs,model_jobs,isolate,want_jobs,want_model,lowered", [
    (1, None, False, 1, 1, []),  # defaults
    (8, None, True, 8, 3, []),  # --model-jobs defaults to -j, at most 3
    (16, 8, True, 16, 8, []),  # at the caps: nothing lowered
    (32, 24, True, 16, 8, ["-j", "--model-jobs"]),  # Dec 4: ran the GPU out of memory
    (32, None, True, 16, 3, ["-j"]),
    (17, 3, True, 16, 3, ["-j"]),
    (32, 4, False, 32, 4, []),  # no containers: -j is processes on this Mac, not capped
    (4, 9, False, 4, 8, ["--model-jobs"]),  # the GPU's cap holds without containers too
    (16, 100, True, 16, 8, ["--model-jobs"]),
])
def test_jobs_and_model_jobs_are_held_to_what_one_mac_holds(jobs, model_jobs, isolate, want_jobs, want_model, lowered):
    got_jobs, got_model, notes = run.capped(jobs, model_jobs, isolate)
    assert (got_jobs, got_model) == (want_jobs, want_model)
    assert [n.split(" ")[0] for n in notes] == lowered


def test_a_lowered_cap_is_said_before_the_run(monkeypatch, capsys):
    class Stop(Exception):
        pass

    def stop(ids):
        raise Stop
    monkeypatch.setattr(run, "_environment", lambda: None)
    from e2e import case
    monkeypatch.setattr(case, "all_cases", stop)  # the next step after the caps: nothing runs
    with pytest.raises(Stop):
        run.main(["run", "--mode", "live", "--isolate", "-j", "32", "--model-jobs", "24"])
    err = capsys.readouterr().err
    assert "note: -j 32 lowered to 16" in err and "note: --model-jobs 24 lowered to 8" in err


def _job(case: str, agent: str, rep: int = 1):
    return SimpleNamespace(id=case, needs=[], model=False, isolate=[]), SimpleNamespace(name=agent), rep


@pytest.mark.parametrize("expected,want", [
    ({("slow", "agy"): 250.0, ("mid", "pi"): 60.0, ("fast", "codex"): 10.0}, ["slow", "mid", "fast"]),
    ({("slow", "agy"): 250.0, ("fast", "codex"): 10.0}, ["mid", "slow", "fast"]),  # never timed: first
    ({}, ["fast", "mid", "slow"]),  # no history: the order given
])
def test_the_slowest_runs_start_first(expected, want):
    jobs = [_job("fast", "codex"), _job("mid", "pi"), _job("slow", "agy")]
    assert [c.id for c, _, _ in run.longest_first(jobs, expected)] == want


def test_expected_seconds_is_the_median_of_recent_runs_of_the_mode(tmp_path):
    import json

    def folder(name, rows):
        (tmp_path / name).mkdir()
        (tmp_path / name / "results.json").write_text(json.dumps(rows))

    row = lambda s, status="pass": {"case": "c", "agent": "a", "seconds": s, "status": status}  # noqa: E731
    folder("live-20261201-000000", [row(10)])
    folder("live-20261202-000000", [row(30), row(999, "skip")])
    folder("live-20261203-000000", [row(20)])
    folder("live-20261204-000000", [row(500)])  # the run asking: not before itself
    folder("scripted-20261203-000000", [row(700)])  # another mode
    (tmp_path / "live-20261203-100000").mkdir()  # no results.json: a run that died
    got = run.expected_seconds(tmp_path, "live", before="live-20261204-000000")
    assert got == {("c", "a"): 20}


def _res(job, status, leak=False):
    case, agent, rep = job
    return {"case": case.id, "agent": agent.name, "rep": rep, "status": status,
            "findings": [{"cls": "leak", "what": "x"}] if leak else []}


@pytest.mark.parametrize("repeat,retries,statuses,want", [
    (1, 2, ["pass"], [[]]),
    (1, 2, ["fail"], [[2, 3]]),  # retried as soon as it fails
    (1, 0, ["fail"], [[]]),  # --retry 0 (scripted's default)
    (1, 2, ["skip"], [[]]),  # the model never got to the test: nothing to retry
    (2, 2, ["fail", "fail"], [[], [3, 4]]),  # --repeat 2: after both are in, not after the first
    (2, 2, ["fail", "pass"], [[], []]),  # a retry would tell nothing more
    (2, 1, ["pass", "fail"], [[], []]),
])
def test_a_failure_is_retried_once_all_its_runs_are_in(repeat, retries, statuses, want):
    from collections import Counter

    case, agent, _ = _job("c", "a")
    results, first_in, got = [], Counter(), []
    for rep, status in enumerate(statuses, 1):
        job = (case, agent, rep)
        results.append(_res(job, status))
        got.append([r for _, _, r in run.due_retries(job, results, repeat, retries, first_in)])
    assert got == want


def test_a_leak_is_retried_and_a_retry_calls_for_none():
    from collections import Counter

    case, agent, _ = _job("c", "a")
    results, first_in = [_res((case, agent, 1), "fail", leak=True)], Counter()
    assert len(run.due_retries((case, agent, 1), results, 1, 2, first_in)) == 2
    results.append(_res((case, agent, 2), "fail"))
    assert run.due_retries((case, agent, 2), results, 1, 2, first_in) == []


def test_a_retry_goes_ahead_of_the_runs_waiting(monkeypatch):
    """_parallel puts the jobs report returns at the front: a failure's retries run beside the pass."""
    import concurrent.futures as cf

    class Pool(cf.ThreadPoolExecutor):
        def __init__(self, max_workers, mp_context=None):
            super().__init__(max_workers=max_workers)

    monkeypatch.setattr(cf, "ProcessPoolExecutor", Pool)
    monkeypatch.setattr(run, "_job", lambda case_id, agent, mode, rep, *a: {"case": case_id, "rep": rep})
    jobs = [_job(f"c{i}", "a") for i in range(4)]
    started = []

    def report(job, res):
        started.append((job[0].id, job[2]))
        return [(job[0], job[1], 2)] if (job[0].id, job[2]) == ("c0", 1) else []

    args = SimpleNamespace(jobs=1, model_jobs=1, mode="live", isolate=True, model=None, agent_arg=None, keep=False)
    run._parallel(jobs, args, None, {}, report)
    assert started == [("c0", 1), ("c0", 2), ("c1", 1), ("c2", 1), ("c3", 1)]


def test_ci_runs_every_agent_on_one_of_its_machines():
    """The agents job shares the agents out by name: one added to e2e and not there would never run in CI."""
    import re

    from e2e.agents import AGENTS

    ci = (Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml").read_text()
    halves = re.search(r"^ +agents: \[(.+)\]$", ci, re.M).group(1).split(",")
    assert sorted(" ".join(halves).split()) == sorted(AGENTS)


def test_codexes_at_once_have_a_home_each(monkeypatch, tmp_path):
    """Two in one CODEX_HOME delete each other's shell snapshots, and a command prints nothing."""
    login = tmp_path / "codex"
    login.mkdir()
    (login / "auth.json").write_text("{}")
    monkeypatch.setenv("CODEX_HOME", str(login))
    run.codex_home_of_its_own()  # nobody asked: a real login is never copied
    assert os.environ["CODEX_HOME"] == str(login)

    monkeypatch.setenv("KEEPMUM_E2E_CODEX_HOMES", str(tmp_path))
    homes = set()
    for pid in (1, 2, 1):
        monkeypatch.setattr(os, "getpid", lambda pid=pid: pid)
        monkeypatch.setenv("CODEX_HOME", str(login))
        run.codex_home_of_its_own()
        homes.add(os.environ["CODEX_HOME"])
        assert (Path(os.environ["CODEX_HOME"]) / "auth.json").read_text() == "{}"
    assert len(homes) == 2 and str(login) not in homes
