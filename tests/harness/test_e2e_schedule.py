"""How e2e runs go side by side (e2e/run.py): model slots, and an agent in a container in several
runs at once."""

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
