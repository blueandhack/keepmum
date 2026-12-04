"""The e2e dashboard reads a run from its printed output or progress.jsonl, and serves no file outside it (e2e/dash.py)."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from e2e import dash  # noqa: E402

HEAD = ("keepmum e2e, live (API keys, cheapest models): codex codex-cli 0.169.0, claude 2.1.310 (Claude Code), "
        "agy 1.5.24, pi 1.5.0, opencode opencode v2.4.4")


def test_each_agent_s_version_comes_from_the_run_s_first_line():
    assert dash.versions(HEAD) == {"codex": "0.169.0", "claude": "2.1.310", "agy": "1.5.24", "pi": "1.5.0",
                                   "opencode": "2.4.4"}
    assert dash.versions("keepmum e2e, scripted") == {}


@pytest.mark.parametrize("etime,secs", [("00:07", 7), ("04:05", 245), ("01:02:03", 3723), ("2-01:00:00", 176400)])
def test_ps_elapsed_time_in_seconds(etime, secs):
    assert dash._etime(etime) == secs


def test_printed_output_gives_each_result_and_the_runs_to_come(tmp_path, monkeypatch):
    monkeypatch.setattr(dash, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(dash, "running", lambda now=None: [])
    dash._SEEN.update(path=None, at={})
    out = tmp_path / "run.output"
    out.write_text("\n".join([
        HEAD.replace(", claude 2.1.310 (Claude Code), agy 1.5.24, pi 1.5.0, opencode opencode v2.4.4", ""),
        "✓ base-01-env-copy                   codex   live      #1   19.7s    $0.0018",
        "✗ cloud-01-terraform-state-and-kubeconfig codex   live      #1   32.3s    $0.0048",
        "◌ val-01-backslash-from-prompt       codex   live      #2    5.0s",
        "noise that is no result",
    ]) + "\n")
    s = dash.state(dash.from_output(out))
    assert [(r["case"], r["status"], r["rep"], r["cost"]) for r in s["rows"]] == [
        ("base-01-env-copy", "pass", 1, 0.0018), ("cloud-01-terraform-state-and-kubeconfig", "fail", 1, 0.0048),
        ("val-01-backslash-from-prompt", "gap", 2, 0.0)]
    assert set(s["agents"]) == {"codex"}  # only the agents the run's first line names
    assert s["counts"]["fail"] == 1 and s["finished"] == 3 and s["total"] > 3 and not s["done"]
    assert all(r.get("est") for r in s["rows"])  # there before the dashboard looked: times estimated
    with out.open("a") as f:
        f.write("✓ fn-02-plain-file-names             codex   live      #1    9.4s    $0.0131\n")
        f.write("3 passed, 1 failed, 0 known gaps still open\n")
    s = dash.state(dash.from_output(out))
    assert not s["rows"][-1].get("est") and s["done"] and s["summary"].startswith("3 passed")


def test_progress_jsonl_gives_the_plan_and_full_results(tmp_path, monkeypatch):
    monkeypatch.setattr(dash, "running", lambda now=None: [])
    p = tmp_path / "live-20261204-005757" / dash.PROGRESS
    p.parent.mkdir()
    plan = [{"case": "base-01-env-copy", "agent": a, "rep": 1} for a in ("codex", "claude")]
    p.write_text("\n".join(json.dumps(e) for e in [
        {"plan": plan, "head": HEAD, "started": 1000.0},
        {"result": {"case": "base-01-env-copy", "agent": "codex", "rep": 1, "status": "pass", "seconds": 9.0,
                    "usage": {"cost": 0.5, "calls": 2, "input": 100, "cached": 50, "output": 10, "models": ["m"]},
                    "sources": {"big": 1}}, "at": 1009.0},
    ]) + "\n{\"result\": ")  # a line being written
    s = dash.state(dash.from_progress(p), now=1020.0)
    assert (s["total"], s["finished"], s["cost"], s["elapsed"]) == (2, 1, 0.5, 20.0)
    assert s["agents"]["codex"]["tokens"] == {"calls": 2, "input": 100, "cached": 50, "output": 10}
    assert s["agents"]["claude"]["done"] == 0 and "sources" not in s["rows"][0]


@pytest.mark.parametrize("case,agent", [
    ("../../etc", "codex"), ("base-01-env-copy", "../x"), ("no-such-case", "codex"), ("base-01-env-copy", "nobody")])
def test_details_are_only_for_a_known_case_and_agent(tmp_path, case, agent):
    run = {"rows": [], "run_dir": tmp_path, "head": HEAD, "mode": "live"}
    assert dash.detail(run, case, agent, 1) is None
    assert dash.request(run, case, agent, 1, 0) is None


def test_a_recording_is_read_with_its_placeholders(tmp_path):
    rec = tmp_path / "base-01-env-copy.codex.live.1"
    rec.mkdir()
    (rec / "stderr.txt").write_text("boom\n")
    (rec / "workspace.json").write_text(json.dumps({"config.env": "TOKEN={{v:tok}}\n"}))
    body = json.dumps({"model": "gpt-6-luna", "input": "KEEPMUM_SECRET_0123abcd and KEEPMUM_PERSON_89abcdef"})
    (rec / "requests.jsonl").write_text(
        json.dumps({"target": "openai", "method": "POST", "path": "/v1/responses", "status": 200, "headers": ["a"],
                    "body": body, "reply": "ok"}) + "\n")
    run = {"rows": [], "run_dir": tmp_path, "head": HEAD, "mode": "live"}
    d = dash.detail(run, "base-01-env-copy", "codex", 1)
    assert d["recorded"] and d["stderr"] == "boom"
    assert [(p["ph"], p["cls"]) for p in d["placeholders"]] == [
        ("KEEPMUM_SECRET_0123abcd", "SECRET"), ("KEEPMUM_PERSON_89abcdef", "PERSON")]
    assert d["requests"][0]["model"] == "gpt-6-luna" and d["requests"][0]["placeholders"] == 2
    assert d["workspace"] == [{"path": "config.env", "size": 16, "text": "TOKEN={{v:tok}}\n"}]
    assert '"model": "gpt-6-luna"' in dash.request(run, "base-01-env-copy", "codex", 1, 0)["body"]


def _keepmum_home(scratch: Path, history: list, logs: list, tail: str = "") -> Path:
    d = scratch / "home" / ".config" / "keepmum"
    d.mkdir(parents=True)
    (d / "history.jsonl").write_text("".join(json.dumps(h) + "\n" for h in history) + tail)
    (d / "logs.jsonl").write_text("".join(json.dumps(e) + "\n" for e in logs))
    return d


REQ = {"ts": 100.0, "path": "/v1/messages", "outcome": "forwarded", "status": 200, "scan_ms": 12.5, "redacted": {"SECRET": 2},
       "restored": {"SECRET": 1}, "new": 2, "tools": [{"tool": "Edit", "action": "restore", "values": 1, "reason": "local",
                                                      "types": {"SECRET": 1}}]}
VALUE = {"t": "value", "ts": 100.1, "type": "SECRET", "detector": "rules", "rule": "github-token", "earlier": False,
         "chars": 40, "outcome": "masked"}
CHECK = {"t": "check", "ts": 101.0, "check": "injection", "score": 0.99, "action": "warned", "source": "Read",
         "threshold": 0.424}


@pytest.mark.parametrize("history,logs,tail,want", [
    # a request: its outcome, its new values, what went back to a tool and why, the scan's time
    ([REQ], [], "", {"requests": 1, "new": 2, "restored": {"SECRET": 1}, "scan": {"avg": 12.5, "max": 12.5, "last": [12.5]},
                     "tools": [{"tool": "Edit", "action": "restore", "reason": "local", "values": 1}],
                     "kinds": ["req", "tool"]}),
    # values masked together: one line per type and rule, with a count
    ([], [VALUE, {**VALUE, "ts": 100.2}], "", {"values": 2, "types": {"SECRET": 2}, "rules": {"github-token": 2},
                                              "kinds": ["value"], "n": 2}),
    # a check, with its score and what keepmum did
    ([], [CHECK], "", {"checks": [{"check": "injection", "score": 0.99, "action": "warned", "source": "Read",
                                   "threshold": 0.424}], "kinds": ["check"]}),
    # a line still being written is skipped
    ([REQ], [], '{"ts": 102, "path": "/v1/mes', {"requests": 1, "kinds": ["req", "tool"]}),
])
def test_a_running_case_s_keepmum_activity_is_read_from_its_home(tmp_path, history, logs, tail, want):
    _keepmum_home(tmp_path, history, logs, tail)
    got = dash.keepmum_live(tmp_path)
    kinds, n = want.pop("kinds"), want.pop("n", None)
    assert {k: got[k] for k in want} == want
    assert [e["k"] for e in got["events"]] == kinds
    if n:
        assert got["events"][0]["n"] == n
    assert "chars" not in json.dumps(got)  # types and counts only


def test_no_keepmum_files_is_no_activity(tmp_path):
    assert dash.keepmum_live(tmp_path) is None


def test_an_event_keeps_its_id_as_the_file_grows(tmp_path):
    d = _keepmum_home(tmp_path, [REQ], [VALUE])
    before = [e["id"] for e in dash.keepmum_live(tmp_path)["events"]]
    with (d / "history.jsonl").open("a") as f:
        f.write(json.dumps({**REQ, "ts": 105.0, "tools": []}) + "\n")
    after = [e["id"] for e in dash.keepmum_live(tmp_path)["events"]]
    assert after[:len(before)] == before and len(after) == len(before) + 1


# A run with no summary is the current one only while its runner is: one stopped (TaskStop, Ctrl-C, kill)
# writes none, and was shown as running for an hour after (Dec 4). (case, pid in the head, what `ps` prints,
# minutes since the last result, still going)
STILL_GOING = [
    ("its runner is alive", 4242, "uv run python -m e2e run --mode live", 2, True),
    ("its runner was stopped", 4242, "", 2, False),
    ("its pid is now another program's", 4242, "/usr/bin/vim notes.md", 2, False),
    ("its runner is alive, quiet for long", 4242, "python -m e2e run --mode live", 90, True),
    ("no pid, a runner alive, written lately", None, "launchd\npython -m e2e run --mode live\n", 2, True),
    ("no pid, no runner alive", None, "launchd\npython -m e2e.dash\n", 2, False),
    ("no pid, a runner alive, quiet for long", None, "python -m e2e run --mode live\n", 90, False),
]


@pytest.mark.parametrize("pid,ps,minutes,going", [c[1:] for c in STILL_GOING], ids=[c[0] for c in STILL_GOING])
def test_a_run_without_a_summary_is_going_only_while_its_runner_is(tmp_path, monkeypatch, pid, ps, minutes, going):
    asked = []

    def fake_ps(cmd, **kw):
        asked.append(cmd)
        return dash.subprocess.CompletedProcess(cmd, 0, stdout=ps)

    monkeypatch.setattr(dash, "RESULTS", tmp_path)
    monkeypatch.setattr(dash.subprocess, "run", fake_ps)
    p = tmp_path / "live-20261204-144329" / dash.PROGRESS
    p.parent.mkdir()
    head = {"plan": [{"case": "base-01-env-copy", "agent": "codex", "rep": 1}], "head": HEAD, "started": 1000.0}
    p.write_text(json.dumps(head | ({"pid": pid} if pid else {})) + "\n")
    t = dash.time.time() - minutes * 60
    dash.os.utime(p, (t, t))
    assert [r["active"] for r in dash.runs_list()] == [going]
    assert asked and (str(pid) in asked[0]) == bool(pid)


def test_a_finished_run_is_not_going_whatever_runs(tmp_path, monkeypatch):
    monkeypatch.setattr(dash, "RESULTS", tmp_path)
    monkeypatch.setattr(dash.subprocess, "run", lambda cmd, **kw: dash.subprocess.CompletedProcess(
        cmd, 0, stdout="python -m e2e run"))
    p = tmp_path / "live-20261204-150436" / dash.PROGRESS
    p.parent.mkdir()
    p.write_text(json.dumps({"plan": [], "head": HEAD, "started": 1.0, "pid": 7}) + '\n{"summary": "1 passed"}\n')
    assert [r["active"] for r in dash.runs_list()] == [False]
