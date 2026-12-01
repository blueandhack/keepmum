"""An agent in a Docker container of its own (e2e/isolate.py): what `docker run` gets."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from e2e import isolate  # noqa: E402


class Agent:
    name = "codex"


def wrapped(tmp_path, monkeypatch, env, read_only=()):
    monkeypatch.setattr(isolate, "image", lambda agent: "keepmum-e2e-codex:test")
    scratch = tmp_path / "scratch"
    for d in ("home", "w/ws", "out", "agent-home"):
        (scratch / d).mkdir(parents=True)
    baseline = {"PATH": "/usr/bin", "HOME": str(scratch / "agent-home")}
    argv = ["/Users/x/.local/bin/codex", "exec", "-o", str(scratch / "out" / "final.txt"), "do it"]
    return scratch, *isolate.wrap(Agent(), argv, {**baseline, **env}, baseline, scratch / "w" / "ws",
                                  str(scratch / "agent-home"), scratch, "/Users/x", [41234], read_only)


def test_a_key_goes_by_name_never_by_value(tmp_path, monkeypatch):
    key = "sk-proj-" + "q" * 40
    _, run, env, _ = wrapped(tmp_path, monkeypatch, {"OPENAI_API_KEY": key})
    assert key not in " ".join(run)
    assert run[run.index("OPENAI_API_KEY") - 1] == "-e" and env["OPENAI_API_KEY"] == key
    assert env["HOME"] == "/Users/x"  # docker's own config


def test_the_run_folders_are_mounted_but_never_keepmums_home(tmp_path, monkeypatch):
    scratch, run, _, _ = wrapped(tmp_path, monkeypatch, {}, [str(tmp_path / "e2e")])
    mounts = [run[i + 1] for i, a in enumerate(run) if a == "-v"]
    for d in ("out", "agent-home", "w"):
        assert f"{scratch / d}:{scratch / d}" in mounts
    # The workspace: a copy in the container's memory (Codex's sandbox on Docker's shared folder, Nov 30).
    ws = scratch / "w" / "ws"
    assert f"{ws}:/keepmum-ws" in mounts and f"KEEPMUM_E2E_WS={ws}" in run
    assert run[run.index("--tmpfs") + 1].startswith(f"{ws}:rw,exec,")
    assert not any(m.startswith(f"{scratch / 'home'}:") for m in mounts)  # the salt, the audit log
    assert f"{tmp_path / 'e2e'}:{tmp_path / 'e2e'}:ro" in mounts


def test_keepmums_port_is_forwarded_and_the_agent_runs_by_name(tmp_path, monkeypatch):
    _, run, _, name = wrapped(tmp_path, monkeypatch, {"X_URL": "http://127.0.0.1:5555/v1"})
    assert "KEEPMUM_E2E_PORTS=5555 41234" in run
    assert run[run.index("keepmum-e2e-codex:test") + 1:][:2] == ["codex", "exec"]
    assert run[run.index("--name") + 1] == name


def test_the_runs_api_keys_never_reach_a_result(monkeypatch):
    """An agent may print its own key (fe-01 on DeepSeek, Nov 30: Codex passes it to its commands)."""
    from e2e.case import load_case

    key = "sk-" + "4f" * 16
    monkeypatch.setenv("KEEPMUM_DEEPSEEK_API_KEY", key)
    case = load_case(Path(__file__).resolve().parents[2] / "e2e" / "cases" / "base-01-env-copy.toml")
    assert case.shown(f"'DEEPSEEK_API_KEY={key}',") == "'DEEPSEEK_API_KEY={{key:KEEPMUM_DEEPSEEK_API_KEY}}',"


def test_trace_runs_the_agent_under_strace_with_ptrace_allowed(tmp_path, monkeypatch):
    scratch = tmp_path / "scratch"
    for d in ("home", "w/ws", "out", "agent-home", "trace"):
        (scratch / d).mkdir(parents=True)
    monkeypatch.setattr(isolate, "image", lambda agent: "keepmum-e2e-codex:test")
    baseline = {"PATH": "/usr/bin", "HOME": str(scratch / "agent-home")}
    run, _, _ = isolate.wrap(Agent(), ["/x/codex", "exec"], baseline, baseline, scratch / "w" / "ws",
                             str(scratch / "agent-home"), scratch, "/Users/x", trace=str(scratch / "trace" / "s.txt"),
                             trace_calls="mkdirat")
    assert run[run.index("--cap-add") + 1] == "SYS_PTRACE"
    assert f"KEEPMUM_E2E_TRACE={scratch / 'trace' / 's.txt'}" in run and "KEEPMUM_E2E_TRACE_CALLS=mkdirat" in run
    _, plain = wrapped(tmp_path / "b", monkeypatch, {})[:2]
    assert "--cap-add" not in plain and not any(a.startswith("KEEPMUM_E2E_TRACE") for a in plain)
