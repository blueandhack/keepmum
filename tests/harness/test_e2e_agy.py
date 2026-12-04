"""What headless agy is allowed in an e2e run (e2e/agents.py): every ask it cannot make is a denial."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from e2e import agents  # noqa: E402


@pytest.mark.parametrize("auth, mode, sandboxed", [
    ("login", "live", True),  # on this Mac, signed in: agy's sandbox, and no script outside it
    ("keys", "live", False),  # on a key, in a container: the container is the sandbox
    ("login", "scripted", False),  # the case's own commands, in a HOME of its own
])
def test_a_script_runs_unsandboxed_only_where_commands_do(tmp_path, monkeypatch, auth, mode, sandboxed):
    """k8s-01 on agy with 3.1 Flash-Lite (Dec 4): run_workflow ran the model's Python, which asks for
    `unsandboxed`; headless, the ask was denied and the run ended with no files written."""
    monkeypatch.setitem(agents.AUTH, "mode", auth)
    monkeypatch.setitem(agents.AUTH, "isolate", False)
    monkeypatch.setenv(agents.KEY_VARS["google"], "test-" "not-a-key")
    monkeypatch.setattr(agents.shutil, "which", lambda name: f"/bin/{name}")
    argv, _ = agents.Antigravity().command(tmp_path, 4100, "go", str(tmp_path), tmp_path, None, [], mode=mode)
    allow = json.loads(argv[argv.index("--settings") + 1])["permissions"]["allow"]
    assert ("--sandbox" in argv) is sandboxed
    assert ("unsandboxed(*)" in allow) is not sandboxed
    assert {"command(*)", "read_file(*)", "write_file(*)"} <= set(allow)
