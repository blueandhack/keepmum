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


@pytest.mark.parametrize("auth, mode, mcp", [
    ("keys", "live", True),  # on a key, in a container: a HOME of the run's own, the config written there
    ("keys", "scripted", True),
    ("login", "scripted", True),
    ("login", "live", False),  # signed in on this Mac: the HOME is the user's, no config written to it
])
def test_agy_gets_the_stub_mcp_server_where_its_home_is_the_runs_own(tmp_path, monkeypatch, auth, mode, mcp):
    """agy reads MCP servers only from ~/.gemini/config: live runs on a key have a HOME of their own, so
    mcp-01 and mcp-02 run on agy live too (skipped as `agy gets no MCP server in live runs` before Dec 4)."""
    monkeypatch.setitem(agents.AUTH, "mode", auth)
    monkeypatch.setitem(agents.AUTH, "isolate", True)
    monkeypatch.setenv(agents.KEY_VARS["google"], "test-" "not-a-key")
    monkeypatch.setattr(agents.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(agents, "isolated", lambda: False)
    agy = agents.Antigravity()
    assert (mode in agy.mcp_modes) is mcp
    if not mcp:
        return
    server = {"name": "notes", "command": "python3", "args": ["mcp_notes.py"], "env": {"X": "1"}}
    argv, env = agy.command(tmp_path, 4100, "go", str(tmp_path), tmp_path, None, [], mcp=server, mode=mode)
    config = json.loads((Path(env["HOME"]) / ".gemini" / "config" / "mcp_config.json").read_text())
    assert config["mcpServers"]["notes"]["command"] == "python3"
    assert "mcp(*)" in json.loads(argv[argv.index("--settings") + 1])["permissions"]["allow"]
