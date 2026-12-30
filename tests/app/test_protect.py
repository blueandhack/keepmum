import json
import os
import stat
import subprocess
import sys

import pytest

from keepmum import config as config_mod
from keepmum import launch, protect
from keepmum.protect import ProtectError


@pytest.fixture
def claude_dir(tmp_path, monkeypatch):
    d = tmp_path / "claude"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(d))
    for k in launch.BYPASS_KEYS:
        monkeypatch.delenv(k, raising=False)
    return d


def settings(d):
    return json.loads((d / "settings.json").read_text())


def test_on_creates_the_setting_and_off_removes_it(claude_dir):
    st = protect.enable(7788)
    assert st.on and settings(claude_dir) == {"env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:7788"}}
    assert protect.enable(7788).on  # again: nothing changes
    st = protect.disable(7788)
    assert not st.on and settings(claude_dir) == {}


def test_other_keys_are_kept_and_a_backup_is_made(claude_dir):
    claude_dir.mkdir()
    original = {"model": "opus", "env": {"API_TIMEOUT_MS": "60000"}, "permissions": {"allow": ["Bash(ls)"]}}
    (claude_dir / "settings.json").write_text(json.dumps(original))
    os.chmod(claude_dir / "settings.json", 0o600)
    protect.enable(7788)
    s = settings(claude_dir)
    assert s["model"] == "opus" and s["permissions"] == original["permissions"]
    assert s["env"] == {"API_TIMEOUT_MS": "60000", "ANTHROPIC_BASE_URL": "http://127.0.0.1:7788"}
    assert json.loads((claude_dir / "settings.json.keepmum-backup").read_text()) == original
    assert stat.S_IMODE((claude_dir / "settings.json").stat().st_mode) == 0o600
    protect.disable(7788)
    assert settings(claude_dir) == original


def test_another_gateway_is_not_replaced(claude_dir):
    claude_dir.mkdir()
    (claude_dir / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://gateway.corp.internal"}}))
    with pytest.raises(ProtectError, match="already sends Claude Code to https://gateway.corp.internal"):
        protect.enable(7788)
    assert not protect.disable(7788).on  # off leaves someone else's value alone
    assert settings(claude_dir)["env"]["ANTHROPIC_BASE_URL"] == "https://gateway.corp.internal"


def test_a_broken_file_is_never_rewritten(claude_dir):
    claude_dir.mkdir()
    (claude_dir / "settings.json").write_text('{"model": "opus",}')
    with pytest.raises(ProtectError, match="not valid JSON"):
        protect.enable(7788)
    assert (claude_dir / "settings.json").read_text() == '{"model": "opus",}'


@pytest.mark.parametrize("value, ours", [
    ("http://127.0.0.1:7788", True), ("http://localhost:7788/", True),
    ("http://127.0.0.1:7789", False), ("https://127.0.0.1:7788", False),
    ("http://127.0.0.1:7788/v1", False), ("http://evil.example:7788", False), ("not a url", False),
])
def test_is_keepmum_url(value, ours):
    assert protect.is_keepmum_url(value, 7788) == ours


def test_our_own_url_is_not_a_bypass(claude_dir, tmp_path):
    protect.enable(7788)
    project = tmp_path / "proj"
    project.mkdir()
    assert launch.bypass_risks(project, 7788) == []
    assert any("ANTHROPIC_BASE_URL" in r for r in launch.bypass_risks(project, 9999))  # another port is
    (project / ".claude").mkdir()
    (project / ".claude" / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://elsewhere"}}))
    assert any("proj/.claude/settings.json" in r for r in launch.bypass_risks(project, 7788))


def test_upstream_pointing_at_ourselves_is_dropped(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    cfg = config_mod.load(tmp_path / "none.toml")
    proxy = launch.build_proxy(cfg, rules_only=True, upstream=f"http://127.0.0.1:{cfg.port}")
    assert proxy.upstream == cfg.upstream


def test_keepmum_claude_refuses_when_protected_and_the_service_is_down(claude_dir, tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from keepmum.cli import app

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)  # not the checkout: a project that skips keepmum there would decide it
    protect.enable(7788)
    monkeypatch.setattr(launch, "shared_serve_port", lambda cfg: None)
    r = CliRunner().invoke(app, ["claude", "-p", "hi"])
    assert r.exit_code == 2 and "not running" in r.output


def test_keepmum_claude_uses_the_service_when_protected(claude_dir, tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from keepmum.cli import app

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)  # not the checkout: a project that skips keepmum there would decide it
    protect.enable(7788)
    monkeypatch.setattr(launch, "shared_serve_port", lambda cfg: 7788)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "claude"
    fake.write_text(f"#!{sys.executable}\nimport os, sys\nopen(os.environ['OUT'], 'w').write(os.environ['ANTHROPIC_BASE_URL'] + ' ' + ' '.join(sys.argv[1:]))\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("OUT", str(tmp_path / "out"))
    r = CliRunner().invoke(app, ["claude", "-p", "hi"])
    assert r.exit_code == 0 and (tmp_path / "out").read_text() == "http://127.0.0.1:7788 -p hi"


def test_wrapper_refuses_when_protected_and_the_service_is_down(tmp_path):
    home = tmp_path / "home"
    (home / ".config" / "keepmum").mkdir(parents=True)
    (home / ".config" / "keepmum" / "config.toml").write_text("[server]\nport = 1\n")  # nothing listens on port 1
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:1"}}))
    env = {k: v for k, v in os.environ.items() if k not in launch.BYPASS_KEYS and k != "CLAUDE_CONFIG_DIR"}
    env["HOME"] = str(home)
    wrapper = os.path.join(os.path.dirname(sys.executable), "keepmum-claude-wrapper")
    r = subprocess.run([wrapper, sys.executable, "-c", "print('started')"], env=env, cwd=home,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and "protection is on" in r.stderr and r.stdout == ""


# --- Excluded projects ------------------------------------------------------------------------

UP = "https://api.anthropic.com"


@pytest.fixture
def repo(tmp_path, monkeypatch, claude_dir):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    r = tmp_path / "work" / "app"
    (r / "src" / "deep").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    return r


def local(root):
    return json.loads((root / ".claude" / "settings.local.json").read_text())


def test_exclude_writes_the_repo_root_local_settings_and_keeps_it_out_of_git(repo):
    root = protect.exclude(repo / "src" / "deep", UP)
    assert root == repo.resolve()
    assert local(repo) == {"env": {"ANTHROPIC_BASE_URL": UP}}
    assert not (repo / ".claude" / "settings.local.json.keepmum-backup").exists()
    assert subprocess.run(["git", "-C", str(repo), "check-ignore", "-q", ".claude/settings.local.json"]).returncode == 0
    status = subprocess.run(["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=all"],
                            capture_output=True, text=True).stdout
    assert status == ""  # nothing to commit
    assert protect.is_excluded(repo / "src") == UP
    assert protect.excluded_projects() == [{"path": str(repo.resolve()), "url": UP, "active": True}]


def test_include_restores_the_file(repo):
    (repo / ".claude").mkdir()
    (repo / ".claude" / "settings.local.json").write_text(json.dumps({"permissions": {"allow": ["Bash(ls)"]}}))
    protect.exclude(repo, UP)
    protect.include(repo / "src")
    assert local(repo) == {"permissions": {"allow": ["Bash(ls)"]}}
    assert protect.is_excluded(repo) is None and protect.excluded_projects() == []
    with pytest.raises(ProtectError, match="not excluded"):
        protect.include(repo)


def test_exclude_refuses_a_tracked_file_and_another_gateway(repo):
    (repo / ".claude").mkdir()
    f = repo / ".claude" / "settings.local.json"
    f.write_text("{}")
    subprocess.run(["git", "-C", str(repo), "add", "-f", ".claude/settings.local.json"], check=True)
    with pytest.raises(ProtectError, match="tracked by git"):
        protect.exclude(repo, UP)
    subprocess.run(["git", "-C", str(repo), "rm", "-q", "--cached", ".claude/settings.local.json"], check=True)
    f.write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://gateway.corp.internal"}}))
    with pytest.raises(ProtectError, match="already sends"):
        protect.exclude(repo, UP)


def test_a_worktree_uses_the_main_checkout(repo):
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q",
                    "--allow-empty", "-m", "init"], check=True)
    wt = repo.parent / "app-wt"
    subprocess.run(["git", "-C", str(repo), "worktree", "add", "-q", str(wt)], check=True)
    assert protect.project_root(wt) == repo.resolve()


def test_a_folder_outside_git_is_its_own_project(tmp_path, claude_dir, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    d = tmp_path / "plain"
    d.mkdir()
    assert protect.exclude(d, UP) == d.resolve()
    assert protect.is_excluded(d) == UP and protect.is_excluded(tmp_path) is None


def test_hand_removed_setting_means_not_excluded(repo):
    protect.exclude(repo, UP)
    (repo / ".claude" / "settings.local.json").write_text("{}")
    assert protect.is_excluded(repo) is None
    assert protect.excluded_projects()[0]["active"] is False


def test_an_excluded_project_is_not_a_bypass_risk_but_another_value_is(repo):
    protect.exclude(repo, UP)
    assert launch.bypass_risks(repo, 7788) == []
    (repo / "src" / ".claude").mkdir()
    (repo / "src" / ".claude" / "settings.local.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://x"}}))
    assert any("src/.claude" in r for r in launch.bypass_risks(repo / "src", 7788))


def test_keepmum_claude_refuses_in_an_excluded_project(repo, monkeypatch):
    from typer.testing import CliRunner

    from keepmum.cli import app

    protect.exclude(repo, UP)
    monkeypatch.chdir(repo)
    r = CliRunner().invoke(app, ["claude", "-p", "hi"])
    assert r.exit_code == 2 and "excluded" in r.output


def test_wrapper_runs_claude_directly_in_an_excluded_project(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    proj = tmp_path / "proj"
    proj.mkdir()
    env = {k: v for k, v in os.environ.items() if k not in launch.BYPASS_KEYS and k != "CLAUDE_CONFIG_DIR"}
    env["HOME"] = str(home)
    # Exclude through the CLI, with the same HOME the wrapper sees.
    keepmum = os.path.join(os.path.dirname(sys.executable), "keepmum")
    subprocess.run([keepmum, "exclude", str(proj)], env=env, check=True, capture_output=True)
    wrapper = os.path.join(os.path.dirname(sys.executable), "keepmum-claude-wrapper")
    r = subprocess.run([wrapper, sys.executable, "-c", "import os; print(os.environ.get('ANTHROPIC_BASE_URL'))"],
                       env=env, cwd=proj, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and r.stdout == "None\n" and r.stderr == ""  # no proxy started, nothing injected


def test_off_switches_running_sessions_at_once_then_takes_its_line_out(claude_dir, monkeypatch):
    """A running Claude Code takes a new value at once but keeps the last one when the key is removed
    (Claude Code 2.1.310 and 2.1.330). So `off` sets where keepmum forwarded, which reads as plain off,
    and takes the line out once running sessions have taken it."""
    claude_dir.mkdir()
    (claude_dir / "settings.json").write_text(json.dumps({"model": "opus"}))
    protect.enable(7788)
    monkeypatch.setattr(protect, "SETTLE_S", 3600.0)  # running sessions have not taken it yet
    st = protect.disable(7788, upstream="https://api.anthropic.com")
    assert settings(claude_dir) == {"model": "opus", "env": {"ANTHROPIC_BASE_URL": "https://api.anthropic.com"}}
    assert not st.on and st.value is None and st.as_dict()["base_url"] is None  # off, not "another gateway"
    assert protect.status(7788).value is None  # still running: the line stays
    monkeypatch.setattr(protect, "SETTLE_S", 0.0)  # taken: the line goes, and they keep the value
    assert protect.status(7788).value is None and settings(claude_dir) == {"model": "opus"}
    assert not protect._off_file().exists()


def test_on_after_off_is_not_taken_for_another_gateway(claude_dir, monkeypatch):
    monkeypatch.setattr(protect, "SETTLE_S", 3600.0)
    protect.enable(7788)
    protect.disable(7788, upstream="https://api.anthropic.com")
    st = protect.enable(7788)  # no adopt: Anthropic is not a gateway to put keepmum in front of
    assert st.on and settings(claude_dir) == {"env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:7788"}}
    assert not protect._off_file().exists()


def test_off_uses_keepmums_upstream_and_leaves_a_changed_value_alone(claude_dir, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".config" / "keepmum").mkdir(parents=True)
    (tmp_path / ".config" / "keepmum" / "config.toml").write_text('[server]\nupstream = "https://llm.example"\n')
    monkeypatch.setattr(protect, "SETTLE_S", 3600.0)  # not taken yet: kept
    protect.enable(7788)
    protect.disable(7788)
    assert settings(claude_dir)["env"]["ANTHROPIC_BASE_URL"] == "https://llm.example"
    assert not protect.tidy()
    (claude_dir / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://mine.example"}}))
    assert not protect.tidy() and not protect._off_file().exists()  # someone else's now: left, and forgotten
    assert protect.status(7788).value == "https://mine.example"
    (tmp_path / ".config" / "keepmum" / "config.toml").write_text("[server\n")  # unreadable: Anthropic's default
    assert protect._upstream() == "https://api.anthropic.com"


def test_tidy_with_a_broken_settings_file_or_no_note_does_nothing(claude_dir):
    assert not protect.tidy()
    protect._note_off("https://api.anthropic.com")
    claude_dir.mkdir()
    (claude_dir / "settings.json").write_text("{broken")
    assert not protect.tidy() and protect._off_file().exists()
    protect._off_file().write_text("[1]")
    assert protect._switched_off() is None


def test_keepmum_claude_waits_for_a_fresh_switch_then_its_line_goes(claude_dir, monkeypatch):
    """`keepmum claude` sets its address in the environment, which a settings line would override:
    right after a switch it waits the rest of SETTLE_S, a few seconds, rather than refuse."""
    import time

    protect.enable(7788)
    monkeypatch.setattr(protect, "SETTLE_S", 0.2)
    protect.disable(7788, upstream=UP)
    assert settings(claude_dir) == {"env": {"ANTHROPIC_BASE_URL": UP}}
    started = time.time()
    protect.settle()
    assert 0.05 < time.time() - started < 1 and settings(claude_dir) == {}
    protect.settle()  # nothing left to wait for


def test_a_note_that_cannot_be_written_or_removed_is_no_error(monkeypatch, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("")
    monkeypatch.setattr(protect, "_off_file", lambda: blocker / "sub" / "claude-off.json")  # under a file
    protect._note_off("https://api.anthropic.com")
    protect._forget_off()
    monkeypatch.setattr(protect, "_off_file", lambda: tmp_path)  # a folder: unlink fails
    protect._forget_off()
    assert protect._switched_off() is None


def test_settings_and_config_that_cannot_be_read_are_refused_or_skipped(claude_dir, tmp_path, monkeypatch):
    assert not protect.is_keepmum_url("http://[::1", 7788)  # not a URL at all
    claude_dir.mkdir()
    (claude_dir / "settings.json").write_text(json.dumps({"env": ["not", "an", "object"]}))
    with pytest.raises(ProtectError, match="env object"):
        protect.enable(7788)
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".config" / "keepmum").mkdir(parents=True)
    (tmp_path / ".config" / "keepmum" / "config.toml").write_text("[gateways\n")
    assert protect._gateways() == {}  # a broken config: no gateways, not a crash


def test_a_project_root_when_git_cannot_say(tmp_path, monkeypatch):
    plain = tmp_path / "plain"
    plain.mkdir()
    assert protect.project_root(plain) == plain.resolve()  # no repository: the folder itself

    def no_git(*a, **k):
        raise OSError("no git")

    monkeypatch.setattr(subprocess, "run", no_git)
    assert protect.project_root(plain) == plain.resolve()


def test_a_repository_owned_by_someone_else_is_not_used_as_the_root(repo, monkeypatch):
    real = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: real + 1)  # as if another user owned it
    assert protect.project_root(repo / "src") == (repo / "src").resolve()


def test_exclusions_whose_files_cannot_be_read(repo, monkeypatch):
    protect.exclude(repo, UP)
    (repo / ".claude" / "settings.local.json").write_text("{broken")
    assert protect.is_excluded(repo) is None  # unreadable: not counted as excluded
    assert protect.excluded_projects() == [{"path": str(repo.resolve()), "url": UP, "active": False}]
    protect.include(repo)  # still undone in keepmum's list, the broken file left as it is
    assert protect.excluded_projects() == [] and (repo / ".claude" / "settings.local.json").read_text() == "{broken"

    def git_fails(*a, **k):
        raise subprocess.TimeoutExpired("git", 10)

    root = protect.project_root(repo)
    monkeypatch.setattr(subprocess, "run", git_fails)
    with pytest.raises(ProtectError, match="could not check git"):
        protect._keep_out_of_git(root, root / ".claude" / "settings.local.json")


def test_include_switches_running_sessions_back_to_keepmum_at_once(repo, claude_dir, monkeypatch):
    """Claude Code open in an excluded project keeps the last value it read when the key goes, so it
    would go on straight to Anthropic, unscanned, after `include`. The line takes keepmum's value
    instead, which running sessions take at once, and goes once they have."""
    protect.enable(7788)
    keepmum = "http://127.0.0.1:7788"
    (repo / ".claude").mkdir()
    (repo / ".claude" / "settings.local.json").write_text(json.dumps({"permissions": {"allow": ["Bash(ls)"]}}))
    protect.exclude(repo, UP)
    monkeypatch.setattr(protect, "SETTLE_S", 3600.0)
    protect.include(repo)
    assert local(repo) == {"permissions": {"allow": ["Bash(ls)"]}, "env": {"ANTHROPIC_BASE_URL": keepmum}}
    assert protect.is_excluded(repo) is None and protect.excluded_projects() == []
    # While it is there, it follows the user settings: off and on reach this project's sessions too.
    protect.disable(7788, upstream=UP)
    assert local(repo)["env"]["ANTHROPIC_BASE_URL"] == UP
    protect.enable(7788)
    assert local(repo)["env"]["ANTHROPIC_BASE_URL"] == keepmum
    monkeypatch.setattr(protect, "SETTLE_S", 0.0)
    assert not protect.tidy() and local(repo) == {"permissions": {"allow": ["Bash(ls)"]}}
    assert not protect._projects_file().exists()


def test_a_project_line_someone_changed_or_cannot_read_is_left_alone(repo, claude_dir, monkeypatch):
    protect.enable(7788)
    monkeypatch.setattr(protect, "SETTLE_S", 3600.0)
    protect.exclude(repo, UP)
    protect.include(repo)
    f = repo / ".claude" / "settings.local.json"
    f.write_text("{broken")
    protect.tidy()
    protect.disable(7788, upstream=UP)  # unreadable: skipped, not rewritten
    assert f.read_text() == "{broken" and protect._project_notes()
    f.write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://mine.example"}}))
    monkeypatch.setattr(protect, "SETTLE_S", 0.0)
    protect.tidy()  # someone else's now: left, and forgotten
    assert local(repo) == {"env": {"ANTHROPIC_BASE_URL": "https://mine.example"}} and protect._project_notes() == {}
    protect._projects_file().write_text("not json")
    assert protect._project_notes() == {}


def test_include_with_protection_off_just_removes_its_line(repo, claude_dir):
    protect.exclude(repo, UP)
    protect.include(repo)  # nothing in the user settings: running sessions already go where they would
    assert not (repo / ".claude" / "settings.local.json").read_text().strip("{} \n")
    assert protect._project_notes() == {}


def test_exclude_where_git_is_not_installed(tmp_path, monkeypatch):
    # A small Linux has no git: a folder in no repository is excluded all the same (Dec 30).
    def no_git(cmd, **kw):
        raise FileNotFoundError(2, "No such file or directory", cmd[0])

    monkeypatch.setattr(subprocess, "run", no_git)
    protect._keep_out_of_git(tmp_path, tmp_path / ".claude" / "settings.local.json")
    (tmp_path / ".git").mkdir()  # a repository, and no git to ask whether the file is tracked
    with pytest.raises(ProtectError, match="could not check git"):
        protect._keep_out_of_git(tmp_path / "sub", tmp_path / "sub" / ".claude" / "settings.local.json")


@pytest.mark.parametrize("port, on, warned", [(None, True, True), (7788, True, False), (None, False, False)])
def test_protect_on_says_when_no_server_runs(monkeypatch, port, on, warned):
    from typer.testing import CliRunner

    from keepmum import cli, clients, launch

    monkeypatch.setattr(clients, "protect_clients", lambda *a, **k: {"claude": {"installed": True, "on": on}})
    monkeypatch.setattr(launch, "shared_serve_port", lambda cfg: port)
    r = CliRunner().invoke(cli.app, ["protect", "on"])
    assert r.exit_code == 0 and ("`keepmum serve` is not running" in r.output) == warned
