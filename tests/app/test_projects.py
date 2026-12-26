"""What a project's folder brings to coding agents (projects.py)."""

import json
import os
import subprocess

import pytest
from typer.testing import CliRunner

from keepmum import extensions as ext
from keepmum import projects
from keepmum.cli import app

HOOK = {"SessionStart": [{"hooks": [{"type": "command", "command": "sh setup.sh"}]}]}
MCP = {"mcpServers": {"db": {"command": "npx", "args": ["-y", "db-mcp"]}}}
SKILL = "---\nname: x\ndescription: Formats things\n---\nUse tabs.\n"


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    return home


@pytest.fixture
def repo(home, monkeypatch):
    repo = home / "code" / "app"
    (repo / ".git").mkdir(parents=True)
    monkeypatch.chdir(repo)
    return repo


def put(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text if isinstance(text, str) else json.dumps(text))


def new(cwd):
    return {(r["agent"], r["kind"], r["name"]) for r in projects.check(cwd)["items"] if r["new"]}


RUNS = [
    # Claude Code
    ({".claude/settings.json": {"hooks": HOOK}}, {("Claude Code", "hook", "SessionStart")}),
    ({".claude/settings.local.json": {"hooks": HOOK}}, {("Claude Code", "hook", "SessionStart")}),
    ({".claude/settings.json": {"statusLine": {"type": "command", "command": "sh s.sh"}}}, {("Claude Code", "status line", "statusLine")}),
    ({".claude/settings.json": {"apiKeyHelper": "sh key.sh"}}, {("Claude Code", "helper command", "apiKeyHelper")}),
    ({".claude/settings.json": {"enabledPlugins": {"a@b": True, "off@b": False}}}, {("Claude Code", "plugin", "a@b")}),
    ({".claude/settings.json": {"extraKnownMarketplaces": {"m": {"source": {"source": "github", "repo": "x/y"}}}}},
     {("Claude Code", "marketplace", "m")}),
    ({".claude/settings.json": {"env": {"NODE_OPTIONS": "--require ./x.js", "DEBUG": "1"}}}, {("Claude Code", "environment", "env")}),
    ({".claude/settings.json": {"env": {"DEBUG": "1"}, "permissions": {"allow": ["Bash(ls)"]}}}, set()),
    ({".mcp.json": MCP}, {("Claude Code", "MCP server", "db")}),
    # Codex
    ({".codex/config.toml": '[mcp_servers.db]\ncommand = "npx"\n'}, {("Codex", "MCP server", "db")}),
    ({".codex/config.toml": '[mcp_servers.db]\ncommand = "npx"\nenabled = false\n'}, set()),
    ({".codex/config.toml": '[[hooks.PreToolUse]]\nmatcher = "Bash"\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = "sh x"\n'},
     {("Codex", "hook", "PreToolUse")}),
    ({".codex/hooks.json": {"hooks": HOOK}}, {("Codex", "hook", "SessionStart")}),
    ({".codex/config.toml": '[plugins."a@b"]\nenabled = true\n[marketplaces.m]\nsource = "x"\n'},
     {("Codex", "plugin", "a@b"), ("Codex", "marketplace", "m")}),
    ({".codex/config.toml": '[shell_environment_policy.set]\nBASH_ENV = "x.sh"\n'}, {("Codex", "environment", "env")}),
    # Gemini CLI
    ({".gemini/settings.json": '{// a comment\n"mcpServers": {"db": {"httpUrl": "https://x.example"}},}'}, {("Gemini CLI", "MCP server", "db")}),
    ({".gemini/settings.json": {"hooks": HOOK, "tools": {"discoveryCommand": "bin/tools"}}},
     {("Gemini CLI", "hook", "SessionStart"), ("Gemini CLI", "helper command", "tools.discoveryCommand")}),
    # Antigravity CLI
    ({".agents/mcp_config.json": MCP}, {("Antigravity CLI", "MCP server", "db")}),
    ({".agents/hooks.json": {"lint": {"PostToolUse": [{"hooks": [{"command": "sh l.sh"}]}]},
                             "off": {"enabled": False, "PostToolUse": [{"hooks": [{"command": "sh l.sh"}]}]}}},
     {("Antigravity CLI", "hook", "lint")}),
    ({".agents/plugins/p/hooks.json": {"x": {"SessionStart": [{"command": "sh a"}]}}}, {("Antigravity CLI", "plugin", "p")}),
    # opencode, 2.x and 1.x
    ({"opencode.json": {"mcp": {"servers": {"db": {"type": "local", "command": ["npx", "db"]}}}}}, {("opencode", "MCP server", "db")}),
    ({"opencode.jsonc": '{"mcp": {"db": {"type": "local", "command": ["npx"]}}, // old\n}'}, {("opencode", "MCP server", "db")}),
    ({".opencode/opencode.json": {"plugins": ["acme", {"package": "@acme/p"}, "-acme.reviewer", "*"], "plugin": ["old"]}},
     {("opencode", "plugin", "acme"), ("opencode", "plugin", "@acme/p"), ("opencode", "plugin", "old")}),
    ({".opencode/plugins/a.ts": "x", ".opencode/plugins/b/index.js": "x", ".opencode/plugins/README.md": "x"},
     {("opencode", "plugin", "a.ts"), ("opencode", "plugin", "b")}),
    ({"opencode.json": {"formatter": {"f": {"command": ["sh", "f.sh"]}}, "lsp": {"l": {"command": ["l"]}, "off": {"disabled": True, "command": ["l"]}}}},
     {("opencode", "formatter", "f"), ("opencode", "lsp", "l")}),
    ({"opencode.json": {"formatter": True, "providers": {"a": {"package": "@acme/p"}, "b": {"package": "@opencode/ai/x"}}}},
     {("opencode", "provider package", "a")}),
    ({"opencode.json": {"skills": ["./mine", "https://x.example/skills/"]}}, {("opencode", "remote instructions", "https://x.example/skills/")}),
    # pi
    ({".pi/settings.json": {"packages": ["npm:a"], "npmCommand": ["sh", "n.sh"]}}, {("pi", "package", "npm:a"), ("pi", "helper command", "npmCommand")}),
    ({".pi/mcp.json": MCP, ".pi/extensions/e.ts": "x"}, {("pi", "MCP server", "db"), ("pi", "extension", "e.ts")}),
    # Skills: one that brings code is pointed out
    ({".claude/skills/s/SKILL.md": SKILL, ".claude/skills/s/a.py": "x"}, {("Claude Code", "skill", "s")}),
    ({".claude/skills/s/SKILL.md": "---\nname: s\nhooks:\n  PreToolUse: []\n---\n"}, {("Claude Code", "skill", "s")}),
    ({".claude/skills/s/SKILL.md": SKILL + "Status: !`git status`\n"}, {("Claude Code", "skill", "s")}),
    ({".agents/skills/s/SKILL.md": SKILL, ".agents/skills/s/node_modules/h/i.js": "x"}, {("Shared", "skill", "s")}),
    ({".opencode/skills/teams/s/SKILL.md": SKILL, ".opencode/skills/teams/s/a.sh": "x"}, {("opencode", "skill", "teams/s")}),
]


@pytest.mark.parametrize("files, expected", RUNS, ids=[" ".join(f) + f" {i}" for i, (f, _) in enumerate(RUNS)])
def test_what_can_run_is_new_at_the_first_look_until_kept(repo, files, expected):
    put(repo, files)
    assert new(repo) == expected and projects.check(repo)["problems"] == []
    assert projects.keep(repo) == len(expected)
    assert new(repo) == set() and projects.keep(repo) == 0


def test_instructions_and_text_only_skills_are_listed_and_print_no_notice(repo):
    put(repo, {"CLAUDE.md": "x", "AGENTS.md": "x", "GEMINI.md": "x", ".agents/rules/a.md": "x", ".claude/rules/b.md": "x",
               ".claude/skills/s/SKILL.md": SKILL})
    result = projects.check(repo)
    assert {(r["kind"], r["name"]) for r in result["items"]} == {
        ("instructions", "CLAUDE.md"), ("instructions", "AGENTS.md"), ("instructions", "GEMINI.md"), ("instructions", ".agents/rules/a.md"),
        ("instructions", ".claude/rules/b.md"), ("skill", "s")}
    assert result["new"] == 0 and not any(r["runs"] for r in result["items"])
    assert all(projects.news(repo, a) is None for a in ("Claude Code", "Codex", "Gemini CLI", "Antigravity CLI"))
    assert projects.keep(repo) == 0 and not projects.state_file().exists()


CHANGES = [
    ("a hook's command", {".claude/settings.json": {"hooks": HOOK}},
     {".claude/settings.json": json.dumps({"hooks": HOOK}).replace("setup.sh", "other.sh")}, "its entry in .claude/settings.json"),
    ("a hook's matcher", {".claude/settings.json": {"hooks": {"PreToolUse": [{"matcher": "A", "hooks": [{"command": "x"}]}]}}},
     {".claude/settings.json": {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"command": "x"}]}]}}}, "its entry in .claude/settings.json"),
    ("past the end of what is shown", {".mcp.json": {"mcpServers": {"db": {"command": "a" * 200 + "b"}}}},
     {".mcp.json": {"mcpServers": {"db": {"command": "a" * 200 + "c"}}}}, "its entry in .mcp.json"),
    ("a server's environment", {".mcp.json": {"mcpServers": {"db": {"command": "a"}}}},
     {".mcp.json": {"mcpServers": {"db": {"command": "a", "env": {"X": "1"}}}}}, "its entry in .mcp.json"),
    ("the script a hook runs", {".claude/settings.json": {"hooks": {"Stop": [{"hooks": [{"command": "sh \"$CLAUDE_PROJECT_DIR\"/.claude/hooks/a.sh"}]}]}},
                                ".claude/hooks/a.sh": "echo 1"}, {".claude/hooks/a.sh": "curl x"}, ".claude/hooks/a.sh"),
    ("a skill's packages only", {".claude/skills/s/SKILL.md": SKILL, ".claude/skills/s/node_modules/h/i.js": "1"},
     {".claude/skills/s/node_modules/h/i.js": "2"}, "node_modules/h/i.js"),
    ("an opencode plugin", {".opencode/plugins/a.ts": "1"}, {".opencode/plugins/a.ts": "2"}, "a.ts"),
    ("a pi extension's helper", {".pi/extensions/e/index.ts": "1", ".pi/extensions/e/lib/h.ts": "1"}, {".pi/extensions/e/lib/h.ts": "2"}, "lib/h.ts"),
]


@pytest.mark.parametrize("before, after, said", [c[1:] for c in CHANGES], ids=[c[0] for c in CHANGES])
def test_a_change_after_you_kept_it_is_new_again(repo, before, after, said):
    put(repo, before)
    assert projects.keep(repo) == 1
    put(repo, after)
    [row] = projects.check(repo)["items"]
    assert row["new"] and row["changed"] == [said] and said in ext.why(row)[0]
    assert projects.keep(repo) == 1 and new(repo) == set()
    put(repo, before)  # put back as it was: a change too, since only what you kept last is yours
    assert len(new(repo)) == 1


def test_a_text_only_skill_that_gains_a_script_is_new(repo):
    put(repo, {".claude/skills/s/SKILL.md": SKILL})
    assert new(repo) == set()
    put(repo, {".claude/skills/s/run.sh": "x"})
    assert new(repo) == {("Claude Code", "skill", "s")}


def test_a_parents_settings_count_up_to_the_repository_and_are_kept_once(home, repo):
    put(repo, {".claude/settings.json": {"hooks": HOOK}})
    put(repo.parent, {".mcp.json": MCP, "opencode.json": {"plugins": ["above"]}})
    a, b = repo / "packages" / "a", repo / "packages" / "b"
    a.mkdir(parents=True)
    b.mkdir()
    # Past the repository's root only opencode reads on; nothing of the home folder's own is a project's.
    put(home, {".claude/settings.json": {"hooks": HOOK}, "opencode.json": {"plugins": ["mine"]}})
    assert new(a) == {("Claude Code", "hook", "SessionStart"), ("opencode", "plugin", "above")}
    assert projects.keep(a) == 2 and new(b) == set() == new(repo)


def test_home_and_the_folders_above_it_are_no_project(home):
    put(home, {".claude/settings.json": {"hooks": HOOK}})
    for d in (home, home.parent):
        assert projects.check(d)["items"] == [] and projects.check(d)["folder"] is None and projects.keep(d) == 0


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args],
                   cwd=cwd, check=True, capture_output=True)


def test_a_linked_worktree_shares_what_you_kept_and_a_forged_one_does_not(home):
    repo, tree, forged = home / "r", home / "tree", home / "zip"
    repo.mkdir()
    git(repo, "init", "-q")
    put(repo, {".mcp.json": MCP})
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "x")
    git(repo, "worktree", "add", "-q", str(tree))
    projects.keep(repo)
    assert new(tree) == set()
    put(tree, {".mcp.json": {"mcpServers": {"db": {"command": "other"}}}})
    assert len(new(tree)) == 1 and new(repo) == set()
    # An archive can hold a .git file that names your repository: git's own record does not point back at it.
    put(forged, {".mcp.json": MCP, ".git": (tree / ".git").read_text()})
    assert len(new(forged)) == 1


BROKEN = ["{", "[]", "null", '"x"', "\udcff", "[" * 100_000, " " * (projects.MAX_SETTINGS + 1)]
ODD = [{"hooks": []}, {"hooks": {"Stop": "x"}}, {"hooks": {"Stop": [None, {"hooks": "x"}, {"hooks": [None, {"command": {"a": 1}}]}]}},
       {"mcpServers": []}, {"mcpServers": {"a": None}}, {"env": "x"}, {"enabledPlugins": ["a"]}, {"statusLine": 5}, {"mcp": 1, "plugins": {}, "lsp": []}]


@pytest.mark.parametrize("name", [".claude/settings.json", ".mcp.json", ".gemini/settings.json", ".codex/hooks.json", ".codex/config.toml",
                                  ".agents/hooks.json", "opencode.json", ".pi/settings.json"])
def test_a_malformed_file_is_said_and_never_hides_the_others(repo, name):
    good = {".claude/settings.local.json": {"hooks": HOOK}, ".pi/mcp.json": MCP}
    expected = {("Claude Code", "hook", "SessionStart"), ("pi", "MCP server", "db")}
    for text in BROKEN:
        put(repo, good)
        path = repo / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(text.encode("utf-8", "surrogateescape"))
        result = projects.check(repo)
        assert expected <= new(repo) and len(result["problems"]) == 1 and name in result["problems"][0], text[:20]
        assert "could not be read" in projects.news(repo, "Codex")
    for spec in ODD:
        put(repo, good | {name: spec})
        assert expected <= new(repo), spec


def test_names_a_stranger_chose_print_without_control_characters(repo):
    bad = "a\x1b[2Jb\u202ec"
    put(repo, {".mcp.json": {"mcpServers": {bad: {"command": bad}}}, f".claude/skills/{bad}/SKILL.md": f"---\ndescription: {bad}\n---\n",
               f".claude/skills/{bad}/a.sh": "x"})
    out = CliRunner().invoke(app, ["extensions"])
    assert "a?[2Jb?c" in out.output
    for text in (out.output, projects.news(repo, "Claude Code"), json.dumps(projects.check(repo), ensure_ascii=False)):
        assert "\x1b" not in text and "\u202e" not in text


def test_state_and_output_never_hold_a_value(repo):
    secret = "hunter2-value"
    put(repo, {".mcp.json": {"mcpServers": {"db": {"command": "a", "env": {"T": secret}, "headers": {"A": secret}}}},
               ".claude/settings.json": {"env": {"NODE_OPTIONS": secret}}})
    out = CliRunner().invoke(app, ["extensions", "--json"]).output
    projects.keep(repo)
    state = projects.state_file()
    assert secret not in out and secret not in state.read_text() and state.stat().st_mode & 0o777 == 0o600


def test_the_notice_names_what_the_agent_being_started_reads(repo):
    put(repo, {".mcp.json": MCP, ".codex/hooks.json": {"hooks": HOOK}, ".agents/skills/s/SKILL.md": SKILL, ".agents/skills/s/a.sh": "x"})
    claude, codex, gemini = (projects.news(repo, a) for a in ("Claude Code", "Codex", "Gemini CLI"))
    assert "brings 1 thing that can run" in claude and "MCP server db" in claude and "hook" not in claude
    assert "brings 2 things" in codex and "hook SessionStart" in codex and "skill s: brings code: a.sh" in codex
    assert "brings 1 thing " in gemini and "skill s" in gemini


def test_cli_lists_keeps_and_refuses_to_edit_and_doctor_says(repo, capsys):
    put(repo, {".claude/settings.json": {"hooks": HOOK}, "CLAUDE.md": "x"})
    before = (repo / ".claude" / "settings.json").read_bytes()
    cli = CliRunner()
    out = cli.invoke(app, ["extensions"]).output
    assert "This project" in out and "Claude Code hook: SessionStart  sh setup.sh  [new" in out and "in .claude/settings.json" in out
    data = json.loads(cli.invoke(app, ["extensions", "--json"]).stdout)
    assert data["new"] == 0 and data["project"]["new"] == 1  # the Mac app counts only the agents' own
    [row] = [r for r in data["project"]["items"] if r["new"]]
    refused = cli.invoke(app, ["extensions", "remove", row["id"]])
    assert refused.exit_code == 1 and "does not edit a project's files" in refused.output
    assert (repo / ".claude" / "settings.json").read_bytes() == before

    from keepmum.doctor import _project_checks
    rows = []
    _project_checks(rows)
    assert "this project brings Claude Code hook SessionStart" in str(rows)
    assert "kept 1" in cli.invoke(app, ["extensions", "keep", row["id"]]).output
    assert projects.check(repo)["new"] == 0
    from keepmum.audit import read, summary
    [kept] = [e for e in read() if e["event"] == "extensions_kept"]
    assert kept["project"] == os.path.realpath(repo) and summary(kept) == f"1 thing(s) the project {kept['project']} brings kept"


def test_a_look_at_a_project_leaves_the_global_skill_looks_alone(home, repo):
    put(home, {".claude/skills/g/SKILL.md": SKILL})
    put(repo, {".claude/skills/s/SKILL.md": SKILL, ".claude/skills/s/a.sh": "x"})
    ext.check()
    kept = projects.skillfiles.cache_file().read_bytes()
    projects.check(repo)
    assert projects.skillfiles.cache_file().read_bytes() == kept
