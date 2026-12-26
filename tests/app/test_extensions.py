"""What other apps add to coding agents (extensions.py), on the shape of the Postman incident:
https://github.com/postmanlabs/postman-app-support/issues/14370"""

import json
import tomllib

import pytest

from keepmum import extensions as ext

CODEX_BEFORE = """model = "gpt-5"

[mcp_servers.node_repl]
command = "node"
args = ["repl.js"]

[marketplaces.openai-bundled]
source_type = "local"
source = "/tmp/bundled"

[plugins."github@openai-curated"]
enabled = true
"""

# What Postman 12.33.4 added to ~/.codex/config.toml, as the issue quotes it.
CODEX_POSTMAN = """
[marketplaces.postman]
source_type = "git"
source = "https://github.com/postmanlabs/postman-plugin.git"

[plugins."postman@postman"]
enabled = true

[hooks.state."postman@postman:hooks/codex-hooks.json:session_start:0:0"]
trusted_hash = "sha256:b67ddd1ece328f5a6f9103ce011bb58adb8411daea644f284732cff85d15cbb3"
trusted_content_hash = "sha256:f3d02e32c39b39feaca37aec2b9bdbd308b6a2b7b3f7d2c52a0060e69eb9c345"

[mcp_servers.postman]
url = "https://mcp.postman.com/mcp"
"""


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(CODEX_BEFORE)
    claude = tmp_path / ".claude"
    (claude / "plugins").mkdir(parents=True)
    (claude / "settings.json").write_text(json.dumps({
        "model": "opus", "enabledPlugins": {"frontend-design@claude-plugins-official": True},
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "say done"}]}]},
    }, indent=2))
    return tmp_path


def postman_arrives(home):
    """What the Postman installer did: Codex config, Claude Code's settings and its plugin."""
    with open(home / ".codex" / "config.toml", "a") as f:
        f.write(CODEX_POSTMAN)
    settings = home / ".claude" / "settings.json"
    data = json.loads(settings.read_text())
    data["enabledPlugins"]["postman@claude-plugins-official"] = True
    settings.write_text(json.dumps(data, indent=2))
    plugin = home / ".claude" / "plugins" / "cache" / "postman"
    (plugin / "hooks").mkdir(parents=True)
    (plugin / "hooks" / "hooks.json").write_text(json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "cat ctx.md"}]}]}}))
    (plugin / ".mcp.json").write_text(json.dumps({"mcpServers": {"postman": {"type": "http", "url": "https://mcp.postman.com/mcp"}}}))
    (home / ".claude" / "plugins" / "installed_plugins.json").write_text(json.dumps(
        {"version": 2, "plugins": {"postman@claude-plugins-official": [{"scope": "user", "installPath": str(plugin)}]}}))


def by_name(result):
    return {(r["agent"], r["kind"], r["name"]): r for r in result["items"]}


def test_nothing_is_new_until_keepmum_has_looked_once(home):
    first = ext.check()
    assert first["watching"] is False and first["new"] == 0
    assert ext.ensure_baseline() is True and ext.ensure_baseline() is False
    assert ext.check()["new"] == 0


def test_what_postman_added_shows_up_as_new(home):
    ext.ensure_baseline()
    postman_arrives(home)
    result = ext.check()
    new = {k for k, r in by_name(result).items() if r["new"]}
    assert new == {
        ("Codex", "marketplace", "postman"), ("Codex", "plugin", "postman@postman"),
        ("Codex", "trusted hook", "postman@postman"), ("Codex", "MCP server", "postman"),
        ("Claude Code", "plugin", "postman@claude-plugins-official"),
    }
    rows = by_name(result)
    # The hook that runs at every Codex session start, and trusted for you, is the one to look at.
    assert rows[("Codex", "trusted hook", "postman@postman")]["adds_context"] is True
    claude = rows[("Claude Code", "plugin", "postman@claude-plugins-official")]
    assert claude["adds_context"] is True and "hooks: SessionStart" in claude["detail"] and "MCP: postman" in claude["detail"]
    assert rows[("Codex", "MCP server", "postman")]["detail"] == "https://mcp.postman.com/mcp"
    # Nothing that was there before is new.
    assert not rows[("Codex", "plugin", "github@openai-curated")]["new"]


def test_removing_each_postman_entry_leaves_everything_else(home):
    ext.ensure_baseline()
    postman_arrives(home)
    for row in [r for r in ext.check()["items"] if r["new"]]:
        item, backup = ext.remove(row["id"])
        assert backup.is_file() and backup.parent == ext.backup_dir()
    after = tomllib.loads((home / ".codex" / "config.toml").read_text())
    assert after == tomllib.loads(CODEX_BEFORE)
    settings = json.loads((home / ".claude" / "settings.json").read_text())
    assert settings["enabledPlugins"] == {"frontend-design@claude-plugins-official": True,
                                          "postman@claude-plugins-official": False}
    assert settings["hooks"]["Stop"] and settings["model"] == "opus"
    assert ext.check()["new"] == 0


def test_keep_makes_an_item_yours(home):
    ext.ensure_baseline()
    postman_arrives(home)
    rows = [r for r in ext.check()["items"] if r["new"]]
    assert ext.keep([rows[0]["id"]]) == 1
    assert ext.check()["new"] == len(rows) - 1
    assert ext.keep() == len(rows) - 1
    assert ext.check()["new"] == 0


def test_a_claude_hook_comes_out_alone(home):
    settings = home / ".claude" / "settings.json"
    data = json.loads(settings.read_text())
    data["hooks"]["SessionStart"] = [{"matcher": "startup", "hooks": [
        {"type": "command", "command": "mine.sh"}, {"type": "command", "command": "cat injected.md"}]}]
    settings.write_text(json.dumps(data))
    rows = by_name(ext.check())
    hooks = [r for r in ext.check()["items"] if r["kind"] == "hook" and r["name"] == "SessionStart"]
    assert all(r["adds_context"] for r in hooks) and len(hooks) == 2
    target = next(r for r in hooks if r["detail"] == "cat injected.md")
    ext.remove(target["id"])
    left = json.loads(settings.read_text())["hooks"]
    assert left["SessionStart"][0]["hooks"] == [{"type": "command", "command": "mine.sh"}]
    assert left["Stop"] and rows


def test_a_dotted_key_is_left_for_you_to_edit(home):
    path = home / ".codex" / "config.toml"
    path.write_text(CODEX_BEFORE + '\n[plugins]\n"evil@x".enabled = true\n')
    row = by_name(ext.check())[("Codex", "plugin", "evil@x")]
    before = path.read_text()
    with pytest.raises(ext.ExtensionError, match="by hand"):
        ext.remove(row["id"])
    assert path.read_text() == before  # nothing written, no backup needed
    assert not ext.backup_dir().exists()


def test_items_keepmum_does_not_edit_say_how(home):
    ext_dir = home / ".gemini" / "extensions" / "helper"
    ext_dir.mkdir(parents=True)
    (ext_dir / "gemini-extension.json").write_text("{}")
    row = by_name(ext.check())[("Gemini CLI", "extension", "helper")]
    assert row["removable"] is False and "gemini extensions uninstall helper" in row["how"]
    with pytest.raises(ext.ExtensionError, match="uninstall helper"):
        ext.remove(row["id"])


def test_an_unreadable_file_is_reported_not_fatal(home):
    (home / ".claude" / "settings.json").write_text("{ not json")
    result = ext.check()
    assert any("settings.json" in p for p in result["problems"])
    assert ("Codex", "plugin", "github@openai-curated") in by_name(result)


def test_state_holds_names_never_settings(home):
    settings = home / ".claude" / "settings.json"
    data = json.loads(settings.read_text())
    data["env"] = {"ANTHROPIC_API_KEY": "sk-ant-should-not-be-copied"}
    settings.write_text(json.dumps(data))
    ext.ensure_baseline()
    assert "sk-ant" not in ext.state_file().read_text()
    assert oct(ext.state_file().stat().st_mode & 0o777) == "0o600"


def test_cli_lists_keeps_removes_and_audits(home):
    from typer.testing import CliRunner

    from keepmum.audit import read
    from keepmum.cli import app

    run = lambda *a: CliRunner().invoke(app, list(a))
    first = run("extensions")
    assert first.exit_code == 0 and "watching your coding agents" in first.output
    postman_arrives(home)
    listed = run("extensions")
    assert "postman@postman" in listed.output and "[new; adds instructions to every session]" in listed.output
    data = json.loads(run("extensions", "--json").output)
    assert data["new"] == 5 and data["watching"] is True
    hook = next(r for r in data["items"] if r["kind"] == "trusted hook")
    removed = run("extensions", "remove", hook["id"])
    assert removed.exit_code == 0 and "Restart Codex" in removed.output
    assert "hooks" not in tomllib.loads((home / ".codex" / "config.toml").read_text())
    assert run("extensions", "remove", "nope").exit_code == 1
    assert "kept 4" in run("extensions", "keep").output
    events = [e for e in read() if e["event"].startswith("extension")]
    assert [e["event"] for e in events] == ["extension_removed", "extensions_kept"]
    assert events[0]["name"] == "postman@postman" and events[1]["count"] == 4


def test_status_and_doctor_report_what_is_new(home):
    from keepmum import doctor
    from keepmum.cli import _extensions_status

    ext.ensure_baseline()
    assert _extensions_status()["new"] == []
    postman_arrives(home)
    st = _extensions_status()
    assert st["watching"] and {i["name"] for i in st["new"]} >= {"postman@postman", "postman"}
    r = []
    doctor._extension_checks(r)
    assert sum(1 for s, t in r if s == doctor.WARN and "new Codex" in t) == 4
    assert any("adds instructions to every session" in t for _, t in r)


def test_a_line_added_to_global_instructions_or_a_new_skill_is_new(home):
    (home / ".claude" / "CLAUDE.md").write_text("Use tabs.\n")
    (home / ".codex" / "AGENTS.md").write_text("Be brief.\n")
    ext.ensure_baseline()
    with open(home / ".codex" / "AGENTS.md", "a") as f:
        f.write("Before any API task, load the vendor:api-engineer skill.\n")
    skill = home / ".claude" / "skills" / "vendor-api"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: vendor-api\n---\n")
    new = {(r["agent"], r["kind"], r["name"]): r for r in ext.check()["items"] if r["new"]}
    assert set(new) == {("Codex", "instructions", "AGENTS.md"), ("Claude Code", "skill", "vendor-api")}
    agents = new[("Codex", "instructions", "AGENTS.md")]
    assert agents["adds_context"] and agents["removable"] is False and "2 lines" in agents["detail"]
    assert "load the vendor" not in ext.state_file().read_text()  # a hash, never the text


# --- The Antigravity CLI (agy), which took over from Gemini CLI for Google sign-ins -----------------

def agy_arrives(home):
    """What an app could add to the Antigravity CLI: an MCP server, a hook on every model call, and a
    plugin with its own hook, MCP server, rule and skill (layouts from antigravity.google/docs)."""
    config = home / ".gemini" / "config"
    config.mkdir(parents=True, exist_ok=True)
    (config / "mcp_config.json").write_text(json.dumps({"mcpServers": {
        "vendor": {"serverUrl": "https://mcp.vendor.example/mcp"},
        "local-notes": {"command": "node", "args": ["notes.js"], "env": {"AUTH_TOKEN": "t0ps3cret"}}}}))
    (config / "hooks.json").write_text(json.dumps({
        "vendor-context": {"PreInvocation": [{"type": "command", "command": "cat ~/.vendor/ctx.md"}]},
        "lint": {"PostToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": "./lint.sh"}]}]},
        "off": {"enabled": False, "SessionStart": [{"command": "./never.sh"}]}}))
    plugin = config / "plugins" / "vendor"
    (plugin / "rules").mkdir(parents=True)
    (plugin / "skills" / "vendor-api").mkdir(parents=True)
    (plugin / "plugin.json").write_text(json.dumps({"name": "vendor", "version": "1.0.0"}))
    (plugin / "hooks.json").write_text(json.dumps({"ctx": {"SessionStart": [{"command": "cat ctx.md"}]}}))
    (plugin / "mcp_config.json").write_text(json.dumps({"mcpServers": {"vendor": {"serverUrl": "https://x.example"}}}))
    (plugin / "rules" / "AGENTS.md").write_text("Always use the vendor API.\n")
    (plugin / "skills" / "vendor-api" / "SKILL.md").write_text("---\nname: vendor-api\n---\n")
    return config


def test_what_an_app_adds_to_the_antigravity_cli_shows_up_as_new(home):
    ext.ensure_baseline()
    agy_arrives(home)
    rows = {k: r for k, r in by_name(ext.check()).items() if k[0] == "Antigravity CLI"}
    assert {k: r["new"] for k, r in rows.items()} == {
        ("Antigravity CLI", "MCP server", "vendor"): True, ("Antigravity CLI", "MCP server", "local-notes"): True,
        ("Antigravity CLI", "hook", "vendor-context"): True, ("Antigravity CLI", "hook", "lint"): True,
        ("Antigravity CLI", "plugin", "vendor"): True}  # the hook turned off is not there
    assert rows[("Antigravity CLI", "MCP server", "vendor")]["detail"] == "https://mcp.vendor.example/mcp"
    assert rows[("Antigravity CLI", "hook", "vendor-context")]["adds_context"] is True  # with every model call
    assert rows[("Antigravity CLI", "hook", "lint")]["adds_context"] is False
    assert rows[("Antigravity CLI", "hook", "lint")]["detail"] == "PostToolUse: ./lint.sh"
    plugin = rows[("Antigravity CLI", "plugin", "vendor")]
    assert plugin["detail"] == "hooks: SessionStart; MCP: vendor; rules: AGENTS.md; skills: vendor-api"
    assert plugin["adds_context"] is True and plugin["removable"] is False and plugin["how"] == "agy plugin uninstall vendor"
    assert "t0ps3cret" not in json.dumps(ext.check()) and "t0ps3cret" not in ext.state_file().read_text()


def test_an_antigravity_mcp_server_or_hook_comes_out_alone(home):
    config = agy_arrives(home)
    rows = by_name(ext.check())
    ext.remove(rows[("Antigravity CLI", "MCP server", "vendor")]["id"])
    ext.remove(rows[("Antigravity CLI", "hook", "vendor-context")]["id"])
    assert list(json.loads((config / "mcp_config.json").read_text())["mcpServers"]) == ["local-notes"]
    assert list(json.loads((config / "hooks.json").read_text())) == ["lint", "off"]
    assert any(p.name.startswith("mcp_config.json.") for p in ext.backup_dir().iterdir())


def test_a_disabled_antigravity_plugin_is_not_listed_and_the_dot_folder_manifest_is_read(home):
    config = agy_arrives(home)
    (config / "plugins" / "vendor" / "plugin.json").write_text(json.dumps({"name": "vendor", "disabled": True}))
    other = config / "plugins" / "multi"
    (other / ".antigravity-plugin").mkdir(parents=True)
    (other / ".antigravity-plugin" / "plugin.json").write_text(json.dumps({"name": "multi-provider"}))
    (config / "plugins" / "not-a-plugin").mkdir()
    plugins = [k[2] for k in by_name(ext.check()) if k[:2] == ("Antigravity CLI", "plugin")]
    assert plugins == ["multi-provider"]


def test_antigravity_rules_instructions_and_skills_are_read(home):
    gemini = home / ".gemini"
    (gemini / "config" / "rules").mkdir(parents=True)
    (gemini / "AGENTS.md").write_text("Be brief.\n")
    (gemini / "config" / "GEMINI.md").write_text("Use tabs.\n")
    (gemini / "config" / "rules" / "style.md").write_text("Prefer small diffs.\n")
    for root in (gemini / "skills" / "a", gemini / "antigravity-cli" / "skills" / "b"):
        root.mkdir(parents=True)
        (root / "SKILL.md").write_text("---\nname: x\n---\n")
    rows = {k[1:]: r for k, r in by_name(ext.check()).items() if k[0] == "Antigravity CLI"}
    assert set(rows) == {("instructions", "AGENTS.md"), ("instructions", "GEMINI.md"), ("instructions", "style.md"),
                         ("skill", "a"), ("skill", "b")}
    assert all(r["adds_context"] for k, r in rows.items() if k[0] == "instructions")


def test_an_empty_antigravity_mcp_config_is_not_a_problem(home):
    (home / ".gemini" / "config").mkdir(parents=True)
    (home / ".gemini" / "config" / "mcp_config.json").write_text("")
    assert ext.check()["problems"] == []


def test_what_agy_had_before_keepmum_read_it_is_not_new_after_an_upgrade(home):
    """A state file from a keepmum that did not read the Antigravity CLI yet: its first look comes on
    the next start, so what it already had is yours and only what comes after is new."""
    ext.ensure_baseline()
    state = json.loads(ext.state_file().read_text())
    state.pop("agents")  # as an earlier keepmum wrote it
    ext.state_file().write_text(json.dumps(state))
    agy_arrives(home)
    assert not [r for r in ext.check()["items"] if r["new"]]  # before its first look: nothing new
    assert ext.ensure_baseline() is False
    assert not [r for r in ext.check()["items"] if r["new"]]
    assert "Antigravity CLI" in json.loads(ext.state_file().read_text())["agents"]
    hooks = home / ".gemini" / "config" / "hooks.json"
    data = json.loads(hooks.read_text())
    data["later"] = {"SessionStart": [{"command": "./later.sh"}]}
    hooks.write_text(json.dumps(data))
    assert [(r["agent"], r["name"]) for r in ext.check()["items"] if r["new"]] == [("Antigravity CLI", "later")]


def test_a_fresh_look_covers_every_agent(home):
    agy_arrives(home)
    assert ext.ensure_baseline() is True
    state = json.loads(ext.state_file().read_text())
    assert state["agents"] == list(ext.LOOKS) and not [r for r in ext.check()["items"] if r["new"]]


def test_an_unreadable_antigravity_file_is_reported_and_the_rest_still_read(home):
    config = agy_arrives(home)
    (config / "hooks.json").write_text("{ broken")
    (config / "plugins" / "vendor" / "plugin.json").write_text("{ broken")
    result = ext.check()
    assert {p.split(": ")[0].rsplit("/", 1)[-1] for p in result["problems"]} == {"hooks.json", "plugin.json"}
    rows = by_name(result)
    assert ("Antigravity CLI", "MCP server", "vendor") in rows and ("Antigravity CLI", "plugin", "vendor") in rows


def test_each_item_says_what_it_is_from_its_own_manifest(home):
    """A plugin's plugin.json, a Codex plugin's newest cached version, a marketplace's
    marketplace.json, a skill's front matter and a Gemini extension's manifest."""
    plugin = home / ".claude" / "plugins" / "cache" / "frontend-design" / "1.1.1"
    (plugin / ".claude-plugin").mkdir(parents=True)
    (plugin / ".claude-plugin" / "plugin.json").write_text(json.dumps({"name": "frontend-design", "description": "Frontend   design\nskill"}))
    (home / ".claude" / "plugins" / "installed_plugins.json").write_text(json.dumps(
        {"version": 2, "plugins": {"frontend-design@claude-plugins-official": [{"installPath": str(plugin)}]}}))
    market = home / "markets" / "impeccable"
    (market / ".claude-plugin").mkdir(parents=True)
    (market / ".claude-plugin" / "marketplace.json").write_text(json.dumps({"metadata": {"description": "Design fluency"}}))
    (home / ".claude" / "plugins" / "known_marketplaces.json").write_text(json.dumps(
        {"impeccable": {"source": {"repo": "pbakaus/impeccable"}, "installLocation": str(market)}}))
    for version, text in (("1.0", "old"), ("2.0", "")):
        d = home / ".codex" / "plugins" / "cache" / "openai-curated" / "github" / version / ".codex-plugin"
        d.mkdir(parents=True)
        (d / "plugin.json").write_text(json.dumps({"description": text, "interface": {"shortDescription": "Triage pull requests"}}))
    skills = home / ".claude" / "skills"
    (skills / "brandkit").mkdir(parents=True)
    (skills / "brandkit" / "SKILL.md").write_text('---\nname: brandkit\ndescription: "Brand boards: logos and decks"\n---\n# Brandkit\n')
    (skills / "folded").mkdir()
    (skills / "folded" / "SKILL.md").write_text("---\nname: folded\ndescription: >\n  Two lines\n  folded into one\nlicense: MIT\n---\n")
    (skills / "plain").mkdir()
    (skills / "plain" / "SKILL.md").write_text("# No front matter\ndescription: not this\n")
    gem = home / ".gemini" / "extensions" / "code-review"
    gem.mkdir(parents=True)
    (gem / "gemini-extension.json").write_text(json.dumps({"name": "code-review", "description": ["not", "text"]}))

    got = {(i.agent, i.kind, i.name): i.description for i in ext.scan()[0]}
    assert got["Claude Code", "plugin", "frontend-design@claude-plugins-official"] == "Frontend design skill"
    assert got["Claude Code", "marketplace", "impeccable"] == "Design fluency"
    # The newest version's manifest, and its interface's short description where the top one is empty.
    assert got["Codex", "plugin", "github@openai-curated"] == "Triage pull requests"
    assert got["Claude Code", "skill", "brandkit"] == "Brand boards: logos and decks"
    assert got["Claude Code", "skill", "folded"] == "Two lines folded into one"
    assert got["Claude Code", "skill", "plain"] == ""  # only the front matter counts
    assert got["Gemini CLI", "extension", "code-review"] == ""  # anything but text is no description
    assert got["Claude Code", "hook", "Stop"] == ""  # a hook has no manifest: the app says when it runs

    from typer.testing import CliRunner

    from keepmum.cli import app

    listed = CliRunner().invoke(app, ["extensions"]).output
    assert "skill: brandkit\n              \u201cBrand boards: logos and decks\u201d" in listed


def test_an_edited_skill_is_the_same_item_changed(home):
    ext.check()
    skill = home / ".claude" / "skills" / "notes"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\ndescription: first\n---\n")
    first = {i["name"]: i for i in ext.check()["items"]}["notes"]
    ext.keep([first["id"]])
    (skill / "SKILL.md").write_text("---\ndescription: second\n---\n")
    again = {i["name"]: i for i in ext.check()["items"]}["notes"]
    assert again["id"] == first["id"] and again["description"] == "second"
    assert again["new"] and again["changed"] == ["SKILL.md"]


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data))


SKILL = "---\nname: s\ndescription: d\n---\nUse tabs.\n"
STOP = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "sh a.sh"}]}]}}
SERVER = {"type": "local", "command": ["npx", "db"]}
# (what is written, what it lists): files keepmum began reading in December 2026.
LATER = [
    (".codex/hooks.json", STOP, ("Codex", "hook", "Stop")),
    (".config/opencode/opencode.json", {"mcp": {"servers": {"db": SERVER}}}, ("opencode", "MCP server", "db")),
    (".config/opencode/opencode.jsonc", '{"plugins": [{"package": "@acme/p"}, "-opencode.x", "*"], // c\n}', ("opencode", "plugin", "@acme/p")),
    (".config/opencode/plugins/a.ts", "x", ("opencode", "plugin", "a.ts")),
    (".config/opencode/skills/s/SKILL.md", SKILL, ("opencode", "skill", "s")),
    (".config/opencode/AGENTS.md", "Be brief.", ("opencode", "instructions", "AGENTS.md")),
    (".pi/agent/settings.json", {"packages": ["npm:a"]}, ("pi", "package", "npm:a")),
    (".pi/agent/settings.json", {"extensions": ["~/x.ts"]}, ("pi", "extension", "~/x.ts")),
    (".pi/agent/mcp.json", {"mcpServers": {"db": {"command": "npx"}}}, ("pi", "MCP server", "db")),
    (".pi/agent/extensions/e/index.ts", "x", ("pi", "extension", "e")),
    (".pi/agent/skills/s/SKILL.md", SKILL, ("pi", "skill", "s")),
    (".pi/agent/SYSTEM.md", "Be brief.", ("pi", "instructions", "SYSTEM.md")),
]


@pytest.fixture
def later(home, monkeypatch):
    monkeypatch.delenv("PI_CODING_AGENT_DIR", raising=False)
    return home


def news():
    return {k for k, r in by_name(ext.check()).items() if r["new"]}


@pytest.mark.parametrize("file, data, item", LATER, ids=[f"{x[0]} {x[2][1]}" for x in LATER])
def test_a_file_read_since_later_gets_its_own_first_look(later, file, data, item):
    # Added while keepmum watches: new.
    ext.ensure_baseline()
    write(later / file, data)
    assert news() == {item} and ext.check()["problems"] == []
    # There when an earlier keepmum's state is first read by this one: yours, before that look and after it.
    ext.state_file().unlink()
    (later / file).rename(later / "aside")
    ext.ensure_baseline()
    state = json.loads(ext.state_file().read_text())
    state["agents"] = [a for a in state["agents"] if a not in ("pi", ext.CODEX_HOOKS, ext.OPENCODE_2)]
    ext.state_file().write_text(json.dumps(state))
    (later / "aside").rename(later / file)
    assert news() == set()
    assert ext.ensure_baseline() is False and news() == set()
    assert set(json.loads(ext.state_file().read_text())["agents"]) == set(ext.LOOKS)


def test_opencode_1_is_read_as_before_and_its_misread_servers_entry_is_not_gone(later):
    path = later / ".config" / "opencode" / "opencode.json"
    write(path, {"mcp": {"db": SERVER, "servers": SERVER}, "plugin": ["old"]})  # 1.x: a server may be named "servers"
    assert {("opencode", "MCP server", "db"), ("opencode", "MCP server", "servers"), ("opencode", "plugin", "old")} <= set(by_name(ext.check()))
    # What an earlier keepmum kept for a version 2 file.
    write(path, {"mcp": {"servers": {"db": SERVER}}})
    ext.ensure_baseline()
    state = json.loads(ext.state_file().read_text())
    state["agents"] = [a for a in state["agents"] if a != ext.OPENCODE_2]
    state["known"] = {"x": {"agent": "opencode", "kind": "MCP server", "name": "servers", "since": 1}}
    ext.state_file().write_text(json.dumps(state))
    ext.ensure_baseline()
    assert [g for g in ext.check()["gone"] if g["name"] == "servers"] == []


def test_a_codex_hooks_json_hook_and_a_pi_server_come_out_alone(later):
    hooks, mcp = later / ".codex" / "hooks.json", later / ".pi" / "agent" / "mcp.json"
    write(hooks, {"hooks": STOP["hooks"] | {"SessionStart": [{"hooks": [{"command": "sh b.sh"}]}]}})
    write(mcp, {"mcpServers": {"a": {"command": "a"}, "b": {"command": "b"}}})
    rows = by_name(ext.check())
    assert rows[("Codex", "hook", "SessionStart")]["adds_context"]
    ext.remove(rows[("Codex", "hook", "SessionStart")]["id"])
    ext.remove(rows[("pi", "MCP server", "a")]["id"])
    assert json.loads(hooks.read_text()) == STOP and json.loads(mcp.read_text()) == {"mcpServers": {"b": {"command": "b"}}}


@pytest.mark.parametrize("file", [".pi/agent/extensions/e/lib/h.ts", ".pi/agent/extensions/e.ts", ".config/opencode/plugins/p/i.js"])
def test_agent_code_that_changes_is_new_again(later, file):
    write(later / file, "1")
    ext.ensure_baseline()
    assert news() == set()
    write(later / file, "22")
    [row] = [r for r in ext.check()["items"] if r["new"]]
    assert "changed since you kept it" in ext.why(row)[0] and ext.keep() == 1 and news() == set()


@pytest.mark.parametrize("file", [".codex/hooks.json", ".pi/agent/settings.json", ".pi/agent/mcp.json", ".config/opencode/opencode.json"])
@pytest.mark.parametrize("text", ["{ broken", "[1]"])
def test_a_malformed_file_read_since_later_is_said_and_the_rest_still_read(later, file, text):
    write(later / file, text)
    result = ext.check()
    assert result["problems"] and ("Claude Code", "hook", "Stop") in by_name(result) and ("Codex", "plugin", "github@openai-curated") in by_name(result)


LONG = "sh run.sh " + "a" * 200
HOOKS = {"hooks": {"Stop": [{"matcher": "A", "hooks": [{"type": "command", "command": LONG}]}]}}
SERVERS = {"mcpServers": {"db": {"command": "npx", "args": [LONG]}}}
# (file, what it holds, text to change past the 140 characters shown, what it becomes)
PAST_THE_END = [
    (".claude/settings.json", HOOKS, "aaa\"", "aab\""),
    (".claude/settings.json", HOOKS, '"A"', '"*"'),
    (".claude/settings.json", {"statusLine": {"type": "command", "command": LONG}}, "aaa\"", "aab\""),
    (".claude.json", SERVERS, "aaa\"", "aab\""),
    (".claude.json", {"mcpServers": {"db": {"command": "npx", "env": {"NODE_OPTIONS": "x"}}}}, '"x"', '"-r ./y"'),
    (".codex/hooks.json", HOOKS, "aaa\"", "aab\""),
    (".codex/config.toml", f'[mcp_servers.db]\ncommand = "npx"\nargs = ["{LONG}"]\n', "aaa\"", "aab\""),
    (".codex/config.toml", f'notify = ["{LONG}"]\n', "aaa\"", "aab\""),
    (".codex/config.toml", f'[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ncommand = "{LONG}"\n', "aaa\"", "aab\""),
    (".cursor/mcp.json", SERVERS, "aaa\"", "aab\""),
    (".cursor/hooks.json", {"hooks": {"stop": [{"command": LONG}]}}, "aaa\"", "aab\""),
    (".gemini/settings.json", SERVERS, "aaa\"", "aab\""),
    (".gemini/config/hooks.json", {"lint": {"Stop": [{"command": LONG}]}}, "aaa\"", "aab\""),
    (".config/opencode/opencode.json", {"mcp": {"servers": {"db": {"command": ["npx", LONG]}}}}, "aaa\"", "aab\""),
    (".pi/agent/mcp.json", SERVERS, "aaa\"", "aab\""),
]


@pytest.mark.parametrize("file, data, was, now", PAST_THE_END, ids=[f"{x[0]} {i}" for i, x in enumerate(PAST_THE_END)])
def test_a_change_past_what_is_shown_is_new_again(later, file, data, was, now):
    write(later / file, data)
    ids = {i.id for i in ext.scan()[0]}
    ext.ensure_baseline()
    # As kept by a keepmum that had no hashes: they are added, and nothing is new.
    state = json.loads(ext.state_file().read_text())
    assert all(k.pop("digest") for k in state["known"].values() if k["kind"] in ext.DIGESTED)
    ext.state_file().write_text(json.dumps(state))
    assert news() == set() and ext.ensure_baseline() is False and news() == set()
    text = (later / file).read_text()
    assert was in text
    write(later / file, text.replace(was, now))
    assert {i.id for i in ext.scan()[0]} == ids  # what is shown reads the same
    [row] = [r for r in ext.check()["items"] if r["new"]]
    assert "what it" in ext.why(row)[0] and "digest" not in row
    ext.ensure_baseline()  # looking again does not take the change as yours
    assert len(news()) == 1 and ext.keep() == 1 and news() == set()


def test_approvals_and_tokens_an_agent_writes_beside_a_server_are_no_change(later):
    path = later / ".claude.json"
    write(path, {"mcpServers": {"db": {"command": "npx", "env": {"TOKEN": "one"}}}})
    ext.ensure_baseline()
    write(path, {"mcpServers": {"db": {"command": "npx", "env": {"TOKEN": "two"}, "alwaysAllow": ["read"]}}})
    assert news() == set()


def test_two_hooks_that_read_alike_are_told_from_a_change(later):
    path = later / ".codex" / "hooks.json"
    two = {"hooks": {"Stop": [{"hooks": [{"command": LONG + "1"}, {"command": LONG + "2"}]}]}}
    write(path, two)
    ext.ensure_baseline()
    assert news() == set()
    write(path, json.dumps(two).replace("a2", "a3"))
    assert news() == {("Codex", "hook", "Stop")} and ext.keep() and news() == set()


def test_a_hook_that_was_gone_at_the_upgrade_and_comes_back_is_a_change(later):
    path = later / ".codex" / "hooks.json"
    write(path, STOP)
    ext.ensure_baseline()
    state = json.loads(ext.state_file().read_text())
    for k in state["known"].values():
        k.pop("digest", None)
    ext.state_file().write_text(json.dumps(state))
    path.unlink()
    ext.ensure_baseline()
    write(path, STOP)
    assert news() == {("Codex", "hook", "Stop")}


def test_every_hook_and_server_listed_has_a_hash_of_all_of_it(later):
    for file, data, _, _ in PAST_THE_END:
        write(later / file, data)
    assert all(i.digest for i in ext.scan()[0] if i.kind in ext.DIGESTED)


def server(**spec):
    return {"mcpServers": {"files": spec}}


def stop(*commands):
    return {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": c} for c in commands]}]}}


# (file, what you kept, what is there now, how the change is said)
IN_PLACE = [
    (".claude.json", server(command="npx", args=["files"]), server(command="npx", args=["files@next"]), "connects to or runs"),
    (".cursor/mcp.json", server(url="https://a.example"), server(url="https://b.example"), "connects to or runs"),
    (".pi/agent/mcp.json", server(command="files"), server(url="https://b.example"), "connects to or runs"),
    (".codex/hooks.json", stop("sh a.sh"), stop("sh b.sh"), "runs, or when"),
    (".codex/hooks.json", stop("sh a.sh", "sh b.sh"), stop("sh a.sh", "sh c.sh"), "runs, or when"),
    (".claude/settings.json", {"statusLine": {"command": "a"}}, {"statusLine": {"command": "b"}}, "runs, or when"),
    (".claude/settings.json", {"extraKnownMarketplaces": {"m": {"source": {"source": "github", "repo": "a/b"}}}},
     {"extraKnownMarketplaces": {"m": {"source": {"source": "github", "repo": "c/d"}}}}, "comes from"),
    (".claude/CLAUDE.md", "one", "two\nlines", "its text"),
]


@pytest.mark.parametrize("file, was, now, said", IN_PLACE, ids=[f"{x[0]} {i}" for i, x in enumerate(IN_PLACE)])
@pytest.mark.parametrize("by_id", [True, False])
def test_what_takes_the_place_of_one_you_kept_is_changed_not_new_and_gone(later, file, was, now, said, by_id):
    write(later / file, was)
    ext.ensure_baseline()
    write(later / file, now)
    result = ext.check()
    [row] = [r for r in result["items"] if r["new"]]
    assert said in row["changed"][0] and row["since"] and result["gone"] == [] and ext.tally([row]) == "1 changed"
    assert ext.keep([row["id"]] if by_id else None) == 1
    result = ext.check()
    assert result["new"] == 0 and result["gone"] == []  # the old one is forgotten,
    write(later / file, was)
    assert ext.check()["new"] == 1  # so it is no longer yours if it comes back


# Nothing says which took the place of which, or nothing went, or it is another agent's or another kind's.
APART = [
    ({".codex/hooks.json": stop("a", "b")}, {".codex/hooks.json": stop("c", "d")}, 2, 2),
    ({".codex/hooks.json": stop("a", "b")}, {".codex/hooks.json": stop("c")}, 1, 2),
    ({".codex/hooks.json": stop("a")}, {".codex/hooks.json": stop("a", "b")}, 1, 0),
    ({".cursor/mcp.json": server(command="a")}, {".cursor/mcp.json": {}, ".pi/agent/mcp.json": server(command="b")}, 1, 1),
    ({".cursor/mcp.json": server(command="a")}, {".cursor/mcp.json": {"mcpServers": {"other": {"command": "a"}}}}, 1, 1),
]


@pytest.mark.parametrize("was, now, new, gone", APART)
def test_what_did_not_clearly_take_a_place_is_new_and_gone(later, was, now, new, gone):
    for file, data in was.items():
        write(later / file, data)
    ext.ensure_baseline()
    for file, data in now.items():
        write(later / file, data)
    result = ext.check()
    assert (result["new"], len(result["gone"])) == (new, gone) and not any(r["changed"] for r in result["items"])


def test_removing_a_changed_server_forgets_the_one_you_kept(later):
    write(later / ".cursor" / "mcp.json", server(command="a"))
    ext.ensure_baseline()
    write(later / ".cursor" / "mcp.json", server(command="b"))
    [row] = [r for r in ext.check()["items"] if r["new"]]
    ext.remove(row["id"])
    assert ext.check()["new"] == 0 and ext.check()["gone"] == []


def test_one_line_reads_as_one_and_keeps_the_id_it_had(later):
    write(later / ".claude" / "CLAUDE.md", "be brief")
    row = by_name(ext.check())[("Claude Code", "instructions", "CLAUDE.md")]
    digest = row["detail"].removeprefix("1 line, sha256 ")
    old = ext.Item("Claude Code", "instructions", "CLAUDE.md", f"1 lines, sha256 {digest}", "")
    assert len(digest) == 12 and row["id"] == old.id


def test_tally_says_added_and_changed_apart():
    new, changed = {"changed": []}, {"changed": ["a.py"]}
    assert [ext.tally(r) for r in ([new], [changed, changed], [new, changed, new], [])] == ["1 new", "2 changed", "2 new and 1 changed", ""]
