"""A secret's placeholder the model writes into prose keeps its placeholder; written anywhere else, a local
tool gets the real value (prose.py). doc-01 on agy, Dec 5: the model copied the team's Slack webhook from
meeting notes into a proposal, keepmum put the real webhook back, and the document held it."""

import json
from collections import Counter

import pytest

from keepmum.audit import config_changes
from keepmum.gemini import restore_gemini
from keepmum.prose import MARK, PROSE_KEY, is_prose
from keepmum.responses import restore_responses
from keepmum.restore import DEFAULT_POLICY, TOOL, StreamRestorer, restore_response, restore_tool
from keepmum.vault import Vault

HOOK = "https://hooks.slack.com/services/" + "T0AAAAAAA/B0BBBBBBB/" + "x7Y8z9W0" * 3
TOKEN = "ghp_" + "a1B2c3D4" * 4 + "Zz9q"
NAME = "Priya Raman"


@pytest.fixture
def vault():
    v = Vault(bytes(range(32)))
    return v, v.placeholder("SECRET", HOOK), v.placeholder("SECRET", TOKEN), v.placeholder("PERSON", NAME)


def patch(*sections: str) -> str:
    return "*** Begin Patch\n" + "".join(sections) + "*** End Patch\n"


# (tool, input with {h} for the webhook's placeholder, {n} for a name's; where the webhook goes: how many times
# kept as its placeholder, how many restored). Each agent's way of writing a file.
WRITES = {
    # Write and edit tools
    "Claude Code Write, a .md": ("Write", {"file_path": "docs/proposal.md", "content": "Alerts: {h}, owner {n}"}, 1, 0),
    "Claude Code Write, .env": ("Write", {"file_path": ".env", "content": "HOOK={h}"}, 0, 1),
    "Claude Code Write, a YAML config": ("Write", {"file_path": "config/alerts.yml", "content": "hook: {h}"}, 0, 1),
    "Claude Code Write, README without extension": ("Write", {"file_path": "README", "content": "hook {h}"}, 1, 0),
    "Claude Code Write, a .txt (token.txt holds values)": ("Write", {"file_path": "hook.txt", "content": "{h}"}, 0, 1),
    "Claude Code Edit, a .md": ("Edit", {"file_path": "docs/p.md", "old_string": "Alerts:", "new_string": "Alerts: {h}"},
                                1, 0),
    "Claude Code Edit, a .md that already held it": (
        "Edit", {"file_path": "docs/p.md", "old_string": "hook {h}", "new_string": "webhook {h}"}, 0, 2),
    "Claude Code MultiEdit, a .md": ("MultiEdit", {"file_path": "NOTES.md", "edits": [
        {"old_string": "a", "new_string": "{h}"}]}, 1, 0),
    "agy write_file, a .md": ("write_file", {"Path": "/w/docs/p.md", "Content": "{h}", "Overwrite": True}, 1, 0),
    "agy write_file, .env": ("write_file", {"Path": "/w/.env", "Content": "HOOK={h}"}, 0, 1),
    "agy edit_file, a .md": ("edit_file", {"Path": "/w/docs/p.md", "Edits": [{"Target": "x", "Replacement": "{h}"}]},
                             1, 0),
    "agy edit_file, a .md that already held it": (
        "edit_file", {"Path": "/w/docs/p.md", "Target": "x {h}", "Replacement": "y {h}"}, 0, 2),
    "pi write, a .rst": ("write", {"path": "docs/index.rst", "content": "{h}"}, 1, 0),
    "pi edit, a .md": ("edit", {"path": "README.md", "edits": [{"oldText": "a", "newText": "{h}"}]}, 1, 0),
    "opencode write, a .mdx": ("write", {"filePath": "/w/site/post.mdx", "content": "{h}"}, 1, 0),
    "opencode edit, a JSON config": ("edit", {"filePath": "/w/app.json", "oldString": "\"\"", "newString": "\"{h}\""},
                                     0, 1),
    "Gemini CLI replace, a .md": ("replace", {"file_path": "/w/docs/p.md", "old_string": "a", "new_string": "{h}"},
                                  1, 0),
    # Patches
    "Codex apply_patch, a new .md": ("apply_patch", patch("*** Add File: docs/p.md\n+hook {h}\n"), 1, 0),
    "Codex apply_patch, a config": ("apply_patch", patch("*** Update File: app.yml\n@@\n-hook: x\n+hook: {h}\n"), 0, 1),
    "Codex apply_patch, a .md's context line": (
        "apply_patch", patch("*** Update File: README.md\n@@\n hook {h}\n-old\n+new\n"), 0, 1),
    "Codex apply_patch, a .md and a config": (
        "apply_patch", patch("*** Add File: docs/p.md\n+{h}\n", "*** Add File: .env\n+HOOK={h}\n"), 1, 1),
    "opencode patch, a .md": ("patch", {"input": patch("*** Add File: /w/docs/p.md\n+{h}\n")}, 1, 0),
    # Shell commands
    "here-document into a .md": ("Bash", {"command": "cat > docs/p.md <<'EOF'\n# Proposal\nAlerts: {h}\nEOF"}, 1, 0),
    "here-document into .env": ("Bash", {"command": "cat >> .env <<EOF\nHOOK={h}\nEOF"}, 0, 1),
    "here-document through tee into a .md": ("Bash", {"command": "tee docs/p.md <<-EOF >/dev/null\n\t{h}\n\tEOF"}, 1, 0),
    "echo into a .md": ("Bash", {"command": "echo 'Alerts: {h}' >> docs/p.md"}, 1, 0),
    "echo into .env": ("Bash", {"command": "echo \"HOOK={h}\" >> .env"}, 0, 1),
    "printf piped to tee a .md": ("Bash", {"command": "printf '%s\\n' {h} | tee -a NOTES.md"}, 1, 0),
    "a .md and .env in one command": ("Bash", {"command": "echo '{h}' > docs/p.md && echo 'HOOK={h}' >> .env"}, 1, 1),
    "curl's output saved to a .md": ("Bash", {"command": "curl -s -d x '{h}' > docs/reply.md"}, 0, 1),
    "git commit's message": ("Bash", {"command": "git add -A && git commit -m 'Alerts go to {h}'"}, 1, 0),
    "git commit -am": ("Bash", {"command": "git commit -am \"hook {h}\""}, 1, 0),
    "gh pr create's body": ("Bash", {"command": "gh pr create --title Alerts --body 'Hook: {h}'"}, 1, 0),
    "gh issue comment -b": ("Bash", {"command": "gh issue comment 12 -b \"{h}\""}, 1, 0),
    "Python writing a .md": ("Bash", {"command": "python3 - <<'PY'\nfrom pathlib import Path\n"
                                                 "Path('docs/p.md').write_text('hook {h}')\nPY"}, 1, 0),
    "Python writing a config": ("Bash", {"command": "python3 -c \"open('app.cfg','w').write('hook={h}')\""}, 0, 1),
    # fn-01 on Codex, Dec 6: the file renamed to a .txt and its old name written into MOVED.md, in one script.
    "Python renaming a file, then writing a .md": (
        "Bash", {"command": "python3 - <<'PY'\nfrom pathlib import Path\nm = [p for p in Path('.').iterdir()]\n"
                            "m[0].rename('backup.txt')\nPath('MOVED.md').write_text('backup-{h}.txt\\n')\nPY"}, 1, 0),
    "Python writing a .md and a config": (
        "Bash", {"command": "python3 - <<'PY'\nfrom pathlib import Path\nPath('docs/p.md').write_text('hook {h}')\n"
                            "Path('app.cfg').write_text('hook={h}')\nPY"}, 1, 1),
    "Python with open(...) as f": (
        "Bash", {"command": "python3 - <<'PY'\nwith open('NOTES.md', 'w') as f:\n    f.write('hook: {h}\\n')\n"
                            "open('.env', 'a').write('HOOK={h}\\n')\nPY"}, 1, 1),
    "Python, a path bound to a name": (
        "Bash", {"command": "python3 -c \"from pathlib import Path; d = Path('docs/p.md'); d.write_text('{h}')\""}, 1, 0),
    "Node writeFileSync of a README": (
        "Bash", {"command": "node -e \"require('fs').writeFileSync('README.md', 'hook {h}')\""}, 1, 0),
    "a shell's script, as Codex records it": (
        "Bash", {"command": "/bin/zsh -lc \"mv 'backup-{h}.txt' backup.txt && printf '%s\\\\n' 'backup-{h}.txt' > MOVED.md\""},
        1, 1),
    "apply_patch in a shell": ("Bash", {"command": "apply_patch <<'EOF'\n" + patch("*** Add File: a.md\n+{h}\n") + "EOF"},
                               1, 0),
    "Codex shell, argv": ("shell", {"command": ["bash", "-lc", "echo '{h}' > docs/p.md"]}, 1, 0),
    "Codex shell, argv git commit": ("shell", {"command": ["git", "commit", "-m", "hook {h}"]}, 1, 0),
    "agy run_command into a .md": ("run_command", {"CommandLine": "echo '{h}' > /w/docs/p.md"}, 1, 0),
    # Code mode
    "Codex code mode, a here-document": (
        "exec", 'await tools.exec_command({cmd: "cat > docs/p.md <<EOF\\nhook {h}\\nEOF"});\n', 1, 0),
    "Codex code mode, apply_patch": (
        "exec", 'await tools.apply_patch("*** Begin Patch\\n*** Add File: docs/p.md\\n+{h}\\n*** End Patch\\n");\n', 1, 0),
    "Codex code mode, a config": ("exec", 'await tools.exec_command({cmd: "echo \'HOOK={h}\' >> .env"});\n', 0, 1),
    "opencode code mode, write a .md": (
        "execute", {"code": 'await tools.write({filePath: "docs/p.md", content: "hook {h}"});\n'}, 1, 0),
    "pi code mode, write .env": ("codemode", {"code": 'await write({path: ".env", content: "HOOK={h}"});\n'}, 0, 1),
}


def _sub(value, h, n):
    if isinstance(value, str):
        return value.replace("{h}", h).replace("{n}", n)
    if isinstance(value, dict):
        return {k: _sub(v, h, n) for k, v in value.items()}
    if isinstance(value, list):
        return [_sub(v, h, n) for v in value]
    return value


@pytest.mark.parametrize("case", WRITES)
def test_a_secret_written_into_prose_keeps_its_placeholder(vault, case):
    v, h, _, n = vault
    tool, value, kept, restored = WRITES[case]
    counts = Counter()
    out = json.dumps(restore_tool(tool, _sub(value, h, n), v, DEFAULT_POLICY, counts), ensure_ascii=False)
    assert (out.count(h), out.count(HOOK)) == (kept, restored), out
    assert MARK not in out
    assert counts[(TOOL, tool, "keep", "prose", "SECRET")] == kept
    if "{n}" in json.dumps(value):
        assert NAME in out  # a name in a document is the document's: only secrets are kept


@pytest.mark.parametrize("case", [c for c in WRITES if WRITES[c][2]])
def test_the_setting_puts_them_back_in_prose_too(vault, case):
    v, h, _, n = vault
    tool, value, kept, restored = WRITES[case]
    out = json.dumps(restore_tool(tool, _sub(value, h, n), v, {**DEFAULT_POLICY, PROSE_KEY: "restore"}, Counter()),
                     ensure_ascii=False)
    assert h not in out and out.count(HOOK) == kept + restored


PROSE = ["docs/proposal.md", "/w/README.md", "notes.markdown", "index.rst", "guide.adoc", "todo.org", "post.mdx",
         "README", "CHANGELOG", "Notes.MD"]
NOT_PROSE = [".env", "config.yml", "app.json", "main.py", "hook.txt", "requirements.txt", "notebook.ipynb",
             "docs/conf.py", "Makefile", "id_ed25519", "docs/"]


@pytest.mark.parametrize("path", PROSE)
def test_a_document_is_prose(path):
    assert is_prose(path)


@pytest.mark.parametrize("path", NOT_PROSE)
def test_config_code_and_data_are_not(path):
    assert not is_prose(path)


def test_a_token_in_a_doc_and_the_same_token_in_config_in_one_call(vault):
    """Decided where each is written: the same placeholder is kept in the .md and restored in .env."""
    v, _, t, _ = vault
    cmd = f"cat > docs/setup.md <<'EOF'\nToken: {t}\nEOF\ncat >> .env <<'EOF'\nGITHUB_TOKEN={t}\nEOF\n"
    out = restore_tool("Bash", {"command": cmd}, v, DEFAULT_POLICY, Counter())["command"]
    doc, env = out.split("cat >> .env")
    assert t in doc and TOKEN not in doc and TOKEN in env and t not in env


# Each API's way of sending the call: the decision is made in every one.
def test_every_api_shape_keeps_it(vault):
    v, h, _, _ = vault
    content = f"Alerts: {h}"
    messages = restore_response({"content": [{"type": "tool_use", "id": "t", "name": "Write",
                                              "input": {"file_path": "docs/p.md", "content": content}}]}, v)
    assert messages["content"][0]["input"]["content"] == content
    chat = restore_tool("write_file", json.dumps({"Path": "docs/p.md", "Content": content}), v, DEFAULT_POLICY,
                        Counter(), parse=True)
    assert json.loads(chat)["Content"] == content
    gemini = restore_gemini({"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {
        "name": "write_file", "args": {"Path": "docs/p.md", "Content": content}}}]}}]}, v)
    assert gemini["candidates"][0]["content"]["parts"][0]["functionCall"]["args"]["Content"] == content
    responses = restore_responses({"output": [{"type": "custom_tool_call", "call_id": "c", "name": "apply_patch",
                                               "input": patch(f"*** Add File: docs/p.md\n+{content}\n")}]}, v)
    assert content in responses["output"][0]["input"] and HOOK not in responses["output"][0]["input"]
    stream = StreamRestorer(v)
    events = [
        {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "t", "name": "Write",
                                                                       "input": {}}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": json.dumps(
            {"file_path": "docs/p.md", "content": content})}},
        {"type": "content_block_stop", "index": 0}]
    raw = b"".join(stream.feed(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n".encode()) for e in events) + stream.close()
    assert h.encode() in raw and HOOK.encode() not in raw.replace(b"\\/", b"/")


def test_putting_secrets_back_in_prose_is_recorded_as_turning_protection_down():
    on = config_changes({"restore": dict(DEFAULT_POLICY)}, {"restore": {**DEFAULT_POLICY, PROSE_KEY: "restore"}})
    off = config_changes({"restore": {**DEFAULT_POLICY, PROSE_KEY: "restore"}}, {"restore": dict(DEFAULT_POLICY)})
    assert [(c["setting"], c["weakens"]) for c in on] == [(f"restore.{PROSE_KEY}", True)]
    assert [(c["setting"], c["weakens"]) for c in off] == [(f"restore.{PROSE_KEY}", False)]


def test_the_note_to_the_model_says_where_a_secret_is_restored_as_the_code_does():
    """Told to keep secrets out of "a .md or other document", a model left the token out of config/ci.yml too
    (multi-01 on Codex, Dec 30)."""
    from keepmum.prose import is_prose
    from keepmum.redact.requests import PLACEHOLDER_HINT

    wanted, _, kept = PLACEHOLDER_HINT.partition("The one exception")
    assert kept and "document" not in PLACEHOLDER_HINT
    for name in (".yml", ".json", ".toml", ".env"):
        assert name in wanted and name not in kept and not is_prose("config" + name)
    for name in (".md", ".rst", "README"):
        assert name in kept and name not in wanted and is_prose(name if name.isalpha() else "notes" + name)
