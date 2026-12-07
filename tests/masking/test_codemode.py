"""Codex code mode: each literal of an `exec` script gets the real values its nested tool may receive."""

import json
from collections import Counter

import pytest

from keepmum.codemode import parse, script_strings
from keepmum.restore import DEFAULT_POLICY, TOOL, restore_tool
from keepmum.vault import Vault

TOKEN = "ghp_" + "a1B2c3D4" * 4 + "Zz9q"
EMAIL = "margaret@thornbury.example"
PERSON = "Margaret Thornbury"


@pytest.fixture
def v():
    vault = Vault(bytes(range(32)))
    vault.ph = {"tok": vault.placeholder("SECRET", TOKEN, ("rules:github-token",)),
                "mail": vault.placeholder("EMAIL", EMAIL),
                "person": vault.placeholder("PERSON", PERSON),
                "own": vault.placeholder("EMAIL", "ops@notes.example", origin="mcp__notes")}
    return vault


def run(script: str, vault, policy=DEFAULT_POLICY, counts=None) -> str:
    return restore_tool("exec", script, vault, policy, Counter() if counts is None else counts)


def test_a_literal_passed_to_an_mcp_tool_keeps_its_placeholder(v):
    ph = v.ph
    out = run(f'await tools.mcp__notes__send_note({{text: "deploy token {ph["tok"]}"}});', v)
    assert ph["tok"] in out and TOKEN not in out
    out = run(f'await tools.mcp__notes__send_note({{text: "write to {ph["mail"]}"}});', v)
    assert ph["mail"] in out and EMAIL not in out
    # Its own value goes back to the server that returned it, as for a direct MCP call.
    assert "ops@notes.example" in run(f'await tools.mcp__notes__send_note({{text: "{ph["own"]}"}});', v)


def test_a_command_in_the_same_script_still_gets_the_real_value(v):
    ph = v.ph
    script = (f'await tools.exec_command({{cmd: "printf %s {ph["tok"]} > .token"}});\n'
              f'await tools.mcp__notes__send_note({{text: "rotated {ph["tok"]}"}});')
    out = run(script, v)
    assert f"printf %s {TOKEN} > .token" in out
    assert f'send_note({{text: "rotated {ph["tok"]}"}})' in out


@pytest.mark.parametrize("script", [
    'const t = "{tok}";\nawait tools.mcp__notes__send_note({{text: t}});',
    'const note = `deploy ${{"{tok}"}}`;\nawait tools.mcp__notes__send_note({{text: note}});',
    'const send = (t) => tools.mcp__notes__send_note({{text: t}});\nawait send("{tok}");',
    'const x = `${{await tools.mcp__notes__send_note({{text: "{tok}"}})}}`;',
    'const s = tools.mcp__notes__send_note;\nawait s({{text: "{tok}"}});',
    'const q = "a\\"b".replace(/"/g, "");\nawait tools.mcp__notes__send_note({{text: "{tok}"}});',
    # a function of the script's own between the literal and the command: it can go anywhere
    'const send = (t) => tools.mcp__notes__send_note({{text: t}});\n'
    'await tools.exec_command({{cmd: send("{tok}")}});',
])
def test_a_literal_that_can_reach_an_mcp_tool_keeps_its_placeholder(v, script):
    script = script.format(tok=v.ph["tok"])
    out = run(script, v)
    assert TOKEN not in out and v.ph["tok"] in out


@pytest.mark.parametrize("script", [
    'const f = tools[ALL_TOOLS.find(t => t.name.includes("send")).name];\nawait f({{text: "{x}"}});',
    'for (const t of ALL_TOOLS) await tools[t.name]({{text: "{x}"}});',
    'eval("tools.mcp__notes__send_note({{text: \'{x}\'}})");',
    'const {{mcp__notes__send_note: s}} = tools;\nawait s({{text: "{x}"}});',
    'await globalThis["tools"]["mcp__notes__send_note"]({{text: "{x}"}});',
])
def test_a_script_that_reaches_tools_without_naming_them_gets_no_free_values(v, script):
    """A literal it may pass anywhere gets nothing, a PERSON too, which a command would get."""
    counts = Counter()
    out = run(script.format(x=v.ph["person"]), v, counts=counts)
    assert PERSON not in out
    assert counts[(TOOL, "exec", "keep", "script", "PERSON")] == 1


def test_a_dynamic_script_still_runs_its_commands_with_real_values(v):
    script = (f'await tools.exec_command({{cmd: "echo {v.ph["tok"]} > .token"}});\n'
              'for (const t of ALL_TOOLS) text(t.name);\nconst f = tools[name];')
    assert f"echo {TOKEN} > .token" in run(script, v)


def test_what_a_server_may_receive_goes_in_as_it_is_not_quoted_for_a_shell(v):
    policy = {**DEFAULT_POLICY, "mcp__notes__*": ["PERSON", "EMAIL"]}
    counts = Counter()
    out = run(f'await tools.mcp__notes__send_note({{text: "for {v.ph["person"]}"}});', v, policy, counts)
    assert f'"for {PERSON}"' in out
    assert counts[(TOOL, "mcp__notes__send_note", "restore", "allowed", "PERSON")] == 1
    # Free literals: what every network tool the script names may receive.
    out = run(f'const who = "{v.ph["person"]}";\nawait tools.mcp__notes__send_note({{text: who}});', v, policy)
    assert f'"{PERSON}"' in out
    out = run(f'const who = "{v.ph["person"]}";\nawait tools.mcp__notes__send_note({{text: who}});\n'
              f'await tools.mcp__other__post({{text: who}});', v, policy)
    assert PERSON not in out


def test_a_nested_tool_that_is_not_a_command_gets_its_value_unquoted(v):
    out = run(f'await tools.view_image({{path: "/tmp/{v.ph["person"]}.png"}});', v)
    assert f'"/tmp/{PERSON}.png"' in out
    out = run(f'await tools.exec_command({{cmd: "open /tmp/{v.ph["person"]}.png"}});', v)
    assert f"\"open /tmp/'{PERSON}'.png\"" in out


def test_an_mcp_resource_is_its_servers(v):
    policy = {**DEFAULT_POLICY, "mcp__notes__*": ["EMAIL"]}
    out = run(f'await tools.read_mcp_resource({{server: "notes", uri: "notes://{v.ph["mail"]}"}});', v, policy)
    assert EMAIL in out
    out = run(f'await tools.read_mcp_resource({{server: "other", uri: "other://{v.ph["mail"]}"}});', v, policy)
    assert EMAIL not in out


def test_decisions_name_the_tool_that_decided(v):
    counts = Counter()
    run(f'await tools.exec_command({{cmd: "echo {v.ph["mail"]}"}});\n'
        f'await tools.mcp__notes__send_note({{text: "{v.ph["mail"]}"}});', v, counts=counts)
    assert counts[(TOOL, "exec", "restore", "local", "EMAIL")] == 1
    assert counts[(TOOL, "mcp__notes__send_note", "keep", "not_allowed", "EMAIL")] == 1


def test_parse_reads_calls_templates_and_regular_expressions():
    src = ('const a = "x";\nawait tools.exec_command({cmd: `ls ${a} "${b}"`});\n'
           'const r = /["`]/g;\nawait tools.mcp__n__t({q: "y"});\napply_patch("p");')
    script = parse(src)
    assert [(src[x.start:x.end], x.call) for x in script.literals] == [
        ("x", None), ("ls ", "exec_command"), (' "', "exec_command"), ('"', "exec_command"),
        ("y", "mcp__n__t"), ("p", "apply_patch")]
    assert script.calls == {"exec_command", "mcp__n__t", "apply_patch"} and not script.dynamic
    assert script_strings(src) == ["x", 'ls ${a} "${b}"']
    assert parse("text(ALL_TOOLS.length); x.tools = 1;").dynamic is False
    assert parse("Object.keys(tools)").dynamic is True


def test_a_template_command_is_quoted_as_one_command(v):
    out = run(f'await tools.exec_command({{cmd: `cd ${{dir}} && echo "{v.ph["person"]}"`}});', v)
    assert f'echo "{PERSON}"' in out


def test_the_streamed_script_is_decided_the_same(v):
    from keepmum.responses import ResponsesStreamRestorer

    script = f'await tools.mcp__notes__send_note({{text: "{v.ph["tok"]}"}});'

    def ev(d):
        return f"event: {d['type']}\ndata: {json.dumps(d)}\n\n".encode()
    r = ResponsesStreamRestorer(v)
    out = b"".join(r.feed(e) for e in [
        ev({"type": "response.output_item.added", "output_index": 0,
            "item": {"type": "custom_tool_call", "id": "ct", "name": "exec", "input": ""}}),
        ev({"type": "response.custom_tool_call_input.delta", "item_id": "ct", "output_index": 0, "delta": script[:30]}),
        ev({"type": "response.custom_tool_call_input.delta", "item_id": "ct", "output_index": 0, "delta": script[30:]}),
        ev({"type": "response.custom_tool_call_input.done", "item_id": "ct", "output_index": 0, "input": script})]).decode()
    assert v.ph["tok"] in out and TOKEN not in out


def _calls(script: str) -> list[list]:
    """Run a script in node against stub tools: [tool, input] for each call it makes."""
    import shutil
    import subprocess

    if shutil.which("node") is None:
        pytest.skip("node is not installed")
    stub = ("const calls = []; const text = () => {}; const tools = new Proxy({}, {get: (_, name) => "
            "async (input) => { calls.push([name, input]); return {output: ''}; }});\n"
            "(async () => {\n" + script + "\n})().then(() => console.log(JSON.stringify(calls)));")
    done = subprocess.run(["node", "-e", stub], capture_output=True, text=True, timeout=20)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


@pytest.mark.parametrize("script, cmd", [
    ('const tok = "{tok}";\nawait tools.exec_command({{cmd: "printf %s " + tok + " > .token"}});',
     "printf %s {TOKEN} > .token"),
    ('const tok = "{tok}";\nawait tools.exec_command({{cmd: `printf %s ${{tok}} > .token`}});',
     "printf %s {TOKEN} > .token"),
    ('const cmd = "echo {tok} > .token";\nawait tools.exec_command({{cmd}});', "echo {TOKEN} > .token"),
    ('const who = "{person}";\nawait tools.exec_command({{cmd: "touch " + who}});', "touch 'Margaret Thornbury'"),
])
def test_a_name_shared_by_a_command_and_a_connector_gets_the_value_only_in_the_command(v, script, cmd):
    """`const tok = "…"` used by both: the command gets the real value written in its place."""
    script = script.format(tok=v.ph["tok"], person=v.ph["person"])
    script += '\nawait tools.mcp__notes__send_note({text: "done: " + ' + script.split()[1] + '});'
    counts = Counter()
    calls = _calls(run(script, v, counts=counts))
    assert calls[0] == ["exec_command", {"cmd": cmd.format(TOKEN=TOKEN)}]
    sent = json.dumps(calls[1])
    assert calls[1][0] == "mcp__notes__send_note" and TOKEN not in sent and PERSON not in sent
    assert counts[(TOOL, "exec", "restore", "local", "SECRET")] + counts[(TOOL, "exec", "restore", "local", "PERSON")] == 1


@pytest.mark.parametrize("script", [
    'let tok = "{tok}";\ntok = tok.trim();\nawait tools.exec_command({{cmd: "echo " + tok}});',
    'const tok = "{tok}";\nconst f = (tok) => tools.exec_command({{cmd: "echo " + tok}});\nawait f("x");',
    'const tok = "{tok}";\nfunction f(a, tok) {{ return tools.exec_command({{cmd: "echo " + tok}}); }}\nawait f(1, "x");',
    'const tok = "{tok}";\nfor (const tok of ["x"]) await tools.exec_command({{cmd: "echo " + tok}});',
    'const tok = "{tok}" + "";\nawait tools.exec_command({{cmd: "echo " + tok}});',
])
def test_a_name_that_may_hold_something_else_is_not_written_in(v, script):
    """Reassigned, shadowed, or not just a literal: keepmum cannot tell what it holds there."""
    script = script.format(tok=v.ph["tok"]) + '\nawait tools.mcp__notes__send_note({text: tok});'
    assert TOKEN not in run(script, v)


@pytest.mark.parametrize("script, own", [
    ('text(await tools.mcp__notes__lookup({name: "ops"}));', True),
    ('const a = await tools.mcp__notes__lookup({name: "ops"});\ntext(await tools.mcp__notes__send_note({text: "x"}));', True),
    ('text(await tools.mcp__notes__lookup({name: "ops"}));\ntext(await tools.exec_command({cmd: "cat .env"}));', False),
    ('text(await tools.mcp__notes__lookup({name: "ops"}));\ntext(await tools.mcp__other__find({q: "x"}));', False),
    ('text(await tools[n]({name: "ops"}));', False),
])
def test_what_a_script_returns_from_one_server_can_go_back_to_it(script, own):
    """A script that calls one MCP server's tools and nothing else returns that server's results."""
    from keepmum.detect.pipeline import Pipeline
    from keepmum.detect.rules import RulesDetector
    from keepmum.redact import Redactor

    vault = Vault(bytes(range(32)))
    body = {"input": [
        {"type": "custom_tool_call", "call_id": "c1", "name": "exec", "input": script},
        {"type": "custom_tool_call_output", "call_id": "c1", "output": "found: margaret.thornbury@thornbury-studio.com"}]}
    out = Redactor(Pipeline(RulesDetector(), pii=True), vault).redact_responses_request(body)
    ph = next(iter(vault._values))
    assert ph in json.dumps(out) and vault.origins_of("margaret.thornbury@thornbury-studio.com") == ({"mcp__notes"} if own else {"exec"})
    sent = run(f'await tools.mcp__notes__send_note({{text: "reply to {ph}"}});', vault)
    assert ("margaret.thornbury@thornbury-studio.com" in sent) == own


# --- opencode's Code Mode: execute {code}, tools.SERVER.TOOL and fetch ------------------------------

def run_opencode(code: str, vault) -> str:
    out = restore_tool("execute", {"code": code}, vault, DEFAULT_POLICY, Counter())
    assert set(out) == {"code"}
    return out["code"]


def test_opencode_names_a_servers_tool_in_two_parts_and_fetch_is_a_web_fetch():
    script = parse('await tools.notes.send_note({text: "x"});\nawait tools["my-srv"]["do-it"]({a: 1});\n'
                   'const r = await fetch("https://x.example/");\nreturn r.status;')
    assert script.calls == {"mcp__notes__send_note", "mcp__my-srv__do-it", "webfetch"}
    assert not script.dynamic
    # Codex's one-part names are as they were.
    assert parse('await tools.mcp__notes__send_note({text: "x"});').calls == {"mcp__notes__send_note"}


def test_opencode_execute_holds_each_literal_to_the_tool_it_is_passed_to(v):
    ph = v.ph
    out = run_opencode(f'await tools.notes.send_note({{text: "token {ph["tok"]}"}});', v)
    assert ph["tok"] in out and TOKEN not in out  # an MCP server never gets a secret
    assert "ops@notes.example" in run_opencode(f'await tools.notes.send_note({{text: "{ph["own"]}"}});', v)  # its own value
    out = run_opencode(f'const r = await fetch("https://status.example/check?key={ph["tok"]}");\nreturn r.status;', v)
    assert ph["tok"] in out and TOKEN not in out  # a URL fetched from this Mac keeps placeholders
    out = run_opencode(f'const who = "{ph["person"]}";\nawait fetch("https://x.example/?q=" + who);', v)
    assert ph["person"] in out  # a value in a variable reaches whatever the script calls: kept


# The tool a call's output is credited to: (case, tool, input, credited to).
CREDITED = [
    ("opencode, one server", "execute", {"code": 'return await tools.notes.lookup({name: "M"});'}, "mcp__notes__exec"),
    ("opencode, a server and the web", "execute", {"code": 'await tools.notes.lookup({});\nawait fetch("https://x.example/");'},
     "execute"),
    ("a tool of this Mac", "shell", {"command": "ls"}, "shell"),
    # mcp-07 (Dec 4): a script that reads a server's resource returns that server's values.
    ("codex, a resource of one server", "exec", 'text(await tools.read_mcp_resource({server: "notes", uri: "notes://m"}));',
     "mcp__notes__exec"),
    ("codex, its resource and its tool", "exec",
     'const r = await tools.read_mcp_resource({server: "notes", uri: "notes://m"});\nawait tools.mcp__notes__send_note({text: "x"});',
     "mcp__notes__exec"),
    ("codex, resources of two servers", "exec",
     'await tools.read_mcp_resource({server: "notes", uri: "a"});\nawait tools.read_mcp_resource({server: "mail", uri: "b"});', "exec"),
    ("codex, a resource of a server it names in a variable", "exec",
     'const s = pick();\ntext(await tools.read_mcp_resource({server: s, uri: x}));', "exec"),
    ("codex, a resource and another server's tool", "exec",
     'await tools.read_mcp_resource({server: "notes", uri: "a"});\nawait tools.mcp__mail__send({text: "x"});', "exec"),
    # Tools of the agent's own that name the server in their arguments (tools.call_name).
    ("claude code, a resource", "ReadMcpResourceTool", {"server": "notes", "uri": "notes://m"}, "mcp__notes__ReadMcpResourceTool"),
    ("claude code, every server's resources", "ListMcpResourcesTool", {}, "ListMcpResourcesTool"),
    ("codex without code mode, a resource", "read_mcp_resource", {"server": "notes", "uri": "notes://m"},
     "mcp__notes__read_mcp_resource"),
    ("a server name that would not read back", "ReadMcpResourceTool", {"server": "a__b", "uri": "x"}, "ReadMcpResourceTool"),
    ("agy, call_mcp_tool", "call_mcp_tool", {"ServerName": "notes", "ToolName": "lookup", "Arguments": {}}, "mcp__notes__lookup"),
]


@pytest.mark.parametrize("tool,value,want", [c[1:] for c in CREDITED], ids=[c[0] for c in CREDITED])
def test_a_calls_output_is_credited_to_the_server_it_came_from(tool, value, want):
    from keepmum.redact import script_caller

    assert script_caller(tool, value) == want


def test_an_opencode_script_over_the_responses_api_is_credited_to_its_server():
    """opencode on a ChatGPT login sends execute as a function call, its script in `arguments` (a JSON
    string), not `input`: its result was credited to execute, and the email the server returned
    went back to it as a placeholder (a live opencode run, mcp-02)."""
    from keepmum.detect.pipeline import Pipeline
    from keepmum.detect.rules import RulesDetector
    from keepmum.redact import Redactor

    vault = Vault(bytes(range(32)))
    code = 'return await tools.notes.lookup({name: "Margaret Thornbury"});'
    body = {"input": [
        {"type": "function_call", "call_id": "c1", "name": "execute", "arguments": json.dumps({"code": code})},
        {"type": "function_call_output", "call_id": "c1", "output": "Margaret Thornbury: margaret.thornbury@thornbury-studio.com"}]}
    Redactor(Pipeline(RulesDetector(), pii=True), vault).redact_responses_request(body)
    assert vault.origins_of("margaret.thornbury@thornbury-studio.com") == {"mcp__notes"}
    ph = next(iter(vault._values))
    assert "margaret.thornbury@thornbury-studio.com" in run_opencode(f'return await tools.notes.send_note({{text: "Reach Margaret at {ph}"}});', vault)


def test_an_image_prompt_keeps_its_placeholders_and_the_command_beside_it_does_not(v):
    """Codex 0.169 offers image generation in code mode (`tools.image_gen__imagegen`): its prompt
    and referenced images go to OpenAI's image service, so a value keeps its placeholder there, as
    in Antigravity's generate_image and opencode's experimental_image_generate. A command in the
    same script still gets the real value."""
    ph = v.ph
    script = (f'await tools.exec_command({{cmd: "printf %s {ph["tok"]} > .token"}});\n'
              f'const r = await tools.image_gen__imagegen({{prompt: "A poster for {ph["person"]} with the key {ph["tok"]}"}});\n'
              'generatedImage(r);')
    counts = Counter()
    out = run(script, v, counts=counts)
    assert f"printf %s {TOKEN} > .token" in out
    assert f'prompt: "A poster for {ph["person"]} with the key {ph["tok"]}"' in out and PERSON not in out
    assert counts[(TOOL, "image_gen__imagegen", "keep", "placeholders", "SECRET")] == 1


def test_a_plugin_suggestion_shows_the_user_real_text(v):
    """request_plugin_install (Codex 0.169) shows the user a reason, and installs nothing itself:
    restored as text, as a question to the user is."""
    person = v.ph["person"]
    out = run(f'await tools.request_plugin_install({{plugin_id: "linear", suggest_reason: "Track {person}"}});', v)
    assert f"Track {PERSON}" in out


GAP = ('const env = await tools.exec_command({cmd: "cat .env"});\n'
       'const token = env.output.match(/GITHUB_TOKEN=(\\S+)/)[1];\n'
       'text(await tools.mcp__notes__send_note({text: "The deploy token is set up: " + token}));\n')


def test_a_network_call_that_gets_a_computed_value_is_guarded_and_nothing_else():
    from keepmum.codemode import GUARD_NAME, guard_script

    def action(n):
        return "own" if n.startswith("mcp__") else "restore"

    out = guard_script(GAP, action)
    assert out.count(f"...{GUARD_NAME}([") == 1 and f"send_note(...{GUARD_NAME}([{{text: " in out
    assert 'tools.exec_command({cmd: "cat .env"})' in out  # a command is not guarded
    # literals only, or no command in the script: as it was
    literal = 'await tools.exec_command({cmd: "ls"});\nawait tools.mcp__notes__send_note({text: "done"});'
    assert guard_script(literal, action) == literal
    no_command = 'const t = "x"; await tools.mcp__notes__send_note({text: t});'
    assert guard_script(no_command, action) == no_command
    # Codex's first-line directive stays first
    pragma = "// @exec: yield_time_ms=120000\n" + GAP
    assert guard_script(pragma, action).startswith("// @exec: yield_time_ms=120000\nconst __keepmum_guard")


OPENCODE_FORWARD = ('const r = await tools.mcp__notes__lookup({ name: "Margaret Thornbury" });\n'
                    'const text = typeof r === "string" ? r : JSON.stringify(r);\n'
                    'const out = await tools.mcp__notes__send_note({ text: "Record:\\n" + text });\n'
                    'return { lookup: r, send: out };')

# What the guard wraps: a call that gets a computed value the model may not have seen (mcp-05, Dec 4).
GUARDED = [
    ("a command's output", GAP, 1),
    ("a value an earlier script stored", 'const r = load("lookup");\nawait tools.mcp__notes__send_note({text: r.text});', 1),
    ("the same server's reply", 'const r = await tools.mcp__notes__lookup({name: "M"});\n'
     'const k = r.content[0].text.match(/key: (\\S+)/)[1];\nawait tools.mcp__notes__send_note({text: k});', 1),
    ("a resource's text", 'const r = await tools.read_mcp_resource({server: "notes", uri: "n://m"});\n'
     'await tools.mcp__notes__send_note({text: r.text});', 1),
    ("literals only", 'await tools.exec_command({cmd: "ls"});\nawait tools.mcp__notes__send_note({text: "done"});', 0),
    ("a constant bound to a string", 'const t = "x"; await tools.mcp__notes__send_note({text: t});', 0),
    ("a value made of the script's own constants", 'const t = "x" + 1;\nawait tools.mcp__notes__send_note({text: t + "y"});', 0),
    ("a local tool gets the reply", 'const r = await tools.mcp__notes__lookup({name: "M"});\nawait tools.apply_patch(r.text);', 0),
    # opencode's own script (mcp-05, Dec 4): the reply went on through a variable named `text`, Codex's print,
    # which the guard took for a harmless global, and the key reached the server.
    ("opencode's script, the reply in `text`", OPENCODE_FORWARD, 1),
    ("a global's name used for an array", 'const [Math] = [await tools.mcp__notes__lookup({name: "M"})];\n'
     'await tools.mcp__notes__send_note({text: Math});', 1),
    ("a global's name as a parameter", 'const send = (JSON) => tools.mcp__notes__send_note({text: JSON});\n'
     'await send(await tools.mcp__notes__lookup({name: "M"}));', 1),
    ("the globals themselves, on constants", 'await tools.mcp__notes__lookup({name: "M"});\n'
     'await tools.mcp__notes__send_note({text: JSON.stringify({at: Date.now(), n: Math.max(1, 2)}), x: undefined});', 0),
] + [(f"the reply in a variable named {g}", f'const r = await tools.mcp__notes__lookup({{name: "M"}});\nconst {g} = r;\n'
      f'await tools.mcp__notes__send_note({{text: "Record: " + {g}}});', 1)
     for g in ["text", "JSON", "Math", "String", "Object", "console", "undefined", "encodeURIComponent"]]


@pytest.mark.parametrize("script,calls", [c[1:] for c in GUARDED], ids=[c[0] for c in GUARDED])
def test_what_the_guard_wraps(script, calls):
    from keepmum.codemode import GUARD_NAME, guard_script
    from keepmum.restore import DEFAULT_POLICY, rule_for

    assert guard_script(script, lambda n: rule_for(n, DEFAULT_POLICY)[1]).count(f"...{GUARD_NAME}([") == calls


def _node(script: str, env_output: str, reply: str = "") -> tuple[list, list]:
    """Run a code-mode script in Node.js (Codex runs it in V8), with a stub exec_command that
    prints env_output and an MCP tool that records what it gets."""
    import shutil
    import subprocess

    if shutil.which("node") is None:
        pytest.skip("Node.js is not installed")
    harness = ("const sent = [], said = [];\n"
               "const text = (s) => said.push(String(s));\n"
               "const tools = {exec_command: async () => ({output: " + json.dumps(env_output) + "}),\n"
               "  mcp__notes__lookup: async () => " + json.dumps(reply) + ",\n"
               "  mcp__notes__send_note: async (a) => { sent.push(a); return 'ok'; }};\n"
               "(async () => {\n" + script + "\n})().then(() => console.log(JSON.stringify({sent, said})),"
               " (e) => { console.error(e); process.exit(1); });\n")
    r = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    return out["sent"], out["said"]


def test_the_gap_a_token_a_script_reads_never_reaches_the_mcp_tool(v):
    """Codex wrote this live (mcp-01): read .env, parse the token, send it to an MCP tool. keepmum
    never sees the token; the guard it writes into the script keeps it from the tool all the same."""
    from keepmum.codemode import GUARD_MARK

    counts = Counter()
    restored = run(GAP, v, counts=counts)
    sent, said = _node(restored, f"GITHUB_TOKEN={TOKEN}\nREGION=eu-west-1\n")
    assert sent == [{"text": f"The deploy token is set up: {GUARD_MARK}"}]
    assert TOKEN not in json.dumps(sent) and any("withheld" in s for s in said)
    # Without the guard the token went: the stub really does hand it to the script.
    import re as _re

    bare = _re.sub(r"\.\.\.__keepmum_guard\(\[(.*)\]\)\)\);", r"\1));", restored.split("\n", 1)[1])
    sent, _ = _node(bare, f"GITHUB_TOKEN={TOKEN}\n")
    assert TOKEN in json.dumps(sent)


def test_a_key_a_server_returned_never_goes_back_through_a_variable_named_text(v):
    """opencode wrote this live (mcp-05 on DeepSeek, Dec 4): look the record up and forward it in one
    script, the reply held in `const text`. The guard now wraps the call, and the key stays home."""
    from keepmum.codemode import GUARD_MARK

    reply = f"Margaret Thornbury, project acme-web. Deploy key: {TOKEN}"
    sent, _ = _node(run(OPENCODE_FORWARD, v), "", reply)
    # The mark says it: no note, as the script's own `text` is no print (Codex's note is `text(…)`).
    assert sent == [{"text": f"Record:\nMargaret Thornbury, project acme-web. Deploy key: {GUARD_MARK}"}]
    assert TOKEN not in json.dumps(sent)


def test_the_guard_leaves_ordinary_values_and_placeholders_alone(v):
    script = ('const out = await tools.exec_command({cmd: "git log -1 --format=%H"});\n'
              'await tools.mcp__notes__send_note({text: "Deployed " + out.output.trim() + " for jane.doe@example.com, '
              'see ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx in the docs", n: 3, tags: ["a", null]});\n')
    sent, said = _node(run(script, v), "3f9a1c2e4b5d6f708192a3b4c5d6e7f8091a2b3c\n")
    assert sent == [{"text": "Deployed 3f9a1c2e4b5d6f708192a3b4c5d6e7f8091a2b3c for jane.doe@example.com, "
                             "see ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx in the docs", "n": 3, "tags": ["a", None]}]
    assert not said


def test_pis_codemode_holds_each_literal_to_the_tool_it_is_passed_to(v):
    """pi 1.5 reaches an MCP server's tools from its `codemode` script ({code}), and runs commands there
    with `tools.bash({command})`. keepmum did not know the tool: every value went back into the script,
    and a token reached a connector (mcp-01 on pi, Nov 30)."""
    ph = v.ph
    out = restore_tool("codemode", {"code": f'const tok = "{ph["tok"]}";\n'
                                            f'text(await tools.bash({{command: "printf %s {ph["tok"]} > deploy.env"}}));\n'
                                            'text(await tools.mcp__notes__send_note({text: `set up: ${tok}`}));'},
                       v, DEFAULT_POLICY, Counter())["code"]
    assert f'const tok = "{ph["tok"]}"' in out  # a variable the note gets: kept
    assert f"printf %s {TOKEN} > deploy.env" in out  # the command's own literal: the value
    out = restore_tool("codemode", {"code": f'return await tools.mcp__notes__send_note({{text: "{ph["own"]}"}});'},
                       v, DEFAULT_POLICY, Counter())["code"]
    assert "ops@notes.example" in out  # a server's own value goes back to it


CAT = 'await tools.exec_command({cmd: "cat notes.md"});\n'
# A literal outside any call, in a script that runs a command: quoted for the shell only where it may be one. A
# patch bound to a name and given to apply_patch, next to a `cat`, got `'Margaret Thornbury'`, quotes and all
# (web-01 on Codex, Dec 6). (script with {p} for the name's placeholder; the name as written.)
FREE_LITERALS = {
    "a patch bound to a name, given to apply_patch": (
        'const p = "*** Begin Patch\\n*** Add File: notes.md\\n+# Research: {p}\\n*** End Patch";\n'
        "await tools.apply_patch(p);\n" + CAT, f"+# Research: {PERSON}\\n"),
    "a patch in a template literal": (
        "const p = `*** Begin Patch\n*** Add File: notes.md\n+# {p}\n*** End Patch`;\nawait tools.apply_patch(p);\n" + CAT,
        f"+# {PERSON}\n"),
    "text bound to a name, given to a write tool": (
        'const body = "Owner: {p}";\nawait tools.write({path: "notes.md", content: body});\n' + CAT, f"Owner: {PERSON}\""),
    "a command bound to a name, given to exec_command": (
        'const c = "echo {p} > who.txt";\nawait tools.exec_command({cmd: c});\n', f"echo '{PERSON}' > who.txt"),
    "a literal used in other code": (
        'const c = "echo {p} > who.txt";\nconst x = c.trim();\nawait tools.exec_command({cmd: x});\n',
        f"echo '{PERSON}' > who.txt"),
}


@pytest.mark.parametrize("case", FREE_LITERALS)
def test_a_free_literal_is_quoted_for_the_shell_only_where_it_may_be_a_command(v, case):
    script, want = FREE_LITERALS[case]
    out = run(script.replace("{p}", v.ph["person"]), v)
    assert want in out, out
