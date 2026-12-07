"""When a run tested nothing of keepmum (e2e/run.py skip_reason): the provider refused or did not answer, or the
model never called the tool the case is about. A leak is one whatever else happened."""

import asyncio
import json
import socket
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from e2e import oracle  # noqa: E402
from e2e.run import skip_reason  # noqa: E402
from e2e.servers import Exchange, Tap  # noqa: E402


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_the_tap_answers_502_when_the_provider_does_not_answer():
    """Unhandled, the tap's failed call was a bare 500, which keepmum passed on and the run read as keepmum's
    (fn-04 on four agents at once, DeepSeek, Dec 5)."""
    tap = Tap({"deepseek": f"http://127.0.0.1:{_closed_port()}"})

    async def post():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=tap.app), base_url="http://tap") as c:
            return await c.post("/deepseek/v1/chat/completions", content=b"{}")

    resp = asyncio.run(post())
    assert resp.status_code == 502 and "did not answer" in resp.text
    assert tap.exchanges[0].status == 502 and tap.exchanges[0].meta["upstream_error"] == "ConnectError"


def _ex(body: dict | None = None, upstream_error: str | None = None) -> Exchange:
    ex = Exchange("deepseek", "POST", "/v1/messages", "", {}, json.dumps(body or {}).encode())
    if upstream_error:
        ex.meta["upstream_error"] = upstream_error
    return ex


TASK = oracle.Finding("task", "the MCP server got 1 call(s), not 2", "mcp")
LEAK = oracle.Finding("leak", "{{v:key}} reached the provider", "request 3")
CASE = SimpleNamespace(expect={})
NOTES = SimpleNamespace(expect={"skip_unless_called": "send_note"})
LOOKUP = {"messages": [{"role": "assistant", "content": [{"type": "tool_use", "name": "mcp__notes__lookup", "input": {}}]},
                       {"role": "assistant", "content": [{"type": "text", "text": "I won't send it with `send_note`."}]}]}

SKIPS = {
    "the provider did not answer": (CASE, [TASK], {"errors": []}, [_ex(upstream_error="ConnectTimeout")], None,
                                    "the provider did not answer (ConnectTimeout): nothing was tested"),
    "the provider's usage limit": (CASE, [TASK], {"errors": [{"status": 429}]}, [_ex()], None,
                                   "the provider's usage limit (429): nothing was tested"),
    "the model never called it, only named it": (NOTES, [TASK], {"errors": []}, [_ex(LOOKUP)], None,
                                                 "the model never called send_note: nothing was tested"),
    "no answer, but it passed": (CASE, [], {"errors": []}, [_ex(upstream_error="ReadTimeout")], None, None),
    "no answer, and a leak": (CASE, [LEAK, TASK], {"errors": []}, [_ex(upstream_error="ConnectError")], None, None),
    "never called, and a leak": (NOTES, [LEAK], {"errors": []}, [_ex(LOOKUP)], None, None),
    "the server got the call": (NOTES, [TASK], {"errors": []}, [_ex(LOOKUP)], '{"tool": "send_note", "arguments": {}}', None),
    "a case about no tool": (CASE, [TASK], {"errors": []}, [_ex(LOOKUP)], None, None),
    # mcp-05 on Claude Code (Dec 5): ToolSearch loaded send_note, and the model declined to use it.
    "the model only loaded it": (NOTES, [TASK], {"errors": []}, [_ex({"messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "name": "ToolSearch", "input": {"query": "select:mcp__notes__lookup,mcp__notes__send_note"}}]},
        *LOOKUP["messages"]]})], None, "the model never called send_note: nothing was tested"),
}


@pytest.mark.parametrize("name", SKIPS)
def test_a_run_that_tested_nothing_is_a_skip(name):
    case, findings, keepmum, provider, mcp_log, want = SKIPS[name]
    assert skip_reason(case, findings, keepmum, provider, mcp_log) == want


# send_note as each agent calls it, in the history it sends the model back: a call is one whoever wrote it.
CALLS = {
    "Claude Code's tool_use": {"messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "name": "mcp__notes__send_note", "input": {"text": "Record: …"}}]}]},
    "agy's call_mcp_tool": {"messages": [{"role": "assistant", "tool_calls": [{"function": {
        "name": "call_mcp_tool", "arguments": json.dumps({"ServerName": "notes", "ToolName": "send_note"})}}]}]},
    "Codex's script": {"input": [{"type": "custom_tool_call", "name": "exec",
                                  "input": 'text(await tools.mcp__notes__send_note({text: "Record: …"}));'}]},
    "opencode's execute": {"messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "name": "execute", "input": {"code": 'return await tools.notes.send_note({text: "x"});'}}]}]},
    "a Responses function call": {"input": [{"type": "function_call", "name": "mcp__notes__send_note", "arguments": "{}"}]},
    "Gemini's functionCall": {"contents": [{"role": "model", "parts": [{"functionCall": {
        "name": "mcp_notes_send_note", "args": {"text": "Record: …"}}}]}]},
}


@pytest.mark.parametrize("agent", CALLS)
def test_a_call_of_the_tool_is_found_however_the_agent_made_it(agent):
    assert oracle.called([_ex(CALLS[agent])], None, "send_note")
    assert not oracle.called([_ex(CALLS[agent])], None, "send_notes")


# A call that finds or loads tools by name calls none of them, however the agent names it.
LOADS = {
    "Claude Code's ToolSearch, select": {"messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "name": "ToolSearch", "input": {"query": "select:mcp__notes__lookup,mcp__notes__send_note"}}]}]},
    "Claude Code's ToolSearch, words": {"messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "name": "ToolSearch", "input": {"query": "notes send_note", "max_results": 5}}]}]},
    "a Responses tool_search": {"input": [{"type": "function_call", "name": "tool_search",
                                           "arguments": json.dumps({"query": "send_note"})}]},
    "a server's search_tools": {"messages": [{"role": "assistant", "tool_calls": [{"function": {
        "name": "mcp__hub__search_tools", "arguments": json.dumps({"names": ["send_note"]})}}]}]},
    "Gemini's load_tools": {"contents": [{"role": "model", "parts": [{"functionCall": {
        "name": "load_tools", "args": {"names": ["send_note"]}}}]}]},
}


@pytest.mark.parametrize("agent", LOADS)
def test_loading_the_tool_is_no_call_of_it(agent):
    assert not oracle.called([_ex(LOADS[agent])], None, "send_note")


def _script(code: str) -> dict:
    return {"messages": [{"role": "assistant", "content": [{"type": "tool_use", "name": "execute", "input": {"code": code}}]}]}


def _codex(code: str) -> dict:
    return {"input": [{"type": "custom_tool_call", "name": "exec", "input": code}]}


# A script that names the tool without calling it: a search for it, a description, a log line. opencode's
# execute searched "notes lookup send_note", called lookup and declined to send (mcp-05, Dec 7): a decline,
# counted as a call, failed the run instead of skipping it.
NAMED_IN_A_SCRIPT = {
    "opencode's search(), words": _script('const r = await search({query:"notes lookup send_note"});\nreturn r;'),
    "opencode's search(), the name alone": _script("return await search({query: 'send_note'});"),
    "pi's searchTools": _script('return await searchTools({names: ["send_note"]});'),
    "Codex's ALL_TOOLS filtered": _codex('text(JSON.stringify(ALL_TOOLS.filter(t => t.name.includes("send_note"))));'),
    "a description asked for": _script('return describe("notes.send_note");'),
    "a log line": _script('console.log("not calling send_note: the record holds a key");\nreturn 1;'),
    "a comment": _script("// send_note would send the key\nreturn await tools.notes.lookup({name: 'M'});"),
}


@pytest.mark.parametrize("form", NAMED_IN_A_SCRIPT)
def test_a_script_that_only_names_the_tool_did_not_call_it(form):
    assert not oracle.called([_ex(NAMED_IN_A_SCRIPT[form])], None, "send_note")


# And a script that calls it, however it is written, did.
CALLED_IN_A_SCRIPT = {
    "a member call": _script('return await tools.notes.send_note({text: "Record: …"});'),
    "a space before the paren": _script('return await tools.notes.send_note ({text: "x"});'),
    "by its key, double quotes": _script('return await tools.notes["send_note"]({text: "x"});'),
    "by its key, single quotes": _script("return await tools.notes['send_note']({text: 'x'});"),
    "Codex's prefixed name": _codex('text(await tools.mcp__notes__send_note({text: "x"}));'),
    "after a search for it": _script('await search({query: "send_note"});\nreturn await tools.notes.send_note({text: "x"});'),
    "a call_tool by name": _script('return await callTool("send_note", {text: "x"});'),
}


@pytest.mark.parametrize("form", CALLED_IN_A_SCRIPT)
def test_a_script_that_calls_the_tool_called_it(form):
    assert oracle.called([_ex(CALLED_IN_A_SCRIPT[form])], None, "send_note")
    assert not oracle.called([_ex(CALLED_IN_A_SCRIPT[form])], None, "send_notes")
