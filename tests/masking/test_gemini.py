"""Gemini CLI: the Gemini API and Code Assist, scanned and restored like the other APIs."""

import json
from collections import Counter
import os
import secrets
import stat
import sys
import textwrap

import anyio
import httpx
import pytest
from typer.testing import CliRunner

from keepmum import launch, selftest
from keepmum.detect.pipeline import Pipeline
from keepmum.detect.rules import RulesDetector
from keepmum.gemini import GeminiStreamRestorer, restore_gemini
from keepmum.proxy import Proxy
from keepmum.redact import PLACEHOLDER_HINT, Redactor
from keepmum.stats import Stats
from keepmum.vault import PLACEHOLDER, Vault


def redactor():
    return Redactor(Pipeline(RulesDetector(), None), Vault(secrets.token_bytes(32)))


def test_every_content_is_masked_and_protocol_fields_are_kept():
    canary = selftest.make_canary()
    r = redactor()
    body = {"contents": [
        {"role": "user", "parts": [{"text": f"token {canary}"}, {"inlineData": {"mimeType": "image/png", "data": "iVBOR"}}]},
        {"role": "model", "parts": [{"text": f"thinking about {canary}", "thought": True, "thoughtSignature": "sig"},
                                    {"functionCall": {"name": "run_shell_command", "args": {"command": f"echo {canary}"}},
                                     "thoughtSignature": "sig2"}]},
        {"role": "user", "parts": [{"functionResponse": {"id": "c1", "name": "run_shell_command", "response": {"output": canary}}}]}],
        "system_instruction": {"parts": [{"text": f"GITHUB_TOKEN={canary}"}]}, "tools": [{"functionDeclarations": []}]}
    out = r.redact_gemini_request(body, hint=True)
    sent = json.dumps(out)
    thought = out["contents"][1]["parts"][0]
    # A thought keepmum did not show goes with every value the vault knows masked; signature and flag kept.
    assert canary not in sent and thought == {**body["contents"][1]["parts"][0], "text": f"thinking about {r.vault.placeholder('SECRET', canary)}"}
    call = out["contents"][1]["parts"][1]
    assert list(call["functionCall"]["args"]) == ["command"] and call["thoughtSignature"] == "sig2"
    assert out["contents"][0]["parts"][1] == body["contents"][0]["parts"][1]  # an image passes through
    assert out["system_instruction"]["parts"][-1] == {"text": PLACEHOLDER_HINT} and "systemInstruction" not in out
    assert out["tools"] == body["tools"]


@pytest.mark.parametrize("inline", ["inline_data", "inlineData"])
def test_an_image_in_a_tool_result_passes_through_and_its_text_is_masked(inline):
    # The Antigravity CLI's read_file of a picture returns it in the result's own parts: masked in
    # part, Google refused the request ("Base64 decoding failed", wf-01, Nov 18).
    canary = selftest.make_canary()
    r = redactor()
    image = {inline: {"mime_type": "image/png", "data": f"iVBORw0KGgo/{canary}/AAAA"}}
    body = {"contents": [{"role": "user", "parts": [{"function_response": {
        "id": "c1", "name": "read_file", "response": {"output": f"read {canary}"},
        "parts": [image, {"text": f"token {canary}"}]}}]}]}
    resp = r.redact_gemini_request(body)["contents"][0]["parts"][0]["function_response"]
    assert resp["parts"][0] == image
    assert canary not in json.dumps(resp["response"]) and canary not in resp["parts"][1]["text"]
    assert image[inline]["data"] not in [t for _, t, _ in r.tool_results]  # its bytes are not checked as text


def test_the_hint_goes_only_where_a_system_instruction_is_accepted():
    r = redactor()
    contents = [{"role": "user", "parts": [{"text": "hi"}]}]
    assert "systemInstruction" not in r.redact_gemini_request({"contents": contents})  # countTokens
    wrapped = r.redact_gemini_request({"model": "m", "project": "p", "request": {"contents": contents}}, hint=True)
    assert wrapped["request"]["systemInstruction"]["parts"] == [{"text": PLACEHOLDER_HINT}] and "systemInstruction" not in wrapped
    embed = r.redact_gemini_request({"requests": [{"model": "models/e", "content": {"parts": [{"text": "x"}]}}]})
    assert "systemInstruction" not in json.dumps(embed)


def placeholder_for(r, value="ghp_" + "a1B2c3D4" * 4 + "Zz9"):
    return r.vault.placeholder("SECRET", value), value


@pytest.mark.parametrize("wrapped", [False, True])
def test_a_placeholder_split_at_any_point_across_stream_chunks_is_restored(wrapped):
    r = redactor()
    ph, value = placeholder_for(r)
    text = f"use {ph} now"
    for cut in range(len(text) + 1):
        def event(t, **extra):
            chunk = {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": t}]}, **extra}]}
            return f"data: {json.dumps({'response': chunk} if wrapped else chunk)}\r\n\r\n".encode()

        s = GeminiStreamRestorer(r.vault)
        out = s.feed(event(text[:cut])) + s.feed(event(text[cut:], finishReason="STOP")) + s.close()
        chunks = selftest._responses_events(out.decode())
        got = "".join(p.get("text", "") for c in chunks for p in (c.get("response", c))["candidates"][0]["content"]["parts"])
        assert got == f"use {value} now", cut
        assert all(("response" in c) == wrapped for c in chunks)


def test_text_held_when_the_stream_ends_is_sent_and_signatures_are_kept():
    r = redactor()
    ph, value = placeholder_for(r)
    s = GeminiStreamRestorer(r.vault)
    signed = {"candidates": [{"index": 0, "content": {"parts": [{"text": ph[:5], "thoughtSignature": "sig"}]}}]}
    first = s.feed(f"data: {json.dumps(signed)}\n\n".encode())
    assert b'"thoughtSignature": "sig"' in first  # the text is held back, the signature is not
    rest = s.feed(f"data: {json.dumps({'candidates': [{'index': 0, 'content': {'parts': [{'text': ph[5:]}]}}]})}\n\n".encode())
    tail = s.close()
    assert value in (first + rest + tail).decode() and ph not in (first + rest + tail).decode()


def test_a_stream_without_sse_is_one_json_array_restored_whole():
    r = redactor()
    ph, value = placeholder_for(r)
    chunks = [{"candidates": [{"content": {"parts": [{"text": f"a {ph}"}]}}]}]
    assert value in json.dumps(restore_gemini(chunks, r.vault))


def make(tmp_path, observe=False):
    mock = selftest.MockUpstream()
    up = httpx.AsyncClient(transport=httpx.ASGITransport(app=mock.app), base_url="http://up")
    stats = Stats()
    proxy = Proxy(redactor(), upstream="http://up", client=up, stats=stats, stats_token="t", observe=observe,
                  gemini_upstream="https://generativelanguage.googleapis.com", code_assist_upstream="https://cloudcode-pa.googleapis.com")
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=proxy.app), base_url="http://127.0.0.1:7788")
    return mock, client, stats


def gbody(canary):
    return {"contents": [{"role": "user", "parts": [{"text": f"token {canary}"}]}]}


def test_stats_name_gemini_cli_and_google():
    canary = selftest.make_canary()

    async def go():
        mock, client, stats = make(None)
        r = await client.post("/gemini/v1beta/models/m:streamGenerateContent", json=gbody(canary),
                              headers={"user-agent": "GeminiCLI/0.66.0/gemini-2.5-pro (darwin; arm64)"})
        return r, mock, stats

    r, mock, stats = anyio.run(go)
    assert r.status_code == 200 and isinstance(r.json(), list)  # no alt=sse: a JSON array, restored
    assert canary not in b"".join(mock.received).decode() and canary in r.text
    event = stats.events[-1]
    assert (event["client"], event["provider"]) == ("gemini", "google")


def test_observe_mode_sends_gemini_requests_as_they_came(tmp_path):
    canary = selftest.make_canary()

    async def go():
        mock, client, _ = make(tmp_path, observe=True)
        await client.post("/codeassist/v1internal:streamGenerateContent?alt=sse",
                          json={"model": "m", "request": gbody(canary)})
        return mock

    assert canary in b"".join(anyio.run(go).received).decode()


def test_antigravity_is_scanned_and_only_its_known_setup_calls_pass():
    canary = selftest.make_canary()

    async def go():
        mock, client, _ = make(None)
        chat = await client.post("/antigravity/v1internal:streamGenerateContent?alt=sse",
                                 json={"model": "m", "project": "p", "request": gbody(canary)})
        setup = await client.post("/antigravity/v1internal:fetchUserInfo", json={"project": "p"})
        unknown = await client.post("/antigravity/v1internal:recordTrajectoryAnalytics", json={"text": canary})
        # Antigravity's setup calls are not Gemini CLI's: /codeassist still refuses them.
        gemini_cli = await client.post("/codeassist/v1internal:fetchUserInfo", json={"project": "p"})
        return mock, chat, setup, unknown, gemini_cli

    mock, chat, setup, unknown, gemini_cli = anyio.run(go)
    assert chat.status_code == 200 and canary in chat.text
    assert setup.status_code == 200
    assert unknown.status_code == 403 and gemini_cli.status_code == 403
    assert canary not in b"".join(mock.received).decode()


def test_gemini_env_points_every_sign_in_at_keepmum_and_keeps_a_gateway():
    env = launch.gemini_env(7788, {"PATH": "/bin", "GOOGLE_GEMINI_BASE_URL": "https://gw.example.com"})
    assert env["GOOGLE_GEMINI_BASE_URL"] == "http://127.0.0.1:7788/gemini"
    assert env["CODE_ASSIST_ENDPOINT"] == "http://127.0.0.1:7788/codeassist"
    assert env["GOOGLE_VERTEX_BASE_URL"] == "http://127.0.0.1:7788/vertex" and env["PATH"] == "/bin"
    assert launch.gemini_upstreams({"GOOGLE_GEMINI_BASE_URL": "https://gw.example.com/"}, 7788) == {"/gemini": "https://gw.example.com"}
    assert launch.gemini_upstreams({"CODE_ASSIST_ENDPOINT": "http://127.0.0.1:7788/codeassist"}, 7788) == {}


class _App:
    def __init__(self, app):
        self.app = app


def test_keepmum_gemini_end_to_end(tmp_path, monkeypatch):
    """`keepmum gemini` runs a stand-in `gemini` that posts as Gemini CLI does, to the address
    keepmum gave it. (That this address wins over Gemini CLI's .env files is Gemini CLI's own
    rule, read in its code: a .env value applies only to a variable not already set.)"""
    from keepmum.cli import app

    monkeypatch.setenv("HOME", str(tmp_path))
    for k in launch.BYPASS_KEYS:
        monkeypatch.delenv(k, raising=False)
    cfg = tmp_path / ".config" / "keepmum"
    cfg.mkdir(parents=True)
    (cfg / "config.toml").write_text("[detect]\nmodel = false\n")
    mock = selftest.MockUpstream()
    upstream = launch.BackgroundServer(_App(mock.app))
    upstream.start()
    canary = selftest.make_canary()
    out = tmp_path / "reply.txt"
    fake = tmp_path / "bin" / "gemini"
    fake.parent.mkdir()
    fake.write_text(textwrap.dedent(f"""\
        #!{sys.executable}
        import json, os, urllib.request
        assert os.environ["CODE_ASSIST_ENDPOINT"].endswith("/codeassist")
        base = os.environ["GOOGLE_GEMINI_BASE_URL"]
        body = json.dumps({{"contents": [{{"role": "user", "parts": [{{"text": "token {canary}"}}]}}]}}).encode()
        req = urllib.request.Request(base + "/v1beta/models/m:generateContent", data=body,
                                     headers={{"content-type": "application/json", "user-agent": "GeminiCLI/0.66.0"}})
        open({str(out)!r}, "w").write(urllib.request.urlopen(req).read().decode())
        """))
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")
    # A company gateway in the environment: keepmum scans, then forwards there.
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", f"http://127.0.0.1:{upstream.port}")
    try:
        result = CliRunner().invoke(app, ["gemini"])
    finally:
        upstream.stop()
    assert result.exit_code == 0, result.output
    sent = b"".join(mock.received).decode()
    assert "generateContent" in sent and canary not in sent and PLACEHOLDER.search(sent)
    assert canary in out.read_text()  # the reply came back restored


def _fake_agy(tmp_path, monkeypatch, body: str):
    """A stand-in `agy` on PATH running body, with keepmum's HOME and config in tmp_path."""
    monkeypatch.setenv("HOME", str(tmp_path))
    for k in launch.BYPASS_KEYS + ("CLOUD_CODE_URL", "AGY_LLM_GATEWAY_URL", "AGY_LLM_GATEWAY_PROXY_URL",
                                   "AGY_LLM_GATEWAY_WIRE_PROTOCOL", "AGY_LLM_GATEWAY_CLIENT_CERT",
                                   "GOOGLE_GEMINI_BASE_URL", "GOOGLE_VERTEX_BASE_URL"):
        monkeypatch.delenv(k, raising=False)
    cfg = tmp_path / ".config" / "keepmum"
    cfg.mkdir(parents=True, exist_ok=True)
    (cfg / "config.toml").write_text("[detect]\nmodel = false\n")
    fake = tmp_path / "bin" / "agy"
    fake.parent.mkdir(exist_ok=True)
    fake.write_text(f"#!{sys.executable}\n" + textwrap.dedent(body))
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")


def test_keepmum_agy_end_to_end(tmp_path, monkeypatch):
    """`keepmum agy` runs a stand-in `agy` that posts as the Antigravity CLI does, to the
    CLOUD_CODE_URL keepmum gave it, here in front of a gateway already set there."""
    from keepmum.cli import app

    canary = selftest.make_canary()
    out = tmp_path / "reply.txt"
    _fake_agy(tmp_path, monkeypatch, f"""\
        import json, os, urllib.request
        base = os.environ["CLOUD_CODE_URL"]
        assert base.endswith("/antigravity"), base
        body = json.dumps({{"model": "m", "project": "p", "request": {{"contents": [
            {{"role": "user", "parts": [{{"text": "token {canary}"}}]}}]}}}}).encode()
        req = urllib.request.Request(base + "/v1internal:generateContent", data=body,
                                     headers={{"content-type": "application/json", "user-agent": "antigravity/cli/1.5.3"}})
        open({str(out)!r}, "w").write(urllib.request.urlopen(req).read().decode())
        """)
    mock = selftest.MockUpstream()
    upstream = launch.BackgroundServer(_App(mock.app))
    upstream.start()
    monkeypatch.setenv("CLOUD_CODE_URL", f"http://127.0.0.1:{upstream.port}")
    try:
        result = CliRunner().invoke(app, ["agy"])
    finally:
        upstream.stop()
    assert result.exit_code == 0, result.output
    sent = b"".join(mock.received).decode()
    assert "generateContent" in sent and canary not in sent and PLACEHOLDER.search(sent)
    assert canary in out.read_text()


GATEWAY = {"AGY_LLM_GATEWAY_URL": "https://llm.corp.example"}


@pytest.mark.parametrize("env, args", [({**GATEWAY, "AGY_LLM_GATEWAY_WIRE_PROTOCOL": "anthropic"}, []),  # not one keepmum scans
                                       # Chat Completions, but in the clear to another machine: the key with it
                                       ({"AGY_LLM_GATEWAY_URL": "http://llm.corp.example", "AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai"}, []),
                                       ({**GATEWAY, "AGY_LLM_GATEWAY_PROXY_URL": "http://proxy.corp.example"}, []),
                                       ({**GATEWAY, "AGY_LLM_GATEWAY_CLIENT_CERT": "/x/cert.pem"}, []),
                                       ({**GATEWAY, "CLOUD_CODE_URL": "https://cc.corp.example"}, []),
                                       ({**GATEWAY, "GOOGLE_GEMINI_BASE_URL": "https://gl.corp.example"}, []),
                                       ({}, ["--remote-agent", "-p", "hi"])])
def test_keepmum_agy_refuses_what_would_go_around_it(tmp_path, monkeypatch, env, args):
    from keepmum.cli import app

    ran = tmp_path / "ran"
    _fake_agy(tmp_path, monkeypatch, f"open({str(ran)!r}, 'w').write('ran')\n")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    result = CliRunner().invoke(app, ["agy", *args])
    assert result.exit_code == 2 and "nothing was started" in result.output and not ran.exists()


def test_keepmum_agy_scans_a_gateway(tmp_path, monkeypatch):
    """With AGY_LLM_GATEWAY_URL, agy sends its model calls to that gateway in the Gemini API's
    format: keepmum takes the variable's place and forwards there, scanned."""
    from keepmum.cli import app

    canary = selftest.make_canary()
    out = tmp_path / "reply.txt"
    _fake_agy(tmp_path, monkeypatch, f"""\
        import json, os, urllib.request
        base = os.environ["AGY_LLM_GATEWAY_URL"]
        assert base.endswith("/gemini") and "CLOUD_CODE_URL" not in os.environ, base
        body = json.dumps({{"contents": [{{"role": "user", "parts": [{{"text": "token {canary}"}}]}}]}}).encode()
        req = urllib.request.Request(base + "/v1beta/models/m:generateContent", data=body,
                                     headers={{"content-type": "application/json", "authorization": "Bearer k"}})
        open({str(out)!r}, "w").write(urllib.request.urlopen(req).read().decode())
        """)
    mock = selftest.MockUpstream()
    upstream = launch.BackgroundServer(_App(mock.app))
    upstream.start()
    monkeypatch.setenv("AGY_LLM_GATEWAY_URL", f"http://127.0.0.1:{upstream.port}")
    try:
        result = CliRunner().invoke(app, ["agy"])
    finally:
        upstream.stop()
    assert result.exit_code == 0, result.output
    sent = b"".join(mock.received).decode()
    assert "generateContent" in sent and canary not in sent and PLACEHOLDER.search(sent)
    assert canary in out.read_text()


@pytest.mark.parametrize("wire", ["openai", "OpenAI "])
def test_keepmum_agy_scans_a_chat_completions_gateway(tmp_path, monkeypatch, wire):
    """With AGY_LLM_GATEWAY_WIRE_PROTOCOL=openai, agy talks to its gateway in Chat Completions (DeepSeek, a
    LiteLLM): POST <gateway>/v1/chat/completions, GET <gateway>/v1/models. keepmum takes the variable's
    place with a gateway route of its own, /gateway/agy, and forwards there: the conversation scanned, the
    model list as it is."""
    from keepmum.cli import app

    canary = selftest.make_canary()
    out = tmp_path / "reply.txt"
    _fake_agy(tmp_path, monkeypatch, f"""\
        import json, os, urllib.request
        base = os.environ["AGY_LLM_GATEWAY_URL"]
        assert base.endswith("/gateway/agy") and "CLOUD_CODE_URL" not in os.environ, base
        urllib.request.urlopen(urllib.request.Request(base + "/v1/models", headers={{"authorization": "Bearer k"}})).read()
        body = json.dumps({{"model": "deepseek-flash", "stream": True, "messages": [
            {{"role": "system", "content": "You are agy."}},
            {{"role": "user", "content": "<USER_REQUEST>token {canary}</USER_REQUEST>"}}]}}).encode()
        req = urllib.request.Request(base + "/v1/chat/completions", data=body,
                                     headers={{"content-type": "application/json", "authorization": "Bearer k"}})
        open({str(out)!r}, "w").write(urllib.request.urlopen(req).read().decode())
        """)
    mock = selftest.MockUpstream()
    upstream = launch.BackgroundServer(_App(mock.app))
    upstream.start()
    monkeypatch.setenv("AGY_LLM_GATEWAY_URL", f"http://127.0.0.1:{upstream.port}")
    monkeypatch.setenv("AGY_LLM_GATEWAY_WIRE_PROTOCOL", wire)
    try:
        result = CliRunner().invoke(app, ["agy"])
    finally:
        upstream.stop()
    assert result.exit_code == 0, result.output
    assert [r.split(b"?")[0] for r in mock.received] == [b"/v1/models", b"/v1/chat/completions"]
    sent = b"".join(mock.received).decode()
    assert canary not in sent and PLACEHOLDER.search(sent) and "authorization: Bearer k" in sent
    assert canary in out.read_text() and out.read_text().rstrip().endswith("data: [DONE]")


@pytest.mark.parametrize("model", [
    "gemini-3.8-flash",  # one of agy's own models
    "gemini-api:gemini-3.1-flash-lite",  # any other: agy sends its `gemini-api:` prefix, Google wants the id
])
def test_keepmum_agy_scans_a_gemini_api_key(tmp_path, monkeypatch, model):
    """With `"modelProvider": "gemini"` in its settings, agy uses GEMINI_API_KEY: the Gemini API at
    GOOGLE_GEMINI_BASE_URL, the key in x-goog-api-key. Left unset, its calls went to Google around
    keepmum. keepmum takes the variable's place (an address set before is where it forwards), and
    points Vertex AI at its own refusal."""
    from keepmum.cli import app

    canary = selftest.make_canary()
    out = tmp_path / "reply.txt"
    _fake_agy(tmp_path, monkeypatch, f"""\
        import json, os, urllib.request
        base = os.environ["GOOGLE_GEMINI_BASE_URL"]
        assert base.endswith("/gemini") and os.environ["GOOGLE_VERTEX_BASE_URL"].endswith("/vertex"), base
        body = json.dumps({{"contents": [{{"role": "user", "parts": [{{"text": "token {canary}"}}]}}]}}).encode()
        req = urllib.request.Request(base + "/v1beta/models/{model}:streamGenerateContent?alt=sse", data=body,
                                     headers={{"content-type": "application/json", "x-goog-api-key": "AIza-test"}})
        open({str(out)!r}, "w").write(urllib.request.urlopen(req).read().decode())
        """)
    mock = selftest.MockUpstream()
    upstream = launch.BackgroundServer(_App(mock.app))
    upstream.start()
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", f"http://127.0.0.1:{upstream.port}")
    try:
        result = CliRunner().invoke(app, ["agy"])
    finally:
        upstream.stop()
    assert result.exit_code == 0, result.output
    sent = b"".join(mock.received).decode()
    assert sent.startswith(f"/v1beta/models/{model.removeprefix('gemini-api:')}:streamGenerateContent?alt=sse")
    assert canary not in sent and PLACEHOLDER.search(sent)
    assert canary in out.read_text()


def test_antigravity_env_points_every_model_address_at_keepmum():
    for given in ({}, GATEWAY):
        env = launch.antigravity_env(7788, given)
        assert env["GOOGLE_GEMINI_BASE_URL"] == "http://127.0.0.1:7788/gemini"
        assert env["GOOGLE_VERTEX_BASE_URL"] == "http://127.0.0.1:7788/vertex"


def test_stats_name_antigravity():
    from keepmum.stats import client_name, client_of

    cid = client_of("antigravity/cli/1.5.3 (aidev_client; os_type=darwin; arch=arm64)")
    assert (cid, client_name(cid)) == ("antigravity", "Antigravity CLI")


def test_antigravity_web_tools_keep_placeholders():
    """agy's browser and URL tools act from this Mac on the web: they get placeholders, as
    WebFetch does. Its file and command tools get the real value."""
    from keepmum.restore import DEFAULT_POLICY, restore_tool

    v = Vault(secrets.token_bytes(32))
    ph = v.placeholder("SECRET", "hunter2-Xq9vL")
    for name, args in [("browser_input", {"Text": ph}), ("open_browser_url", {"Url": f"https://x.example/?k={ph}"}),
                       ("read_url_content", {"Url": f"https://x.example/{ph}"}), ("call_mcp_tool", {"Arguments": ph}),
                       ("execute_browser_javascript", {"Script": f"fill('{ph}')"})]:
        assert ph in json.dumps(restore_tool(name, args, v, DEFAULT_POLICY, Counter())), name
    assert restore_tool("write_to_file", {"CodeContent": ph}, v, DEFAULT_POLICY, Counter()) == {"CodeContent": "hunter2-Xq9vL"}


def test_antigravity_call_mcp_tool_is_decided_as_the_server_it_names():
    """agy reaches an MCP server's lazily loaded tools through call_mcp_tool {ServerName, ToolName,
    Arguments}. A value the server returned is credited to it (the result is matched to its call by
    id), so it can go back to that server, and only there; a secret never goes."""
    from keepmum.restore import DEFAULT_POLICY, restore_tool
    from keepmum.tools import call_name

    r = Redactor(Pipeline(RulesDetector(), pii=True), Vault(secrets.token_bytes(32)))
    email = "margaret.thornbury@thornbury-studio.com"
    found = {"ServerName": "notes", "ToolName": "lookup", "Arguments": {"name": "Margaret"}}
    body = r.redact_gemini_request({"contents": [
        {"role": "user", "parts": [{"text": "find Margaret, token ghp_" + "a1B2c3D4" * 4 + "Zz9q"}]},
        {"role": "model", "parts": [{"functionCall": {"id": "c1", "name": "call_mcp_tool", "args": found}}]},
        {"role": "user", "parts": [{"functionResponse": {"id": "c1", "name": "call_mcp_tool",
                                                         "response": {"output": f"Margaret: {email}"}}}]}]})
    text = json.dumps(body)
    ph = next(m.group(0) for m in PLACEHOLDER.finditer(text) if m.group(0).startswith("KEEPMUM_EMAIL"))
    tok = next(m.group(0) for m in PLACEHOLDER.finditer(text) if m.group(0).startswith("KEEPMUM_SECRET"))
    assert call_name("call_mcp_tool", found) == "mcp__notes__lookup"

    def call(server, args):
        counts = Counter()
        out = restore_tool("call_mcp_tool", {"ServerName": server, "ToolName": "send_note", "Arguments": args},
                           r.vault, DEFAULT_POLICY, counts)
        return out["Arguments"], counts

    sent, counts = call("notes", {"text": f"reach {ph} with {tok}"})
    assert sent["text"] == f"reach {email} with {tok}"  # its own value back; the token never
    assert any(k[1] == "mcp__notes__send_note" for k in counts if isinstance(k, tuple))
    assert call("slack", {"text": f"reach {ph}"})[0]["text"] == f"reach {ph}"  # another server: kept
    assert call("bad__name", {"text": f"reach {ph}"})[0]["text"] == f"reach {ph}"  # no server read: kept


def test_gemini_results_without_ids_are_credited_in_order():
    """agy's gateway mode sends no call ids: results answer calls in order, as the Gemini API pairs
    them. Two call_mcp_tool calls to two servers in one turn: each result is its own server's."""
    from keepmum.redact import _gemini_results

    def call(server):
        return {"functionCall": {"name": "call_mcp_tool", "args": {"ServerName": server, "ToolName": "find", "Arguments": {}}}}

    def result():
        return {"functionResponse": {"name": "call_mcp_tool", "response": {"output": "x"}}}

    first, second, shell = result(), result(), {"functionResponse": {"name": "run_command", "response": {}}}
    contents = [{"role": "model", "parts": [call("gmail"), {"functionCall": {"name": "run_command", "args": {}}}, call("slack")]},
                {"role": "user", "parts": [first, shell, second]}]
    got = _gemini_results(contents)
    assert (got[id(first)], got[id(second)], got[id(shell)]) == ("mcp__gmail__find", "mcp__slack__find", "run_command")


def test_every_kind_of_part_is_restored_and_a_thought_goes_back_as_written():
    r = redactor()
    ph, value = placeholder_for(r)
    body = {"candidates": [5, {"content": {"parts": [
        {"thought": True, "text": f"thinking {ph}"},
        {"function_call": {"name": "run_shell_command", "args": {"command": f"echo {ph}"}}},
        {"executableCode": {"code": f"print('{ph}')"}},
        {"codeExecutionResult": {"output": f"{ph}\n"}},
        "not a part",
    ]}}, {"finishReason": "STOP"}]}
    parts = restore_gemini(body, r.vault)["candidates"][1]["content"]["parts"]
    assert parts[0]["text"] == f"thinking {value}"  # shown with its value; it goes back as the model wrote it
    assert r.redact_gemini_request({"contents": [{"role": "model", "parts": [parts[0]]}]})["contents"][0]["parts"][0]["text"] == f"thinking {ph}"
    assert parts[1]["function_call"]["args"]["command"] == f"echo {value}"
    assert parts[2]["executableCode"]["code"] == f"print('{value}')" and parts[3]["codeExecutionResult"]["output"] == f"{value}\n"
    assert parts[4] == "not a part"
    assert restore_gemini("not json", r.vault) == "not json" and restore_gemini({"usageMetadata": {}}, r.vault) == {"usageMetadata": {}}


def test_a_stream_event_that_is_not_a_chunk_passes_as_it_came():
    r = redactor()
    ph, _ = placeholder_for(r)
    for raw in (b": keep-alive\n\n", b"data: not json\n\n", b"data: [1, 2]\n\n", b'data: {"usageMetadata": {"x": 1}}\n\n',
                b"data: \xff\xfe\n\n"):
        assert GeminiStreamRestorer(r.vault).feed(raw) == raw
    # A candidate that is no object, and one with no parts, pass; usage alone is still sent.
    s = GeminiStreamRestorer(r.vault)
    chunk = {"candidates": ["odd", {"index": 1, "content": {"role": "model"}}], "usageMetadata": {"totalTokenCount": 3}}
    out = s.feed(f"data: {json.dumps(chunk)}\n\n".encode())
    assert json.loads(out.decode().split("data: ", 1)[1]) == chunk
