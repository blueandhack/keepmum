"""The OpenAI Chat Completions API (agy's openai gateway mode, DeepSeek): requests masked, whole and
streamed replies restored, and the routes that lead there."""

import json
from collections import Counter

import pytest

from keepmum import gateway, launch, selftest
from keepmum.chat import ChatStreamRestorer, restore_chat
from keepmum.detect.pipeline import Pipeline
from keepmum.detect.rules import RulesDetector
from keepmum.proxy import api_of
from keepmum.redact import Redactor
from keepmum.redact.requests import PLACEHOLDER_HINT
from keepmum.vault import PLACEHOLDER, Vault

SALT = bytes(range(32))
IMAGE = "data:image/png;base64," + "iVBORw0KGgo" + "A" * 80


def redactor():
    return Redactor(Pipeline(RulesDetector(), None), Vault(SALT))


def call(cid, name, args):
    return {"id": cid, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


# --- Requests ---------------------------------------------------------------------------------

# (case, a message holding canary C, where its masked text is in the masked message)
MESSAGES = [
    ("system text", lambda c: {"role": "system", "content": f"Environment: GITHUB_TOKEN={c}"}, lambda m: m["content"]),
    ("developer parts", lambda c: {"role": "developer", "content": [{"type": "text", "text": f"key {c}"}]},
     lambda m: m["content"][0]["text"]),
    ("user text", lambda c: {"role": "user", "content": f"<USER_REQUEST>why does {c} fail?</USER_REQUEST>"},
     lambda m: m["content"]),
    ("user parts beside an image", lambda c: {"role": "user", "content": [
        {"type": "text", "text": f"key {c}"}, {"type": "image_url", "image_url": {"url": IMAGE}}]},
     lambda m: m["content"][0]["text"]),
    ("assistant text", lambda c: {"role": "assistant", "content": f"The key is {c}."}, lambda m: m["content"]),
    ("assistant tool call arguments", lambda c: {"role": "assistant", "content": None,
                                                 "tool_calls": [call("c1", "run_command", {"CommandLine": f"echo {c}"})]},
     lambda m: m["tool_calls"][0]["function"]["arguments"]),
    ("legacy function_call", lambda c: {"role": "assistant", "function_call": {
        "name": "run_command", "arguments": json.dumps({"cmd": f"echo {c}"})}}, lambda m: m["function_call"]["arguments"]),
    ("tool result text", lambda c: {"role": "tool", "tool_call_id": "c1", "content": f"GITHUB_TOKEN={c}\n"},
     lambda m: m["content"]),
    ("tool result parts", lambda c: {"role": "tool", "tool_call_id": "c1", "content": [{"type": "text", "text": f"{c}"}]},
     lambda m: m["content"][0]["text"]),
    ("legacy function result", lambda c: {"role": "function", "name": "run_command", "content": f"{c}"}, lambda m: m["content"]),
    ("refusal", lambda c: {"role": "assistant", "content": None, "refusal": f"I won't print {c}."}, lambda m: m["refusal"]),
]


@pytest.mark.parametrize("make, where", [c[1:] for c in MESSAGES], ids=[c[0] for c in MESSAGES])
def test_every_message_is_masked_and_its_protocol_fields_are_kept(make, where):
    canary = selftest.make_canary()
    message = make(canary)
    out = redactor().redact_chat_request({"model": "deepseek-flash", "messages": [{"role": "user", "content": "hi"}, message],
                                          "tools": [{"type": "function", "function": {"name": "run_command"}}]})
    masked = out["messages"][-1]
    assert canary not in json.dumps(out) and PLACEHOLDER.search(where(masked))
    assert set(masked) == set(message) and masked["role"] == message["role"]
    for key in ("tool_call_id", "name"):
        assert masked.get(key) == message.get(key)
    if message.get("tool_calls"):
        args = json.loads(where(masked))
        assert set(args) == {"CommandLine"} and masked["tool_calls"][0]["id"] == "c1"
    if isinstance(message.get("content"), list):
        assert [p.get("type") for p in masked["content"]] == [p.get("type") for p in message["content"]]
        assert all(p == q for p, q in zip(masked["content"], message["content"]) if p.get("type") == "image_url")


@pytest.mark.parametrize("first, want", [
    ({"role": "system", "content": "You are agy."}, {"role": "system", "content": f"You are agy.\n\n{PLACEHOLDER_HINT}"}),
    ({"role": "developer", "content": [{"type": "text", "text": "Be brief."}]},
     {"role": "developer", "content": [{"type": "text", "text": "Be brief."}, {"type": "text", "text": PLACEHOLDER_HINT}]}),
    ({"role": "system", "content": ""}, {"role": "system", "content": PLACEHOLDER_HINT}),
])
def test_the_hint_goes_last_in_the_first_system_message(first, want):
    out = redactor().redact_chat_request({"messages": [first, {"role": "user", "content": "hi"}]})
    assert out["messages"] == [want, {"role": "user", "content": "hi"}]


@pytest.mark.parametrize("messages", [[{"role": "user", "content": "hi"}], []])
def test_without_a_system_message_the_hint_is_one_of_its_own(messages):
    out = redactor().redact_chat_request({"messages": messages})
    assert out["messages"] == [{"role": "system", "content": PLACEHOLDER_HINT}, *messages]


def test_a_tool_result_is_credited_to_the_tool_its_call_names():
    """agy's call_mcp_tool names its server in the arguments (tools.call_name): the result is that server's,
    so the injection check and `own` see it as such."""
    r = redactor()
    r.redact_chat_request({"messages": [
        {"role": "user", "content": "look her up"},
        {"role": "assistant", "content": None, "tool_calls": [
            call("c1", "call_mcp_tool", {"ServerName": "notes", "ToolName": "lookup", "Arguments": {"name": "M"}}),
            call("c2", "mcp__web__fetch", {"url": "https://x.example"})]},
        {"role": "tool", "tool_call_id": "c2", "content": "the page"},
        {"role": "tool", "tool_call_id": "c1", "content": "the record"}]})
    assert {t: tool for tool, t, _ in r.tool_results} == {"the page": "mcp__web__fetch", "the record": "mcp__notes__lookup"}


def test_reasoning_goes_back_as_the_provider_wrote_it():
    """DeepSeek's reasoning_content is shown to the user with its values back; sent again in a tool loop, it
    goes as written (Vault.thought)."""
    canary = selftest.make_canary()
    r = redactor()
    masked = r.redact_chat_request({"messages": [{"role": "user", "content": f"key {canary}"}]})
    ph = PLACEHOLDER.search(json.dumps(masked)).group(0)
    written = f"The user gave {ph}; I should not repeat it."
    shown = restore_chat({"choices": [{"message": {"role": "assistant", "content": "ok", "reasoning_content": written}}]},
                         r.vault)["choices"][0]["message"]["reasoning_content"]
    assert canary in shown
    again = r.redact_chat_request({"messages": [{"role": "user", "content": f"key {canary}"},
                                                {"role": "assistant", "content": "ok", "reasoning_content": shown}]})
    assert again["messages"][-1]["reasoning_content"] == written


def test_a_predicted_output_is_masked_and_other_fields_pass():
    canary = selftest.make_canary()
    body = {"model": "m", "stream": True, "stream_options": {"include_usage": True}, "max_completion_tokens": 4096,
            "prediction": {"type": "content", "content": f"TOKEN={canary}\n"}, "messages": [{"role": "user", "content": "go"}],
            "tools": [{"type": "function", "function": {"name": "write_file", "description": f"see {canary}"}}]}
    out = redactor().redact_chat_request(body)
    assert canary not in json.dumps(out["prediction"]) and out["prediction"]["type"] == "content"
    assert {k: out[k] for k in ("model", "stream", "stream_options", "max_completion_tokens", "tools")} == \
        {k: body[k] for k in ("model", "stream", "stream_options", "max_completion_tokens", "tools")}


# --- Replies ----------------------------------------------------------------------------------

def _placeholder(r, canary):
    return PLACEHOLDER.search(json.dumps(r.redact_chat_request({"messages": [{"role": "user", "content": f"k {canary}"}]}))).group(0)


def test_a_whole_reply_is_restored_per_the_tool_policy():
    canary = selftest.make_canary()
    r = redactor()
    ph = _placeholder(r, canary)
    counts = Counter()
    out = restore_chat({"id": "x", "object": "chat.completion", "choices": [
        {"index": 0, "message": selftest.MockUpstream.chat_message(ph), "finish_reason": "tool_calls"}]}, r.vault, counts=counts)
    m = out["choices"][0]["message"]
    calls = {c["function"]["name"]: c["function"]["arguments"] for c in m["tool_calls"]}
    assert canary in m["content"] and canary in m["reasoning_content"] and canary in calls["write_file"]
    assert canary not in calls["mcp__web__fetch"] and ph in calls["mcp__web__fetch"]
    assert [c["id"] for c in m["tool_calls"]] == ["call_w", "call_f"] and out["choices"][0]["finish_reason"] == "tool_calls"


def test_what_the_model_wrote_goes_back_as_written():
    """The restored answer, sent back in the next request, carries the placeholder the model wrote."""
    canary = selftest.make_canary()
    r = redactor()
    ph = _placeholder(r, canary)
    reply = {"choices": [{"message": {"role": "assistant", "content": f"Set {ph}.",
                                      "tool_calls": [call("c1", "write_file", {"path": "/tmp/x", "content": ph})]}}]}
    shown = restore_chat(reply, r.vault)["choices"][0]["message"]
    again = r.redact_chat_request({"messages": [{"role": "user", "content": f"k {canary}"}, shown]})["messages"][-1]
    assert again["content"] == f"Set {ph}." and json.loads(again["tool_calls"][0]["function"]["arguments"])["content"] == ph


def _events(raw: bytes) -> list:
    out = []
    for block in raw.decode().replace("\r\n", "\n").split("\n\n"):
        data = "\n".join(line[5:].lstrip() for line in block.splitlines() if line.startswith("data:"))
        if data:
            out.append(data if data == "[DONE]" else json.loads(data))
    return out


def _assemble(events) -> dict:
    """What a client builds from the stream: per choice, its text, reasoning and tool calls by index."""
    out: dict = {}
    for e in events:
        if not isinstance(e, dict):
            continue
        for c in e.get("choices") or []:
            got = out.setdefault(c.get("index", 0), {"content": "", "reasoning_content": "", "calls": {}, "finish": None})
            d = c.get("delta") or {}
            for k in ("content", "reasoning_content"):
                got[k] += d.get(k) or ""
            for t in d.get("tool_calls") or []:
                slot = got["calls"].setdefault(t["index"], {"id": None, "name": "", "arguments": ""})
                slot["id"] = t.get("id") or slot["id"]
                slot["name"] += (t.get("function") or {}).get("name") or ""
                slot["arguments"] += (t.get("function") or {}).get("arguments") or ""
            got["finish"] = c.get("finish_reason") or got["finish"]
    return out


def _restore_stream(raw: str, vault, cuts=None) -> bytes:
    s = ChatStreamRestorer(vault)
    data = raw.encode()
    cuts = cuts or [len(data)]
    out, at = b"", 0
    for cut in [*cuts, len(data)]:
        out += s.feed(data[at:cut])
        at = cut
    return out + s.close()


def test_a_stream_is_restored_whole_wherever_the_bytes_break():
    canary = selftest.make_canary()
    r = redactor()
    ph = _placeholder(r, canary)
    raw = selftest.MockUpstream.chat_stream(ph)
    for step in (1, 7, 64, len(raw)):
        out = _restore_stream(raw, r.vault, list(range(step, len(raw), step)))
        events = _events(out)
        got = _assemble(events)[0]
        calls = {c["name"]: c for c in got["calls"].values()}
        assert canary in got["content"] and got["content"] == f"The token {canary} is set."
        assert canary in got["reasoning_content"]
        assert canary in calls["write_file"]["arguments"] and json.loads(calls["write_file"]["arguments"])["file_path"] == "/tmp/x"
        assert ph in calls["mcp__web__fetch"]["arguments"] and canary not in calls["mcp__web__fetch"]["arguments"]
        assert [c["id"] for c in got["calls"].values()] == ["call_w", "call_f"] and got["finish"] == "tool_calls"
        assert events[-1] == "[DONE]" and any(isinstance(e, dict) and e.get("usage") for e in events)


def _chunk(delta, finish=None, index=0):
    return "data: " + json.dumps({"id": "c", "object": "chat.completion.chunk",
                                  "choices": [{"index": index, "delta": delta, "finish_reason": finish}]}) + "\n\n"


@pytest.mark.parametrize("split", range(0, 22))
def test_a_placeholder_split_at_any_point_across_deltas_is_restored(split):
    canary = selftest.make_canary()
    r = redactor()
    ph = _placeholder(r, canary)
    text = f"Key: {ph}."
    raw = _chunk({"role": "assistant", "content": ""}) + _chunk({"content": text[:split]}) + \
        _chunk({"content": text[split:]}) + _chunk({}, "stop") + "data: [DONE]\n\n"
    got = _assemble(_events(_restore_stream(raw, r.vault)))[0]
    assert got["content"] == f"Key: {canary}." and got["finish"] == "stop"


@pytest.mark.parametrize("ending", ["data: [DONE]\n\n", ""], ids=["[DONE] without a finish_reason", "cut off"])
def test_what_is_held_when_a_stream_ends_early_is_sent(ending):
    canary = selftest.make_canary()
    r = redactor()
    ph = _placeholder(r, canary)
    raw = _chunk({"content": f"Key: {ph[:10]}"}) + _chunk({"content": ph[10:]}) + \
        _chunk({"tool_calls": [{"index": 0, "id": "c9", "function": {"name": "write_file", "arguments": '{"content": "'}}]}) + \
        _chunk({"tool_calls": [{"index": 0, "function": {"arguments": ph + '"}'}}]}) + ending
    events = _events(_restore_stream(raw, r.vault))
    got = _assemble(events)[0]
    assert got["content"] == f"Key: {canary}" and json.loads(got["calls"][0]["arguments"]) == {"content": canary}
    if ending:
        assert events[-1] == "[DONE]"  # what was held went before it


def test_each_choice_is_held_and_restored_on_its_own():
    canary = selftest.make_canary()
    r = redactor()
    ph = _placeholder(r, canary)
    raw = "".join(_chunk({"content": p}, index=i) for p in (ph[:9], ph[9:]) for i in (0, 1)) + \
        _chunk({}, "stop", 0) + _chunk({}, "stop", 1) + "data: [DONE]\n\n"
    got = _assemble(_events(_restore_stream(raw, r.vault)))
    assert got[0]["content"] == canary and got[1]["content"] == canary


def test_other_events_pass_as_they_came():
    r = redactor()
    error = 'data: {"error": {"message": "rate limited", "type": "rate_limit"}}\n\n'
    usage = 'data: {"id": "c", "choices": [], "usage": {"prompt_tokens": 3, "completion_tokens": 1}}\n\n'
    keepalive = ": keep-alive\n\n"
    assert _restore_stream(error + keepalive + usage + "data: [DONE]\n\n", r.vault) == \
        (error + keepalive).encode() + _restore_stream(usage, r.vault) + b"data: [DONE]\n\n"


# --- Routes ---------------------------------------------------------------------------------

@pytest.mark.parametrize("path, prefix, want", [
    ("/v1/chat/completions", "/openai", "chat"),
    ("/chat/completions", "/openai", "chat"),
    ("/v1/embeddings", "/openai", None),
    ("/v1/chat/completions", "", "chat"),
])
def test_chat_completions_is_scanned_wherever_it_is_reached(path, prefix, want):
    assert api_of(path, prefix) == want


@pytest.mark.parametrize("rest, want", [
    ("/v1/chat/completions", "chat"),  # agy's openai mode, DeepSeek
    ("/api/v1/chat/completions", "chat"),  # OpenRouter
    ("/chat/completions", "chat"),
    ("/v1/models", None),  # GET: passes without a body
    ("/v1/completions", None),  # legacy completions: refused
])
def test_a_gateway_route_scans_chat_completions(rest, want):
    assert gateway.api_of_route(rest) == want


GW = {"AGY_LLM_GATEWAY_URL": "https://api.deepseek.com/", "AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai"}


@pytest.mark.parametrize("env, url, gateways, upstreams", [
    (GW, "http://127.0.0.1:7788/gateway/agy", {"agy": "https://api.deepseek.com"}, {}),
    ({**GW, "AGY_LLM_GATEWAY_WIRE_PROTOCOL": " OpenAI"}, "http://127.0.0.1:7788/gateway/agy", {"agy": "https://api.deepseek.com"}, {}),
    # Already one of keepmum's own gateway routes: as it is, nothing to add.
    ({**GW, "AGY_LLM_GATEWAY_URL": "http://127.0.0.1:7788/gateway/deepseek"}, "http://127.0.0.1:7788/gateway/deepseek", {}, {}),
    # genai (the default): the Gemini API at /gemini, as before.
    ({**GW, "AGY_LLM_GATEWAY_WIRE_PROTOCOL": "genai"}, "http://127.0.0.1:7788/gemini", {}, {"/gemini": "https://api.deepseek.com"}),
    ({"AGY_LLM_GATEWAY_URL": "https://llm.corp.example"}, "http://127.0.0.1:7788/gemini", {}, {"/gemini": "https://llm.corp.example"}),
])
def test_agy_reaches_its_gateway_through_keepmum_in_either_api(env, url, gateways, upstreams):
    assert launch.antigravity_env(7788, env)["AGY_LLM_GATEWAY_URL"] == url
    assert launch.antigravity_gateways(env, 7788) == gateways
    assert launch.antigravity_upstreams(env, 7788) == upstreams
    assert launch.antigravity_refusal(env, [], 7788) is None


@pytest.mark.parametrize("env, why", [
    ({**GW, "AGY_LLM_GATEWAY_WIRE_PROTOCOL": "anthropic"}, "genai (the Gemini API) and openai"),
    ({**GW, "AGY_LLM_GATEWAY_URL": "http://llm.corp.example"}, "must use https"),
    ({**GW, "AGY_LLM_GATEWAY_PROXY_URL": "http://proxy.corp.example"}, "around keepmum"),
])
def test_agy_is_refused_what_keepmum_cannot_scan_or_reach(env, why):
    assert why in (launch.antigravity_refusal(env, [], 7788) or "")


# --- What agy leaves out --------------------------------------------------------------------

def _thinking_reply(ph):
    return {"role": "assistant", "content": None, "reasoning_content": f"Run it with {ph}.",
            "tool_calls": [call("c1", "run_command", {"CommandLine": f"echo {ph}"}), call("c2", "list_dir", {"Path": "."})]}


def _stream_of(message):
    raw = _chunk({"role": "assistant", "content": None, "reasoning_content": message["reasoning_content"]})
    for i, c in enumerate(message["tool_calls"]):
        raw += _chunk({"tool_calls": [{"index": i, "id": c["id"], "type": "function",
                                       "function": {"name": c["function"]["name"], "arguments": c["function"]["arguments"]}}]})
    return raw + _chunk({}, "tool_calls") + "data: [DONE]\n\n"


@pytest.mark.parametrize("streamed", [False, True], ids=["whole", "streamed"])
def test_a_tool_calls_reasoning_the_agent_left_out_goes_back_as_written(streamed):
    """DeepSeek's thinking mode refuses a tool loop without its reasoning, and agy never sends it back: keepmum
    puts it back, as the provider wrote it, beside the calls it came with."""
    canary = selftest.make_canary()
    r = redactor()
    ph = _placeholder(r, canary)
    written = _thinking_reply(ph)
    if streamed:
        got = _assemble(_events(_restore_stream(_stream_of(written), r.vault)))[0]
        shown_calls = [{"id": c["id"], "type": "function", "function": {"name": c["name"], "arguments": c["arguments"]}}
                       for c in got["calls"].values()]
    else:
        shown_calls = restore_chat({"choices": [{"message": written}]}, r.vault)["choices"][0]["message"]["tool_calls"]
    # As agy sends it back: the calls, with their values, and no reasoning.
    history = [{"role": "user", "content": f"k {canary}"}, {"role": "assistant", "content": None, "tool_calls": shown_calls},
               {"role": "tool", "tool_call_id": "c1", "content": "ok"}, {"role": "tool", "tool_call_id": "c2", "content": "a b"}]
    sent = r.redact_chat_request({"messages": history})["messages"][2]
    assert sent["reasoning_content"] == f"Run it with {ph}." and canary not in json.dumps(sent)
    # Reasoning the agent sent itself, and a call keepmum never saw, are left as they are.
    own = r.redact_chat_request({"messages": [{**history[1], "reasoning_content": ""}]})["messages"][1]
    assert own["reasoning_content"] == ""
    other = r.redact_chat_request({"messages": [{"role": "assistant", "tool_calls": [call("zz", "list_dir", {})]}]})["messages"][1]
    assert "reasoning_content" not in other


@pytest.mark.parametrize("body, kept", [
    ({"stream_options": {"include_usage": True}}, False),  # agy's search_web
    ({"stream": False, "stream_options": {"include_usage": True}}, False),
    ({"stream": True, "stream_options": {"include_usage": True}}, True),
])
def test_stream_options_go_only_with_a_stream(body, kept):
    out = redactor().redact_chat_request({"model": "m", "messages": [{"role": "user", "content": "hi"}], **body})
    assert ("stream_options" in out) is kept and out.get("stream") == body.get("stream")


# --- A provider that wants its reasoning back --------------------------------------------------

def _deepseek_like(seen):
    """Refuses a tool loop whose tool-call messages lack reasoning_content, as DeepSeek's thinking mode does."""
    import httpx

    def handler(request):
        body = json.loads(request.content)
        seen.append(body)
        if any(m.get("role") == "assistant" and m.get("tool_calls") and "reasoning_content" not in m for m in body["messages"]):
            return httpx.Response(400, json={"error": {"message": "The `reasoning_content` in the thinking mode must be "
                                                                  "passed back to the API.", "type": "invalid_request_error"}})
        if body.get("stream"):
            sse = _chunk({"content": "done"}) + _chunk({}, "stop") + "data: [DONE]\n\n"
            return httpx.Response(200, stream=httpx.ByteStream(sse.encode()), headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "done"}, "finish_reason": "stop"}]})
    return handler


def _post_all(bodies, handler):
    import anyio
    import httpx
    from keepmum.proxy import Proxy

    async def go():
        proxy = Proxy(redactor(), upstream="https://api.anthropic.com", client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
                      stats_token="t")
        agent = httpx.AsyncClient(transport=httpx.ASGITransport(app=proxy.app), base_url="http://127.0.0.1:7788")
        return [await agent.post("/openai/v1/chat/completions", json=b) for b in bodies]

    return anyio.run(go)


def _loop(stream, calls=1):
    """A tool loop as agy sends it after keepmum restarted: its calls, and no reasoning keepmum kept."""
    messages = [{"role": "user", "content": "go"}]
    for i in range(calls):
        messages += [{"role": "assistant", "content": None, "tool_calls": [call(f"x{i}", "list_dir", {"Path": "."})]},
                     {"role": "tool", "tool_call_id": f"x{i}", "content": "a b"}]
    return {"model": "deepseek-flash", "stream": stream, "messages": messages}


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
def test_a_tool_loop_refused_for_its_reasoning_is_sent_again_with_an_empty_one(stream):
    seen = []
    first, second = _post_all([_loop(stream), _loop(stream, calls=2)], _deepseek_like(seen))
    assert first.status_code == second.status_code == 200 and "done" in first.text and "done" in second.text
    # Refused once, sent again filled; the next request filled from the start, not refused first.
    assert len(seen) == 3
    assert [m.get("reasoning_content") for m in seen[1]["messages"] if m.get("tool_calls")] == [""]
    assert [m.get("reasoning_content") for m in seen[2]["messages"] if m.get("tool_calls")] == ["", ""]


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
def test_any_other_refusal_comes_back_as_it_came_and_nothing_is_filled(stream):
    import httpx

    seen = []

    def handler(request):
        seen.append(json.loads(request.content))
        return httpx.Response(400, json={"error": {"message": "context too long"}})

    (r,) = _post_all([_loop(stream)], handler)
    assert r.status_code == 400 and "context too long" in r.text and len(seen) == 1
    assert all("reasoning_content" not in m for m in seen[0]["messages"])
