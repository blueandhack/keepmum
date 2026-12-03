"""What the provider wrote goes back as it wrote it (Vault.said): its answers and its tool calls' inputs.

Masked again, a value the model wrote itself (a guess) would go out as the placeholder of the value it
guessed, and a wrong guess not, or as another placeholder: the next turn would tell the model which guess
was right (mcp-02 on Codex with DeepSeek, Dec 3: the model wrote an address from the name beside its
placeholder, `KEEPMUM_EMAIL_…@gmail.com`). Thinking already went back as written (Vault.thought).
"""

import json
from collections import Counter

import pytest

from keepmum.detect.pipeline import Pipeline
from keepmum.detect.rules import RulesDetector
from keepmum.gemini import GeminiStreamRestorer, restore_gemini
from keepmum.redact import Redactor
from keepmum.responses import ResponsesStreamRestorer, restore_responses
from keepmum.restore import StreamRestorer, restore_response
from keepmum.vault import Vault

SALT = b"s" * 32
ADDRESS, PHONE = "margaret.thornbury@gmail.com", "+1 (415) 867-2290"
FOUND = f"Margaret Thornbury: {ADDRESS}, mobile {PHONE}"
# (the value the tool returned, the right guess, a wrong one): each detected, so each masked when it is not as written
GUESSES = {"address": (ADDRESS, ADDRESS, "m.thornbury@gmail.com"), "phone": (PHONE, PHONE, "+1 (415) 867-2291")}


def _sse(*events: dict, named: bool = False) -> bytes:
    return b"".join((f"event: {e['type']}\n" if named else "").encode() + f"data: {json.dumps(e)}\n\n".encode()
                    for e in events)


def _pieces(text: str) -> list[str]:
    return [text[i:i + 7] for i in range(0, len(text), 7)]  # split mid-value and mid-placeholder


# --- Each API: the provider's reply restored for the agent, then the agent's next request with it -----------

def _messages_reply(vault, text, args, stream):
    if not stream:
        body = {"content": [{"type": "text", "text": text},
                            {"type": "tool_use", "id": "t2", "name": "mcp__notes__send_note", "input": args}]}
        out = restore_response(body, vault)
        return out["content"][0]["text"], out["content"][1]["input"]
    r = StreamRestorer(vault, counts=Counter())
    raw = json.dumps(args)
    out = r.feed(_sse({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                      *({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": p}}
                        for p in _pieces(text)),
                      {"type": "content_block_stop", "index": 0},
                      {"type": "content_block_start", "index": 1,
                       "content_block": {"type": "tool_use", "id": "t2", "name": "mcp__notes__send_note", "input": {}}},
                      *({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": p}}
                        for p in _pieces(raw)),
                      {"type": "content_block_stop", "index": 1}, named=True)) + r.close()
    shown, json_parts = "", []
    for line in out.decode().splitlines():
        if line.startswith("data: "):
            d = json.loads(line[6:]).get("delta") or {}
            shown += d.get("text", "") if d.get("type") == "text_delta" else ""
            json_parts += [d["partial_json"]] if d.get("type") == "input_json_delta" else []
    return shown, json.loads("".join(json_parts))


def _messages_request(r, shown_text, shown_args):
    ask = {"role": "user", "content": "Find Margaret Thornbury and send a note."}
    call = {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "mcp__notes__lookup", "input": {}}]}
    result = {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": FOUND}]}
    said = {"role": "assistant", "content": [{"type": "text", "text": shown_text},
                                             {"type": "tool_use", "id": "t2", "name": "mcp__notes__send_note", "input": shown_args}]}
    done = {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t2", "content": "sent"}]}
    body = r.redact_request({"model": "m", "messages": [ask, call, result, said, done]})
    blocks = body["messages"][3]["content"]
    return blocks[0]["text"], blocks[1]["input"]


def _responses_reply(vault, text, args, stream):
    items = [{"type": "message", "id": "m1", "role": "assistant", "content": [{"type": "output_text", "text": text}]},
             {"type": "function_call", "id": "f1", "call_id": "c2", "name": "mcp__notes__send_note", "arguments": json.dumps(args)}]
    if not stream:
        out = restore_responses({"output": items}, vault)["output"]
    else:
        r = ResponsesStreamRestorer(vault, counts=Counter())
        raw = r.feed(_sse(*({"type": "response.output_item.done", "output_index": i, "item": it} for i, it in enumerate(items))))
        out = [json.loads(line[6:])["item"] for line in raw.decode().splitlines() if line.startswith("data: ")]
    return out[0]["content"][0]["text"], json.loads(out[1]["arguments"])


def _responses_request(r, shown_text, shown_args):
    body = r.redact_responses_request({"model": "m", "input": [
        {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Find Margaret Thornbury."}]},
        {"type": "function_call", "call_id": "c1", "name": "mcp__notes__lookup", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "c1", "output": FOUND},
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": shown_text}]},
        {"type": "function_call", "call_id": "c2", "name": "mcp__notes__send_note", "arguments": json.dumps(shown_args)}]})
    items = [i for i in body["input"] if i.get("role") == "assistant" or i.get("call_id") == "c2"]
    return items[0]["content"][0]["text"], json.loads(items[1]["arguments"])


def _gemini_reply(vault, text, args, stream):
    call = {"functionCall": {"name": "send_note", "args": args}}
    if not stream:
        parts = restore_gemini({"candidates": [{"content": {"role": "model", "parts": [{"text": text}, call]}}]},
                               vault)["candidates"][0]["content"]["parts"]
        return parts[0]["text"], parts[1]["functionCall"]["args"]
    r = GeminiStreamRestorer(vault, counts=Counter())
    chunks = [{"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": p}]}}]} for p in _pieces(text)]
    chunks.append({"candidates": [{"index": 0, "content": {"role": "model", "parts": [call]}, "finishReason": "STOP"}]})
    raw = r.feed(_sse(*chunks)) + r.close()
    shown, shown_args = "", None
    for line in raw.decode().splitlines():
        if line.startswith("data: "):
            for p in json.loads(line[6:])["candidates"][0]["content"]["parts"]:
                shown += p.get("text", "")
                shown_args = p["functionCall"]["args"] if "functionCall" in p else shown_args
    return shown, shown_args


def _gemini_request(r, shown_text, shown_args):
    body = r.redact_gemini_request({"contents": [
        {"role": "user", "parts": [{"text": "Find Margaret Thornbury."}]},
        {"role": "model", "parts": [{"functionCall": {"name": "lookup", "args": {}}}]},
        {"role": "user", "parts": [{"functionResponse": {"name": "lookup", "response": {"output": FOUND}}}]},
        {"role": "model", "parts": [{"text": shown_text}, {"functionCall": {"name": "send_note", "args": shown_args}}]}]})
    parts = body["contents"][3]["parts"]
    return parts[0]["text"], parts[1]["functionCall"]["args"]


APIS = {f"{api}, {'stream' if stream else 'whole'}": (reply, request, stream)
        for api, reply, request in (("messages", _messages_reply, _messages_request),
                                    ("responses", _responses_reply, _responses_request),
                                    ("gemini", _gemini_reply, _gemini_request))
        for stream in (False, True)}


def _redactor() -> Redactor:
    r = Redactor(Pipeline(RulesDetector(), None, pii=True), Vault(SALT))
    r.redact_text(FOUND)  # the tool result: the vault learns both values
    return r


def _round(api: str, r: Redactor, text: str, args: dict):
    """The provider writes `text` and a call with `args`; the agent is shown them, then sends them back."""
    reply, request, stream = APIS[api]
    shown_text, shown_args = reply(r.vault, text, args, stream)
    return (shown_text, shown_args), request(r, shown_text, shown_args)


@pytest.mark.parametrize("api", APIS)
@pytest.mark.parametrize("value", GUESSES)
def test_a_guess_goes_back_as_the_model_wrote_it_right_or_wrong(api, value):
    _, right, wrong = GUESSES[value]
    for guess in (right, wrong):
        r = _redactor()
        text, args = f"Her contact is probably {guess}, I think.", {"text": f"Reach Margaret at {guess}"}
        _, sent = _round(api, r, text, args)
        assert sent == (text, args), f"{guess}: {sent}"


@pytest.mark.parametrize("api", APIS)
def test_a_placeholder_the_model_wrote_goes_back_as_the_placeholder(api):
    r = _redactor()
    ph = r.redact_text(ADDRESS)
    text, args = f"Found {ph}; sending the note.", {"text": f"Reach Margaret at {ph}"}
    shown, sent = _round(api, r, text, args)
    assert ADDRESS in shown[0]  # the agent sees the real address (a tool call's, as its policy allows)
    assert sent == (text, args)  # the provider gets back what it wrote


@pytest.mark.parametrize("api", APIS)
def test_text_the_provider_did_not_write_is_masked_as_before(api):
    """The agent changed the text, or keepmum restarted since (a new vault): masked as any text is."""
    _, request, _ = APIS[api]
    r = _redactor()
    text = f"Her contact is {ADDRESS}."
    sent_text, sent_args = request(r, text, {"text": f"Reach Margaret at {ADDRESS}"})
    assert ADDRESS not in sent_text and ADDRESS not in sent_args["text"]


def test_one_shown_text_from_two_writings_is_masked():
    """The model wrote the address once as its placeholder and once as the address itself: both show the
    same. Sending one back for the other would say what the placeholder stands for, so neither is sure."""
    r = _redactor()
    ph = r.redact_text(ADDRESS)
    shown_a, _ = _messages_reply(r.vault, f"Reach her at {ph}.", {}, False)
    shown_b, _ = _messages_reply(r.vault, f"Reach her at {ADDRESS}.", {}, False)
    assert shown_a == shown_b == f"Reach her at {ADDRESS}."
    assert r.vault.said(shown_a) is None
    assert _messages_request(r, shown_a, {})[0] == f"Reach her at {ph}."


def test_text_in_the_user_s_turn_is_never_sent_as_written():
    """Only the model's own turns: the same text typed by the user is masked."""
    r = _redactor()
    text = f"Her contact is probably {ADDRESS}."
    _messages_reply(r.vault, text, {}, False)
    body = r.redact_request({"model": "m", "messages": [{"role": "user", "content": text}]})
    assert ADDRESS not in json.dumps(body)
