"""calls.answered: each tool call answered in a request, with its arguments and result, in each API's shape."""

import pytest

from keepmum.calls import Answered, answered


def _messages(name, args, result, call_id="c1"):
    return {"messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": call_id, "name": name, "input": args}]},
                         {"role": "user", "content": [{"type": "tool_result", "tool_use_id": call_id, "content": result}]}]}


def _chat(name, args, result, call_id="c1"):
    return {"messages": [{"role": "assistant", "tool_calls": [{"id": call_id, "type": "function",
                                                               "function": {"name": name, "arguments": args}}]},
                         {"role": "tool", "tool_call_id": call_id, "content": result}]}


def _responses(name, args, result, call_id="c1"):
    return {"input": [{"type": "function_call", "call_id": call_id, "name": name, "arguments": args},
                      {"type": "function_call_output", "call_id": call_id, "output": result}]}


FORMATS = {"Messages": _messages, "Chat": _chat, "Responses": _responses}

# (arguments as sent, result as sent) -> what answered() gives of them
SHAPES = {
    "arguments as an object, result as text": ({"path": "README.md"}, "hello", {"path": "README.md"}, "hello"),
    "arguments as JSON text": ('{"path": "a.txt"}', "x", {"path": "a.txt"}, "x"),
    "arguments that are no JSON": ("{not json", "x", {}, "x"),
    "arguments that are a list": ("[1, 2]", "x", {}, "x"),
    "a result in text parts": ({}, [{"type": "text", "text": "a"}, {"type": "image"}, {"type": "text", "text": "b"}], {}, "ab"),
}


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("shape", SHAPES)
def test_a_call_and_its_result(fmt, shape):
    args, result, want_args, want_text = SHAPES[shape]
    assert list(answered(FORMATS[fmt]("read_file", args, result))) == [Answered("read_file", want_args, want_text)]


@pytest.mark.parametrize("fmt", FORMATS)
def test_a_call_without_a_result_or_a_result_without_text_is_none(fmt):
    body = FORMATS[fmt]("read_file", {}, "x")
    unanswered = {k: v[:1] for k, v in body.items()}
    assert list(answered(unanswered)) == []
    assert list(answered(FORMATS[fmt]("read_file", {}, {"not": "text"}))) == []


@pytest.mark.parametrize("fmt", FORMATS)
def test_a_result_goes_with_its_own_call(fmt):
    a, b = FORMATS[fmt]("one", {}, "first", "id-1"), FORMATS[fmt]("two", {}, "second", "id-2")
    key = next(iter(a))
    # both calls first, then the results in the other order
    if fmt == "Chat":
        calls = [{"role": "assistant", "tool_calls": a[key][0]["tool_calls"] + b[key][0]["tool_calls"]}]
    elif fmt == "Messages":
        calls = [{"role": "assistant", "content": a[key][0]["content"] + b[key][0]["content"]}]
    else:
        calls = [a[key][0], b[key][0]]
    body = {key: calls + [b[key][1], a[key][1]]}
    assert [(c.name, c.text) for c in answered(body)] == [("two", "second"), ("one", "first")]


def test_junk_in_a_body_is_passed_over():
    assert list(answered({"messages": [None, "x", {"content": [None, 3]}, {"tool_calls": [None, {"function": 1}]}],
                          "input": [None, 2]})) == []
    assert list(answered({})) == []
