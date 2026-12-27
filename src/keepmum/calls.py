"""The tool calls answered in a request body, each with its result: paired by id in each API's shape. Messages
puts a tool_use block in an assistant message and its tool_result in a later user message; Chat Completions an
assistant's tool_calls, then a message of role "tool"; Responses a function_call item, then its
function_call_output, or a custom_tool_call (Codex's code-mode `exec`, whose input is a script) and its
custom_tool_call_output; Gemini a functionCall part, then a functionResponse part, by id or else by name in
order, inside Code Assist's request when signed in with Google. Without the last two, taint saw no read of Codex's code mode over OpenAI nor of agy over Gemini (sub-03,
Dec 5)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import NamedTuple


class Answered(NamedTuple):
    name: str  # the tool called
    args: dict  # its arguments; {} when they are no JSON object
    text: str  # the result's text


def text_of(content) -> str | None:
    """A result's text: a string, or the text parts of a list of parts joined; else None."""
    if isinstance(content, list):
        content = "".join(p.get("text", "") for p in content if isinstance(p, dict) and isinstance(p.get("text"), str))
    return content if isinstance(content, str) else None


def _args(args) -> dict:
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except (ValueError, RecursionError):
            return {}
    return args if isinstance(args, dict) else {}


# Code Assist, signed in with Google (agy, Gemini CLI): the Gemini request inside its own.
WRAPPED = ("request", "generateContentRequest", "generate_content_request")


def unwrapped(body: dict) -> dict:
    """The request inside Code Assist's (WRAPPED), else body."""
    return next((v for k in WRAPPED if isinstance(v := body.get(k), dict)), body)


def answered(body: dict) -> Iterator[Answered]:
    """Each tool call in body that has a result, in the order the results come."""
    body = unwrapped(body)
    calls: dict = {}  # call id -> (name, args) of each call not answered yet
    for m in body.get("messages") or []:
        if not isinstance(m, dict):
            continue
        for block in m.get("content") if isinstance(m.get("content"), list) else []:  # Messages
            if not isinstance(block, dict):
                continue
            if block.get("type") == "tool_use" and isinstance(block.get("name"), str):
                calls[block.get("id")] = (block["name"], _args(block.get("input")))
            elif block.get("type") == "tool_result" and block.get("tool_use_id") in calls:
                if (text := text_of(block.get("content"))) is not None:
                    yield Answered(*calls.pop(block["tool_use_id"]), text)
        for call in m.get("tool_calls") if isinstance(m.get("tool_calls"), list) else []:  # Chat Completions
            fn = call.get("function") if isinstance(call, dict) else None
            if isinstance(fn, dict) and isinstance(fn.get("name"), str):
                calls[call.get("id")] = (fn["name"], _args(fn.get("arguments")))
        if m.get("role") == "tool" and m.get("tool_call_id") in calls and (text := text_of(m.get("content"))) is not None:
            yield Answered(*calls.pop(m["tool_call_id"]), text)
    for item in body.get("input") if isinstance(body.get("input"), list) else []:  # Responses
        if not isinstance(item, dict):
            continue
        if item.get("type") == "function_call" and isinstance(item.get("name"), str):
            calls[item.get("call_id")] = (item["name"], _args(item.get("arguments")))
        elif item.get("type") == "custom_tool_call" and isinstance(item.get("name"), str):
            calls[item.get("call_id")] = (item["name"], {"input": item["input"]} if isinstance(item.get("input"), str) else {})
        elif item.get("type") in ("function_call_output", "custom_tool_call_output") and item.get("call_id") in calls:
            if (text := text_of(item.get("output"))) is not None:
                yield Answered(*calls.pop(item["call_id"]), text)
    yield from _gemini(body.get("contents"))


def _gemini(contents) -> Iterator[Answered]:
    """Gemini's: a functionCall part, then a functionResponse part, paired by id, else the oldest call of its
    name. A response's text is the text in it: its strings, joined by line breaks (agy's `{"output": …}`)."""
    pending: list[tuple[str, dict, object]] = []  # (name, args, id) of each call not answered yet, oldest first
    for c in contents if isinstance(contents, list) else []:
        for part in (c.get("parts") or []) if isinstance(c, dict) else []:
            if not isinstance(part, dict):
                continue
            call = part.get("functionCall") or part.get("function_call")
            if isinstance(call, dict) and isinstance(call.get("name"), str):
                pending.append((call["name"], _args(call.get("args")), call.get("id")))
                continue
            resp = part.get("functionResponse") or part.get("function_response")
            if not isinstance(resp, dict):
                continue
            at = next((i for i, p in enumerate(pending) if resp.get("id") is not None and p[2] == resp.get("id")), None)
            if at is None:
                at = next((i for i, p in enumerate(pending) if p[0] == resp.get("name")), None)
            if at is None:
                continue
            name, args, _ = pending.pop(at)
            yield Answered(name, args, "\n".join(_strings(resp.get("response"))))


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []
