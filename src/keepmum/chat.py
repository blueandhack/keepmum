"""Restore placeholders in OpenAI Chat Completions replies (agy's openai gateway mode, DeepSeek, any
server that speaks /v1/chat/completions): whole replies and streams.

A whole reply is a `chat.completion`: each choice's `message` holds text (`content`), the model's
reasoning (`reasoning_content`, DeepSeek's), and tool calls whose `arguments` are a JSON document in a
string. Text is restored; reasoning too, for the user, and the vault keeps it as written (Vault.thought);
arguments per the tool policy.

A stream is `data:` events of `chat.completion.chunk`, then `data: [DONE]`. Per choice:

- delta.content and delta.reasoning_content come in pieces: a tail buffer holds back anything that could
  still become a placeholder, as for Anthropic text deltas.
- delta.tool_calls come in fragments by index (the id and name first, then the arguments in pieces):
  held until the choice's finish_reason (or the stream's end), then each call goes as one fragment,
  its arguments restored whole, so values are JSON-escaped.
- Everything else (role, usage, [DONE], errors) passes through.
"""

from __future__ import annotations

import json
from collections import Counter

from .restore import (DEFAULT_POLICY, StreamRestorer, _hold_from, next_run, note_said, note_said_json, restore_reply,
                      restore_thought, restore_tool)
from .vault import Vault

REASONING = ("reasoning_content", "reasoning")


def reasoning_filled(payload: bytes, error: bytes | None = None) -> bytes | None:
    """The request again, an empty reasoning_content beside each tool call the agent sent without one, when
    the provider refused it for that (`error`; None: fill it without asking); None when nothing changes.
    DeepSeek's thinking mode refuses a tool loop without its reasoning, and keepmum puts back what it kept
    (Requests._chat_message); after a restart it has none, and DeepSeek takes an empty one (restart-01 on
    agy over DeepSeek, Dec 4: the refused request, sent again so, was answered)."""
    if error is not None and b"reasoning_content" not in error:
        return None
    try:
        body = json.loads(payload)
    except ValueError:
        return None
    messages = body.get("messages") if isinstance(body, dict) else None
    if not isinstance(messages, list):
        return None
    missing = [i for i, m in enumerate(messages) if isinstance(m, dict) and m.get("role") == "assistant"
               and m.get("tool_calls") and not any(k in m for k in REASONING)]
    if not missing:
        return None
    filled = [{**m, "reasoning_content": ""} if i in missing else m for i, m in enumerate(messages)]
    return json.dumps({**body, "messages": filled}, ensure_ascii=False).encode("utf-8", "replace")


def _call(call, vault: Vault, policy: dict, counts: Counter):
    fn = call.get("function") if isinstance(call, dict) else None
    if not isinstance(fn, dict) or not isinstance(fn.get("arguments"), str):
        return call
    args = restore_tool(fn.get("name") or "", fn["arguments"], vault, policy, counts, parse=True)
    note_said_json(vault, fn["arguments"], args)
    return {**call, "function": {**fn, "arguments": args}}


def _message(m, vault: Vault, policy: dict, counts: Counter):
    if not isinstance(m, dict):
        return m
    out = dict(m)
    if isinstance(m.get("content"), str):
        out["content"] = restore_reply(m["content"], vault, counts)
        note_said(vault, m["content"], out["content"])
    for key in REASONING:
        if isinstance(m.get(key), str):
            out[key] = restore_thought(m[key], vault, counts)
    if isinstance(m.get("tool_calls"), list):
        out["tool_calls"] = [_call(c, vault, policy, counts) for c in m["tool_calls"]]
        for key in REASONING:
            if isinstance(m.get(key), str):
                vault.note_reasoning([c.get("id") for c in m["tool_calls"] if isinstance(c, dict)], key, m[key])
    if isinstance(m.get("function_call"), dict):
        out["function_call"] = _call({"function": m["function_call"]}, vault, policy, counts)["function"]
    return out


def restore_chat(body, vault: Vault, policy: dict = DEFAULT_POLICY, counts: Counter | None = None):
    """A whole chat.completion with placeholders restored."""
    counts = counts if counts is not None else Counter()
    if not isinstance(body, dict) or not isinstance(body.get("choices"), list):
        return body
    choices = [{**c, "message": _message(c["message"], vault, policy, counts)} if isinstance(c, dict) and "message" in c else c
               for c in body["choices"]]
    return {**body, "choices": choices}


class _Text:
    """One choice's text (or reasoning) in pieces: what is held back, the run it ends in, and what was
    written and shown so far."""

    def __init__(self):
        self.pending, self.run, self.written, self.shown = "", "", [], []

    def feed(self, piece: str, vault: Vault, counts: Counter) -> str:
        text = self.pending + piece
        cut = _hold_from(text)
        self.pending = text[cut:]
        ready = restore_reply(text[:cut], vault, counts, self.run)
        self.run = next_run(self.run, text[:cut])
        self.written.append(text[:cut])
        self.shown.append(ready)
        return ready

    def flush(self, vault: Vault, counts: Counter) -> str:
        tail = restore_reply(self.pending, vault, counts, self.run) if self.pending else ""
        self.written.append(self.pending)
        self.shown.append(tail)
        self.run, self.pending = next_run(self.run, self.pending), ""
        return tail


class ChatStreamRestorer(StreamRestorer):
    """Restores placeholders in a Chat Completions SSE stream, chunk by chunk."""

    def __init__(self, vault: Vault, policy: dict[str, str] = DEFAULT_POLICY, counts: Counter | None = None):
        super().__init__(vault, policy, counts)
        self._texts: dict[tuple[int, str], _Text] = {}  # (choice, "content" or a reasoning key) -> its text
        self._calls: dict[int, dict[int, dict]] = {}  # choice -> tool call index -> the call so far
        self._last: dict | None = None  # the last chunk's frame (id, model, ...), for what close() sends

    def _event(self, raw: bytes) -> bytes:
        try:
            lines = [line[5:].lstrip(" ") for line in raw.decode("utf-8").splitlines() if line.startswith("data:")]
            if not lines:
                return raw
            if lines == ["[DONE]"]:
                return self._open() + raw  # a choice that never finished: what it holds goes first
            data = json.loads("\n".join(lines))
        except (UnicodeDecodeError, ValueError):
            return raw  # not ours to interpret: placeholders stay, nothing leaks
        if not isinstance(data, dict) or not isinstance(data.get("choices"), list):
            return raw
        self._last = {k: v for k, v in data.items() if k not in ("choices", "usage")}
        choices, said = [], False
        for i, c in enumerate(data["choices"]):
            if not isinstance(c, dict) or not isinstance(c.get("delta"), dict):
                choices.append(c)
                said = True
                continue
            index = c.get("index", i)
            delta = dict(c["delta"])
            for key in ("content", *REASONING):
                if isinstance(delta.get(key), str):
                    state = self._texts.setdefault((index, key), _Text())
                    delta[key] = state.feed(delta[key], self.vault, self.counts)
            for frag in delta.pop("tool_calls", None) or []:
                self._fragment(index, frag)
            if c.get("finish_reason"):
                self._finish(index, delta)
            if any(v not in ("", None) for k, v in delta.items()) or c.get("finish_reason") is not None or c.get("logprobs"):
                said = True
            choices.append({**c, "delta": delta})
        if not said and not data.get("usage"):
            return b""  # only held-back text: wait for the next chunk
        return self._emit(None, {**data, "choices": choices})

    def _fragment(self, index: int, frag) -> None:
        if not isinstance(frag, dict):
            return
        calls = self._calls.setdefault(index, {})
        at = frag.get("index", len(calls))
        call = calls.setdefault(at, {"index": at, "id": None, "type": "function", "name": "", "args": []})
        if isinstance(frag.get("id"), str) and frag["id"]:
            call["id"] = frag["id"]
        if isinstance(frag.get("type"), str):
            call["type"] = frag["type"]
        fn = frag.get("function") if isinstance(frag.get("function"), dict) else {}
        if isinstance(fn.get("name"), str) and fn["name"] and not call["name"]:
            call["name"] = fn["name"]
        if isinstance(fn.get("arguments"), str):
            call["args"].append(fn["arguments"])

    def _finish(self, index: int, delta: dict) -> None:
        """A choice ends: its held text, then its tool calls whole, go in this delta. Its reasoning, as
        written, is kept by its tool calls' ids (Vault.note_reasoning)."""
        reasoning = {}
        for key in ("content", *REASONING):
            state = self._texts.pop((index, key), None)
            if state is None:
                continue
            tail = state.flush(self.vault, self.counts)
            if tail:
                delta[key] = (delta.get(key) or "") + tail
            if key == "content":
                note_said(self.vault, "".join(state.written), "".join(state.shown))
            else:
                self.vault.note_thought("".join(state.shown), "".join(state.written))
                reasoning[key] = "".join(state.written)
        calls = self._calls.pop(index, {})
        if calls:
            delta["tool_calls"] = [self._whole(call) for _, call in sorted(calls.items())]
            for key, written in reasoning.items():
                self.vault.note_reasoning([c["id"] for c in calls.values()], key, written)

    def _whole(self, call: dict) -> dict:
        written = "".join(call["args"])
        args = self._restore_json(written, call["name"]) if written else written
        note_said_json(self.vault, written, args)
        out = {"index": call["index"], "type": call["type"], "function": {"name": call["name"], "arguments": args}}
        return {**({"id": call["id"]} if call["id"] else {}), **out}

    def _open(self) -> bytes:
        """Choices that have not finished: their held text and tool calls, as one chunk."""
        choices = []
        for index in sorted({i for i, _ in self._texts} | set(self._calls)):
            delta: dict = {}
            self._finish(index, delta)
            if delta:
                choices.append({"index": index, "delta": delta, "finish_reason": None})
        return self._emit(None, {**(self._last or {"object": "chat.completion.chunk"}), "choices": choices}) if choices else b""

    def close(self) -> bytes:
        """A stream cut before a choice finished: what it holds as a last chunk, then whatever was left unparsed."""
        rest = super().close()
        return self._open() + rest
