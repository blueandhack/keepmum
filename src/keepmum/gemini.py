"""Restore placeholders in Gemini replies (Gemini CLI): whole responses and streams.

Two APIs carry the same GenerateContentResponse:

- the Gemini API (an API key): `/v1beta/models/<model>:generateContent`, and
  `:streamGenerateContent?alt=sse`, one `data:` event per response chunk;
- Code Assist ("Sign in with Google"): `/v1internal:generateContent` and
  `:streamGenerateContent?alt=sse`, the same chunks wrapped as `{"response": {...}, "traceId": ...}`.

In a chunk, each candidate's `content.parts` holds text in pieces (a tail buffer per candidate holds
back anything that could still become a placeholder, as for Anthropic text deltas) and whole
function calls (restored per the tool policy). Thought parts are restored part by part, for the
user; signed model output, the vault keeps each as written and it goes back so (Vault.thought). A stream asked for without `alt=sse` is a JSON array of
chunks, restored whole.
"""

from __future__ import annotations

import json
from collections import Counter

from .restore import (
    DEFAULT_POLICY,
    StreamRestorer,
    _hold_from,
    next_run,
    note_said,
    restore_reply,
    restore_text,
    restore_thought,
    restore_tool,
)
from .vault import Vault


def _part(part, vault: Vault, policy: dict, counts: Counter):
    if not isinstance(part, dict):
        return part
    if part.get("thought") is True:  # restored for the user, kept as written (Vault.thought)
        return {**part, "text": restore_thought(part["text"], vault, counts)} if isinstance(part.get("text"), str) else part
    out = dict(part)
    if isinstance(out.get("text"), str):
        out["text"] = restore_reply(out["text"], vault, counts)
        note_said(vault, part["text"], out["text"])  # goes back as written (Vault.said)
    for key in ("functionCall", "function_call"):
        call = out.get(key)
        if isinstance(call, dict) and "args" in call:
            out[key] = {**call, "args": restore_tool(call.get("name", ""), call["args"], vault, policy, counts)}
            note_said(vault, call["args"], out[key]["args"])
    for key, field in (("executableCode", "code"), ("codeExecutionResult", "output")):
        if isinstance(out.get(key), dict) and isinstance(out[key].get(field), str):
            out[key] = {**out[key], field: restore_text(out[key][field], vault, counts)}
    return out


def _chunk(chunk, vault: Vault, policy: dict, counts: Counter):
    """One GenerateContentResponse, or Code Assist's wrapper around one."""
    if not isinstance(chunk, dict):
        return chunk
    if isinstance(chunk.get("response"), dict):
        return {**chunk, "response": _chunk(chunk["response"], vault, policy, counts)}
    candidates = chunk.get("candidates")
    if not isinstance(candidates, list):
        return chunk
    out = []
    for c in candidates:
        content = c.get("content") if isinstance(c, dict) else None
        if isinstance(content, dict) and isinstance(content.get("parts"), list):
            c = {**c, "content": {**content, "parts": [_part(p, vault, policy, counts) for p in content["parts"]]}}
        out.append(c)
    return {**chunk, "candidates": out}


def restore_gemini(body, vault: Vault, policy: dict = DEFAULT_POLICY, counts: Counter | None = None):
    """A whole reply: one response, Code Assist's wrapper, or a JSON array of stream chunks."""
    counts = counts if counts is not None else Counter()
    if isinstance(body, list):
        return [_chunk(c, vault, policy, counts) for c in body]
    return _chunk(body, vault, policy, counts)


class GeminiStreamRestorer(StreamRestorer):
    """Restores placeholders in a Gemini or Code Assist SSE stream, chunk by chunk."""

    def __init__(self, vault: Vault, policy: dict[str, str] = DEFAULT_POLICY, counts: Counter | None = None):
        super().__init__(vault, policy, counts)
        self._pending: dict[int, str] = {}  # candidate index -> held-back text
        self._runs: dict[int, str] = {}  # candidate index -> the run its text ends in
        self._said: dict[int, tuple[list[str], list[str]]] = {}  # candidate index -> its text as written, as shown
        self._wrapped = False  # Code Assist: chunks come as {"response": ...}

    def _event(self, raw: bytes) -> bytes:
        try:
            lines = [line[5:].lstrip(" ") for line in raw.decode("utf-8").splitlines() if line.startswith("data:")]
            if not lines:
                return raw
            data = json.loads("\n".join(lines))
        except (UnicodeDecodeError, ValueError):
            return raw  # not ours to interpret: placeholders stay, nothing leaks
        if not isinstance(data, dict):
            return raw
        self._wrapped = isinstance(data.get("response"), dict)
        chunk = data["response"] if self._wrapped else data
        candidates = chunk.get("candidates")
        if not isinstance(candidates, list):
            return raw
        out, kept_parts = [], False
        for i, c in enumerate(candidates):
            if not isinstance(c, dict):
                out.append(c)
                continue
            index = c.get("index", i)
            content = c.get("content")
            parts = content.get("parts") if isinstance(content, dict) else None
            new_parts = []
            for p in parts if isinstance(parts, list) else []:
                if isinstance(p, dict) and isinstance(p.get("text"), str) and p.get("thought") is not True:
                    text = self._pending.get(index, "") + p["text"]
                    cut = _hold_from(text)
                    self._pending[index] = text[cut:]
                    before = self._runs.get(index, "")
                    ready = restore_reply(text[:cut], self.vault, self.counts, before)
                    self._runs[index] = next_run(before, text[:cut])
                    written, shown = self._said.setdefault(index, ([], []))
                    written.append(text[:cut])
                    shown.append(ready)
                    if ready:
                        new_parts.append({**p, "text": ready})
                    elif "thoughtSignature" in p:
                        new_parts.append({**p, "text": ""})  # a signature is never dropped
                else:
                    new_parts.append(_part(p, self.vault, self.policy, self.counts))
            if c.get("finishReason") and self._pending.get(index):
                tail = self._pending.pop(index)
                new_parts.append({"text": restore_reply(tail, self.vault, self.counts, self._runs.pop(index, ""))})
                written, shown = self._said.setdefault(index, ([], []))
                written.append(tail)
                shown.append(new_parts[-1]["text"])
            if c.get("finishReason") and index in self._said:
                # The answer as one text, as Gemini CLI sends it back (Vault.said).
                written, shown = self._said.pop(index)
                note_said(self.vault, "".join(written), "".join(shown))
            kept_parts = kept_parts or bool(new_parts)
            if isinstance(content, dict) and isinstance(parts, list):
                c = {**c, "content": {**content, "parts": new_parts}}
            out.append(c)
        # Only held-back text, nothing else to say yet: wait for the next chunk.
        if not kept_parts and not any(isinstance(c, dict) and c.get("finishReason") for c in out) \
                and not chunk.get("usageMetadata") and not chunk.get("promptFeedback"):
            return b""
        new = {**chunk, "candidates": out}
        return self._emit(None, {**data, "response": new} if self._wrapped else new)

    def close(self) -> bytes:
        """Text still held when the stream ends, as a last chunk, then whatever was left unparsed."""
        rest = super().close()
        tail = b""
        for index, text in sorted(self._pending.items()):
            if text:
                chunk = {"candidates": [{"index": index, "content": {"role": "model",
                                                                     "parts": [{"text": restore_reply(text, self.vault, self.counts, self._runs.get(index, ""))}]}}]}
                tail += self._emit(None, {"response": chunk} if self._wrapped else chunk)
        self._pending.clear()
        return tail + rest
