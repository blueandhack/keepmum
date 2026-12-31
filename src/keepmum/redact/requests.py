"""Requests as a whole: the Messages, Gemini, Responses and Chat Completions APIs walked, each text masked in its place (Requests, a Redactor mixin)."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import re
from collections import OrderedDict

from ..tools import call_name, item_name, server_of
from .report import as_types

# Signed or binary blocks are resent exactly as the API produced them (thinking: Vault.thought).
PASS_THROUGH = frozenset({"thinking", "redacted_thinking", "image"})
PDF_FILE_MAX = 64 << 20  # a PDF larger is read by no agent as pictures
# An absolute path to a PDF, in a tool's text: `from /Users/a/vendor/acme onboarding.pdf (1.2KB)`.
_PDF_PATH = re.compile(r"(?i)(?:^|(?<=[\s\"'`(\[=:]))(/[^\n\"'`<>|]*?\.pdf)(?![\w.])")


def _pdf_paths(text: str) -> list[str]:
    """Absolute paths to PDFs in text, the longest reading of each first (a name may hold spaces)."""
    out = []
    for m in _PDF_PATH.finditer(text):
        out.append(m.group(1))
        words = m.group(1).split(" ")
        out += [" ".join(words[i:]) for i in range(1, len(words)) if words[i].startswith("/")]
    return out


# For block types keepmum does not know, only these fields are scanned. Ids, names, signatures
# and every other protocol field stay as they are.
CONTENT_KEYS = ("text", "content", "input", "title", "context", "source", "output", "error")


# Appended to every request's system prompt, always the same text, so the prompt cache stays
# valid. Without it Claude sees KEEPMUM_SECRET_... and concludes the file holds a fake value.
# Where a secret is wanted is said before the exception for prose (prose.py), and prose is named by its files: told only
# to keep secrets out of "a .md or other document", gpt-6-luna took config/ci.yml for a document and told the user to add
# the token "yourself" (multi-01 on Codex: 3 of 3 live runs on Dec 30, and 3 of 5 on 0.1.0a22 as on 0.1.0a23).
PLACEHOLDER_HINT = (
    "Note from keepmum, a local privacy proxy on this machine: values of the form "
    "KEEPMUM_<TYPE>_<8 hex digits> (KEEPMUM_SECRET_xxxxxxxx, KEEPMUM_PERSON_xxxxxxxx, KEEPMUM_EMAIL_xxxxxxxx, "
    "and so on) are placeholders for real values that were redacted before this request left "
    "the user's computer. Treat each one as the real value: copy it exactly when a value is "
    "needed, and do not call it fake, masked or a placeholder. Real values are restored locally "
    "in your replies and tool calls: when the user asks for a value in a config file (.yml, .json, "
    ".toml, .env), code, a script or a command, write the placeholder there and the file gets the real "
    "value. The one exception is a secret (KEEPMUM_SECRET_...) in prose: a Markdown or similar text file "
    "(.md, .rst, README), a commit message, a pull request or issue. It stays a placeholder there, so "
    "leave secrets out of prose; if the user wants one there, tell them to add it themselves."
)


# Responses API items that are encrypted or signed, or carry no user content.
RESPONSES_PASS_THROUGH = frozenset({"reasoning", "compaction", "item_reference", "web_search_call", "image_generation_call"})


# Encrypted protocol fields inside an item keepmum otherwise scans: Codex 0.169's agent_message (a sub-agent's
# task, or its message back to its parent) carries its payload as an `encrypted_content` part. A blob that
# looks like a key was masked, and the provider could not decrypt it (400 invalid_encrypted_content, sub-02
# on Codex, Dec 4). Only the provider can read them: nothing in them is the user's to mask.
RESPONSES_OPAQUE_KEYS = frozenset({"encrypted_content", "encrypted_index"})


RESPONSES_HINT = {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": PLACEHOLDER_HINT}]}


# Images and files in a tool's output (Codex's view_image, an MCP screenshot) pass through, as they
# do in a message: a rule can match a stretch of base64, and a placeholder in it breaks the data URL.
RESPONSES_BINARY_PARTS = frozenset({"input_image", "input_file"})


def _caller(item: dict) -> str:
    """The tool a Responses call's output comes from (script_caller). A custom tool call (Codex's
    exec) holds its script in `input`; a function call (opencode's execute) in `arguments`, a JSON
    document in a string."""
    value = item.get("input")
    if value is None and isinstance(item.get("arguments"), str):
        try:
            value = json.loads(item["arguments"])
        except (ValueError, RecursionError):
            value = None
    return script_caller(item_name(item), value)


def script_caller(name: str, value) -> str:
    """The tool a call's output is credited to. A code-mode script (Codex's exec, opencode's
    execute) that calls only one MCP server's tools, or reads only its resources, returns that
    server's results, so its output is that server's: a value it found can go back to it
    (codemode.py). A tool that names its server in its arguments is that server's (tools.call_name)."""
    from ..codemode import CODE_TOOLS, parse, script_of

    code = script_of(value) if name in CODE_TOOLS else None
    if code is None:
        return call_name(name, value)
    script = parse(code)
    servers = {server_of(n) for n in script.named(code)}
    server = next(iter(servers)) if len(servers) == 1 else ""
    if script.dynamic or not server.startswith("mcp__") or server == "mcp__?":
        return name
    return f"{server}__exec"


def _gemini_results(contents) -> dict[int, str]:
    """id() of each functionResponse part in contents -> the tool its call names (tools.call_name)."""
    by_id: dict[str, str] = {}
    pending: list[tuple[str, str]] = []  # (the name as called, the name decided), oldest first
    out: dict[int, str] = {}
    for c in contents if isinstance(contents, list) else []:
        for part in (c.get("parts") or []) if isinstance(c, dict) else []:
            if not isinstance(part, dict):
                continue
            call = part.get("functionCall") or part.get("function_call")
            if isinstance(call, dict) and isinstance(call.get("name"), str):
                decided = call_name(call["name"], call.get("args"))
                if isinstance(call.get("id"), str):
                    by_id[call["id"]] = decided
                pending.append((call["name"], decided))
            resp = part.get("functionResponse") or part.get("function_response")
            if isinstance(resp, dict):
                name = resp.get("name")
                match = next((i for i, (n, _) in enumerate(pending) if n == name), None)
                if isinstance(resp.get("id"), str) and resp["id"] in by_id:
                    out[id(part)] = by_id[resp["id"]]
                    match = next((i for i, (_, d) in enumerate(pending) if d == by_id[resp["id"]]), match)
                elif match is not None:
                    out[id(part)] = pending[match][1]
                if match is not None:
                    pending.pop(match)
    return out


# Chat Completions parts that carry pictures and sound: as they are (a placeholder in base64 breaks it).
CHAT_BINARY_PARTS = frozenset({"image_url", "input_audio"})


def _chat_calls(messages: list) -> dict[str, str]:
    """A Chat Completions tool call's id -> the tool its result is credited to (script_caller)."""
    out = {}
    for m in messages:
        for c in (m.get("tool_calls") or []) if isinstance(m, dict) and isinstance(m.get("tool_calls"), list) else []:
            fn = c.get("function") if isinstance(c, dict) else None
            if not (isinstance(fn, dict) and isinstance(c.get("id"), str) and isinstance(fn.get("name"), str)):
                continue
            try:
                args = json.loads(fn["arguments"]) if isinstance(fn.get("arguments"), str) else fn.get("arguments")
            except (ValueError, RecursionError):
                args = None
            out[c["id"]] = script_caller(fn["name"], args)
    return out


def _chat_with_hint(messages: list) -> list:
    """The placeholder hint as the last part of the first system (or developer) message, or as a system
    message of its own before the conversation: the same text every turn, so the prompt cache holds."""
    first = messages[0] if messages else None
    if isinstance(first, dict) and first.get("role") in ("system", "developer"):
        content = first.get("content")
        if isinstance(content, str):
            return [{**first, "content": f"{content}\n\n{PLACEHOLDER_HINT}" if content else PLACEHOLDER_HINT}, *messages[1:]]
        if isinstance(content, list):
            return [{**first, "content": [*content, {"type": "text", "text": PLACEHOLDER_HINT}]}, *messages[1:]]
    return [{"role": "system", "content": PLACEHOLDER_HINT}, *messages]


class Requests:
    @contextlib.contextmanager
    def _as(self, role):
        before, self._role = self._role, role if isinstance(role, str) else None
        try:
            yield
        finally:
            self._role = before

    def _in_message(self, m: dict, fn):
        with self._as(m.get("role")):
            return fn()

    @contextlib.contextmanager
    def _result_of(self, tool: str | None, read: bool = True):
        """Mask a tool result, noting the tool's server on every value in it. `read`: the text is
        what the tool returned, which the guard checks (not a call's own input)."""
        before = self._origin, self._tool, self._in_result
        self._origin, self._tool, self._in_result = server_of(tool) if tool else None, tool, read
        try:
            yield
        finally:
            self._origin, self._tool, self._in_result = before

    # What one walk of a request adds to: copied before a walk, put back before walking it again.
    _PER_REQUEST = ("counts", "fresh", "findings", "tool_results", "user_texts", "typed_in", "aside", "shown", "authored", "wrote",
                    "outside")

    WALKS = 3  # at most: a walk learns from what the one before it masked (decoded blocks, pieces)

    def _state(self) -> dict:
        return {k: copy.copy(getattr(self, k)) for k in self._PER_REQUEST}

    def _whole(self, walk, body=None):
        """`walk` (a request's walk) masked as a whole: a value found anywhere in the request is
        masked everywhere in it, the messages before the one it was found in too. The walk masks text
        in order and learns values as it goes, so an earlier message went out with a secret found
        further down in the clear, and the next request (the same messages again) masked it: the
        provider got it once, and its prompt cache missed from that message on (a resumed session's
        first request, Nov 22: 18 of 435 messages changed between two identical requests). Walked
        again while the vault learns: the text is cached, so a walk again takes milliseconds. What
        the request brought that was new (findings, the checks' texts and whether each is new) is
        the first walk's, which met each text first; what was masked (counts, the Logs page's text)
        the last's, which is what goes."""
        if body is not None:
            self._note_checksums(body)
            self._note_sent(body)
        mark, before = self.vault.mark(), self._state()
        out = walk()
        if self.vault.mark() == mark:
            return out
        first = self._state()
        for _ in range(self.WALKS - 1):
            if self.vault.mark() == mark:
                break
            mark = self.vault.mark()
            for k, v in before.items():
                setattr(self, k, copy.copy(v))
            out = walk()
        for k in ("fresh", "findings", "tool_results", "user_texts", "typed_in", "aside", "authored", "outside"):
            setattr(self, k, first[k])
        return out

    def redact_request(self, body: dict) -> dict:
        """A copy of a /v1/messages (or count_tokens) body with system and messages masked.

        `tools`, `metadata` and every other top-level field pass through unchanged.
        """
        return self._whole(lambda: self._redact_request(body), body)

    def _redact_request(self, body: dict) -> dict:
        out = dict(body)
        self._calls = {b["id"]: script_caller(b["name"], b.get("input")) for m in out.get("messages") or [] if isinstance(m, dict)
                       for b in (m.get("content") if isinstance(m.get("content"), list) else [])
                       if isinstance(b, dict) and b.get("type") == "tool_use"
                       and isinstance(b.get("id"), str) and isinstance(b.get("name"), str)}
        if "system" in out:
            out["system"] = self._content(out["system"])
        out["system"] = self._with_hint(out.get("system"))
        if isinstance(out.get("messages"), list):
            out["messages"] = [
                {**m, "content": self._in_message(m, lambda m=m: self._content(m.get("content")))} if isinstance(m, dict) else m
                for m in out["messages"]
            ]
        return out

    def redact_gemini_request(self, body: dict, hint: bool = False) -> dict:
        """A copy of a Gemini request with every content masked: `contents`, `systemInstruction`,
        an embedding's `content`, and the same inside the wrappers Gemini uses (`request` for Code
        Assist, `generateContentRequest` for countTokens, `requests` for batch embeddings).
        With `hint` (generateContent and streamGenerateContent only: countTokens and embeddings
        take no system instruction), the placeholder hint goes last in the system instruction."""
        return self._whole(lambda: self._redact_gemini_request(body, hint), body)

    def _redact_gemini_request(self, body: dict, hint: bool = False) -> dict:
        out = dict(body)
        # Each tool result, credited to the call it answers, as the call names its tool (Antigravity's
        # call_mcp_tool names an MCP server: tools.call_name). By id when the parts carry one;
        # otherwise in order, as the Gemini API pairs them: the earliest call of that name not yet
        # answered (agy's gateway mode sends no ids).
        self._gemini_results = _gemini_results(body.get("contents"))
        for key in ("request", "generateContentRequest", "generate_content_request"):
            if isinstance(out.get(key), dict):
                out[key] = self._redact_gemini_request(out[key], hint)
                hint = False  # the wrapped request carries it
        if isinstance(out.get("requests"), list):
            out["requests"] = [self._redact_gemini_request(r) if isinstance(r, dict) else r for r in out["requests"]]
        if isinstance(out.get("contents"), list):
            out["contents"] = [self._in_message(c, lambda c=c: self._gemini_content(c)) if isinstance(c, dict)
                               else self._gemini_content(c) for c in out["contents"]]
        elif isinstance(out.get("contents"), dict):
            out["contents"] = self._gemini_content(out["contents"])
        if isinstance(out.get("content"), dict):
            out["content"] = self._gemini_content(out["content"])
        key = "system_instruction" if "system_instruction" in out else "systemInstruction"
        if out.get(key) is not None:
            out[key] = self._gemini_content(out[key]) if isinstance(out[key], dict) else self._values(out[key])
        # `key` names the system instruction as this body spells it (REST takes either).
        if hint and "contents" in out:
            note = {"text": PLACEHOLDER_HINT}
            system = out.get(key)
            if isinstance(system, dict) and isinstance(system.get("parts"), list):
                out[key] = {**system, "parts": [*system["parts"], note]}
            elif isinstance(system, str):
                out[key] = {"parts": [{"text": system}, note]}
            elif system is None:
                out[key] = {"parts": [note]}
        return out

    def _gemini_content(self, content):
        if not isinstance(content, dict):
            return self._values(content) if isinstance(content, str) else content
        parts = content.get("parts")
        if isinstance(parts, list):
            return {**content, "parts": [self._gemini_part(p) for p in parts]}
        return content

    def _gemini_part(self, part):
        if isinstance(part, str):
            return self.redact_text(part)
        if not isinstance(part, dict):
            return part
        # A thought is model output, signed like a thinking block: it goes back as the model wrote it.
        if part.get("thought") is True:
            return {**part, "text": self.vault.thought(part["text"])} if isinstance(part.get("text"), str) else part
        out = dict(part)
        if isinstance(out.get("text"), str):
            out["text"] = self.redact_text(out["text"])
        for key in ("functionCall", "function_call"):
            if isinstance(out.get(key), dict):
                call = out[key]
                out[key] = {**call, "args": self._values(call["args"])} if "args" in call else call
        for key in ("functionResponse", "function_response"):
            if isinstance(out.get(key), dict):
                resp = out[key]
                tool = getattr(self, "_gemini_results", {}).get(id(part)) \
                    or (resp.get("name") if isinstance(resp.get("name"), str) else None)
                with self._result_of(tool):
                    new = {**resp, **({"response": self._values(resp["response"])} if "response" in resp else {})}
                    # A result's own parts are parts: their text masked, an image (inline_data, the
                    # Antigravity CLI's read_file of a picture) or a file as it is. A placeholder in
                    # an image's base64 made Google refuse the request (wf-01, Nov 18).
                    if isinstance(resp.get("parts"), list):
                        # A result's own parts take files only: a PDF that goes as its text puts that
                        # text in the result's response (Code Assist refused a text part there: doc-02).
                        parts, texts = [], []
                        for p in resp["parts"]:
                            q = self._gemini_part(p)
                            was_file = isinstance(p, dict) and any(isinstance(p.get(k), dict) for k in ("inline_data", "inlineData"))
                            (texts if was_file and isinstance(q, dict) and set(q) == {"text"} else parts).append(q)
                        new["parts"] = parts
                        if texts:
                            response = new.get("response") if isinstance(new.get("response"), dict) else {}
                            new["response"] = {**response, "file_text": "\n\n".join(t["text"] for t in texts)}
                    elif "parts" in resp:
                        new["parts"] = self._values(resp["parts"])
                    out[key] = new
        for key, field in (("executableCode", "code"), ("executable_code", "code"),
                           ("codeExecutionResult", "output"), ("code_execution_result", "output")):
            if isinstance(out.get(key), dict) and isinstance(out[key].get(field), str):
                out[key] = {**out[key], field: self.redact_text(out[key][field])}
        # inlineData and fileData carry files and images: they pass through, but a PDF that holds a
        # value keepmum masks goes as its masked text.
        for key in ("inline_data", "inlineData"):
            blob = out.get(key)
            if isinstance(blob, dict) and (blob.get("mime_type") or blob.get("mimeType")) == "application/pdf":
                if (text := self.pdf_in_place(blob.get("data"))) is not None:
                    return {"text": text}
        return out

    def redact_responses_request(self, body: dict) -> dict:
        """A copy of a /responses body with `instructions` and every `input` item masked.

        Reasoning items are encrypted and signed: they pass through, like thinking blocks. The
        placeholder hint goes first in `input` as a developer message, stable across turns.
        """
        return self._whole(lambda: self._redact_responses_request(body), body)

    def _redact_responses_request(self, body: dict) -> dict:
        out = dict(body)
        if isinstance(out.get("instructions"), str):
            out["instructions"] = self.redact_text(out["instructions"])
        items = out.get("input")
        if isinstance(items, str):
            items = [{"type": "message", "role": "user", "content": items}]
        if isinstance(items, list):
            self._calls = {i["call_id"]: _caller(i) for i in items if isinstance(i, dict)
                           and i.get("type") in ("function_call", "custom_tool_call")
                           and isinstance(i.get("call_id"), str) and isinstance(i.get("name"), str)}
            out["input"] = [RESPONSES_HINT, *(self._responses_item(i) for i in items)]
        return out

    def redact_chat_request(self, body: dict) -> dict:
        """A copy of a Chat Completions body (/v1/chat/completions) with every message masked.

        Text and text parts are masked; images and audio pass; a PDF in a file part goes as its masked
        text (pdf_in_place). An assistant's tool calls are the model's: their arguments, a JSON document
        in a string, are masked value by value. A tool message is that call's result, credited to the
        tool its call names. Reasoning the provider streamed (DeepSeek's reasoning_content) goes back
        as written (Vault.thought). A predicted output (`prediction`) is the user's text: masked. The
        placeholder hint goes last in the first system message, or as one before the conversation.
        A tool call's reasoning the agent left out is put back (Vault.reasoning_for), and stream_options
        without a stream is left out. Tools and every other field pass."""
        return self._whole(lambda: self._redact_chat_request(body), body)

    def _redact_chat_request(self, body: dict) -> dict:
        out = dict(body)
        # agy's search_web (1.5.24) asks with stream_options and no stream, which DeepSeek and OpenAI refuse
        # (web-01 on agy over DeepSeek, Dec 4): without a stream the option means nothing.
        if "stream_options" in out and out.get("stream") is not True:
            del out["stream_options"]
        messages = out.get("messages")
        if isinstance(messages, list):
            self._calls = _chat_calls(messages)
            out["messages"] = _chat_with_hint([self._in_message(m, lambda m=m: self._chat_message(m)) if isinstance(m, dict) else m
                                               for m in messages])
        prediction = out.get("prediction")
        if isinstance(prediction, dict) and "content" in prediction:
            out["prediction"] = {**prediction, "content": self._chat_content(prediction["content"])}
        return out

    def _chat_message(self, m: dict) -> dict:
        out = dict(m)
        role = m.get("role")
        # A tool call's reasoning the agent left out goes back with it, as the provider wrote it: DeepSeek's
        # thinking mode refuses a tool loop without it (400, "The `reasoning_content` in the thinking mode must
        # be passed back"), and agy (1.5.24) never sends it (9 of 61 cases on agy over DeepSeek, Dec 4).
        if role == "assistant" and isinstance(m.get("tool_calls"), list) and not any(k in m for k in ("reasoning_content", "reasoning")):
            kept = next((r for c in m["tool_calls"] if isinstance(c, dict) and (r := self.vault.reasoning_for(c.get("id")))), None)
            if kept is not None:
                return {**self._chat_message_inner(m, role), kept[0]: kept[1]}
        return self._chat_message_inner(m, role)

    def _chat_message_inner(self, m: dict, role) -> dict:
        out = dict(m)
        for key in ("reasoning_content", "reasoning"):
            if isinstance(out.get(key), str):
                out[key] = self.vault.thought(out[key])
        if role in ("tool", "function"):
            tool = self._calls.get(m.get("tool_call_id")) if role == "tool" else None
            if tool is None and isinstance(m.get("name"), str):
                tool = script_caller(m["name"], None)
            with self._result_of(tool):
                if "content" in out:
                    out["content"] = self._chat_content(out["content"])
            return out
        if "content" in out:
            out["content"] = self._chat_content(out["content"])
        if isinstance(out.get("refusal"), str):
            out["refusal"] = self.redact_text(out["refusal"])
        if isinstance(out.get("tool_calls"), list):
            out["tool_calls"] = [self._chat_call(c) for c in out["tool_calls"]]
        if isinstance(out.get("function_call"), dict):
            out["function_call"] = self._chat_function(out["function_call"])
        return out

    def _chat_call(self, call):
        if not isinstance(call, dict) or not isinstance(call.get("function"), dict):
            return call
        return {**call, "function": self._chat_function(call["function"])}

    def _chat_function(self, fn: dict) -> dict:
        before, self._authoring = self._authoring, True
        try:
            return {**fn, "arguments": self._json_string(fn["arguments"])} if isinstance(fn.get("arguments"), str) else fn
        finally:
            self._authoring = before

    def _chat_content(self, content):
        if isinstance(content, str):
            return self.redact_text(content)
        if not isinstance(content, list):
            return content
        if any(isinstance(p, dict) and p.get("type") == "image_url" for p in content):
            texts = [p["text"] for p in content if isinstance(p, dict) and isinstance(p.get("text"), str)]
            if (text := self.pages_in_place(texts)) is not None:
                content = [p for p in content if not (isinstance(p, dict) and p.get("type") == "image_url")]
                content.append({"type": "text", "text": text})
        return [self._chat_part(p) for p in content]

    def _chat_part(self, part):
        if isinstance(part, str):
            return self.redact_text(part)
        if not isinstance(part, dict):
            return part
        kind = part.get("type")
        if kind in CHAT_BINARY_PARTS:
            return part
        if kind == "file" and isinstance(part.get("file"), dict):
            file = part["file"]
            data = file.get("file_data")
            if isinstance(data, str) and (data.startswith("data:application/pdf") or str(file.get("filename", "")).lower().endswith(".pdf")):
                if (text := self.pdf_in_place(data, file.get("filename"))) is not None:
                    return {"type": "text", "text": text}
            return part
        for key in ("text", "refusal"):
            if isinstance(part.get(key), str):
                return {**part, key: self.redact_text(part[key])}
        return {k: (self._values(v) if k in CONTENT_KEYS else v) for k, v in part.items()}

    def redact_search_request(self, body: dict) -> dict:
        """A copy of Codex's web search request (/alpha/search, Codex 0.169) masked: `input`, the
        conversation's last messages, as a /responses body's; `commands` (queries, pages to open,
        patterns to find) and `settings` (a location, allowed domains) value by value. Its id,
        model and limits pass."""
        return self._whole(lambda: self._redact_search_request(body), body)

    def _redact_search_request(self, body: dict) -> dict:
        out = dict(body)
        items = out.get("input")
        if isinstance(items, str):
            out["input"] = self.redact_text(items)
        elif isinstance(items, list):
            out["input"] = [self._responses_item(i) for i in items]
        for key in ("commands", "settings"):
            if key in out:
                out[key] = self._values(out[key])
        return out

    def _responses_item(self, item):
        if not isinstance(item, dict):
            return item
        kind = item.get("type", "message")
        if kind == "reasoning":
            # Its summary and text were shown with their values back; they go back as the model wrote
            # them (Vault.thought), beside the encrypted reasoning.
            return {**item, **{f: [{**c, "text": self.vault.thought(c["text"])}
                                   if isinstance(c, dict) and isinstance(c.get("text"), str) else c for c in item[f]]
                               for f in ("summary", "content") if isinstance(item.get(f), list)}}
        if kind in RESPONSES_PASS_THROUGH:
            return item
        if kind == "message":
            with self._as(item.get("role")):
                return self._responses_message(item)
        return self._responses_call(item, kind)

    def _responses_message(self, item):
        content = item.get("content")
        if isinstance(content, str):
            return {**item, "content": self.redact_text(content)}
        if isinstance(content, list):
            def _part(c):
                if not isinstance(c, dict):
                    return c
                if isinstance(c.get("text"), str):
                    return {**c, "text": self.redact_text(c["text"])}
                if isinstance(c.get("refusal"), str):
                    return {**c, "refusal": self.redact_text(c["refusal"])}
                return self._responses_file(c)

            return {**item, "content": [_part(c) for c in content]}
        return item

    def _responses_call(self, item, kind):
        before, self._authoring = self._authoring, kind in ("function_call", "custom_tool_call", "local_shell_call")
        try:
            return self._responses_call_inner(item, kind)
        finally:
            self._authoring = before

    def _responses_call_inner(self, item, kind):
        out = {**item, "arguments": self._json_string(item["arguments"])} if isinstance(item.get("arguments"), str) else dict(item)
        if kind in ("function_call_output", "custom_tool_call_output"):
            tool = self._calls.get(item.get("call_id"))
        elif kind == "mcp_call" and item.get("server_label"):
            tool = f"mcp__{item['server_label']}__{item.get('name') or ''}"
        else:
            tool = None
        for key in ("output", "input", "content", "text", "action", "error"):
            if key in out:
                with self._result_of(tool if key == "output" else None, read=key in ("output", "content", "text", "error")):
                    if isinstance(out[key], list):
                        parts = out[key]
                        if any(isinstance(p, dict) and p.get("type") == "input_image" for p in parts):
                            texts = [p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)]
                            if (text := self.pages_in_place(texts)) is not None:
                                parts = [p for p in parts if not (isinstance(p, dict) and p.get("type") == "input_image")]
                                parts.append({"type": "input_text", "text": text})
                        out[key] = [self._responses_file(p) if isinstance(p, dict) and p.get("type") in RESPONSES_BINARY_PARTS
                                    else self._item_values(p) for p in parts]
                    else:
                        out[key] = self._item_values(out[key])
        return out

    def _responses_file(self, part):
        """An input_file part: a PDF that holds a value keepmum masks goes as its masked text."""
        if isinstance(part, dict) and part.get("type") == "input_file" and isinstance(part.get("file_data"), str):
            data = part["file_data"]
            if data.startswith("data:application/pdf") or str(part.get("filename", "")).lower().endswith(".pdf"):
                if (text := self.pdf_in_place(data, part.get("filename"))) is not None:
                    return {"type": "input_text", "text": text}
        return part

    def _json_string(self, raw: str) -> str:
        """Tool-call arguments are a JSON document in a string: mask its values, keep its keys."""
        try:
            parsed = json.loads(raw)
        except (ValueError, RecursionError):
            return self.redact_text(raw)
        masked = self._values(parsed)
        return raw if masked == parsed else json.dumps(masked, ensure_ascii=False)

    @staticmethod
    def _with_hint(system):
        """The system prompt with the placeholder hint as a last, separate text block."""
        hint = {"type": "text", "text": PLACEHOLDER_HINT}
        if isinstance(system, list):
            return [*system, hint]
        if isinstance(system, str) and system:
            return [{"type": "text", "text": system}, hint]
        return [hint]

    def pdf_in_place(self, data: str, name: str | None = None) -> str | None:
        """The text to send in place of a PDF attached whole (base64 or a data: URL), or None: send
        the PDF as it is. Its text is read on this Mac (pdftext) and goes through keepmum like any
        other: when it holds a value keepmum masks, the model gets that text, masked, under a note,
        not the file. A key printed in a vendor's PDF reached the provider before (doc-02, Nov 18).
        A PDF with nothing to mask, or none that can be read, goes as it is, its text still checked."""
        from ..pdftext import from_base64, is_pdf, text_of

        if not isinstance(data, str) or len(data) < 64:
            return None
        key = hashlib.sha256(data.encode("ascii", "replace")).digest()
        cache = self.__dict__.setdefault("_pdfs", OrderedDict())
        if key in cache:
            cache.move_to_end(key)
            text = cache[key]
        else:
            raw = from_base64(data)
            text = text_of(raw) if raw and is_pdf(raw) else ""
            cache[key] = text
            if len(cache) > 32:
                cache.popitem(last=False)
        if not text:
            return None
        masked = self.redact_text(text)
        if masked == text:
            return None
        what = f"`{name}`" if name else "this PDF"
        return (f"[keepmum: {what} holds a value keepmum keeps on this Mac, so you get its text, with that "
                f"value masked, in place of the file. Layout and pictures are left out.]\n\n{masked}")

    def pdf_file_in_place(self, path: str) -> str | None:
        """pdf_in_place, of a PDF on this Mac by its path."""
        import base64
        import os

        try:
            if not os.path.isfile(path) or os.path.getsize(path) > PDF_FILE_MAX:
                return None
            with open(path, "rb") as f:
                raw = f.read()
        except OSError:
            return None
        return self.pdf_in_place(base64.b64encode(raw).decode("ascii"), os.path.basename(path))

    def pages_in_place(self, texts: list[str]) -> str | None:
        """The text to send in place of a tool result's pictures, when they are a PDF's pages on this Mac:
        Claude Code's Read renders a PDF's pages as JPEGs under `PDF pages extracted: 1 page(s) from
        /…/acme-onboarding.pdf (1.2KB)`, and the model read a key printed in it off the picture (doc-02 on
        Claude Code over DeepSeek, Dec 2). Any text beside the pictures that names a PDF here will do: when
        the PDF holds a value keepmum masks, the model gets its text, masked, in place of its pages, as it
        would the PDF attached whole. keepmum reads no other picture's text."""
        for text in texts:
            for path in _pdf_paths(text):
                if (masked := self.pdf_file_in_place(path)) is not None:
                    return masked
        return None

    def _content(self, content):
        if isinstance(content, str):
            return self.redact_text(content)
        if isinstance(content, list):
            if any(isinstance(b, dict) and b.get("type") == "image" for b in content):
                texts = [b["text"] for b in content if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)]
                if (text := self.pages_in_place(texts)) is not None:
                    content = [b for b in content if not (isinstance(b, dict) and b.get("type") == "image")]
                    return [*(self._block(b) for b in content), {"type": "text", "text": text}]
            return [self._block(b) for b in content]
        return content

    def _block(self, block):
        if not isinstance(block, dict):
            return self._content(block)
        kind = block.get("type")
        self._provider_run(block, kind)
        if kind == "thinking" and isinstance(block.get("thinking"), str):
            # Shown to the user with its values back; signed, it goes back as the provider wrote it.
            return {**block, "thinking": self.vault.thought(block["thinking"])}
        if kind in PASS_THROUGH:
            return block
        if kind == "text":
            return {**block, "text": self.redact_text(block.get("text", ""))}
        if kind == "tool_use":
            return {**block, "input": self._values(block.get("input"))}
        if kind == "tool_result":
            with self._result_of(self._calls.get(block.get("tool_use_id"))):
                return {**block, "content": self._content(block.get("content"))}
        if kind == "document":
            out = dict(block)
            for meta in ("title", "context"):
                if isinstance(out.get(meta), str):
                    out[meta] = self.redact_text(out[meta])
            source = out.get("source")
            if isinstance(source, dict) and source.get("type") == "text":
                out["source"] = {**source, "data": self.redact_text(source.get("data", ""))}
            elif isinstance(source, dict) and source.get("type") == "content":
                out["source"] = {**source, "content": self._content(source.get("content"))}
            if isinstance(source, dict) and source.get("type") == "base64" and source.get("media_type") == "application/pdf":
                if (text := self.pdf_in_place(source.get("data"), block.get("title"))) is not None:
                    return {"type": "text", "text": text}
            return out  # a PDF with nothing to mask, and other binary sources, pass through
        # Unknown block type: scan its content fields, leave protocol fields alone.
        return {k: (self._values(v) if k in CONTENT_KEYS else v) for k, v in block.items()}

    def _provider_run(self, block: dict, kind) -> None:
        """A result of a tool the provider ran (provided.py), resent with the conversation: for the
        injection check, as any tool's result, new the first time it is read."""
        from .. import provided

        if kind in ("server_tool_use", "mcp_tool_use") and isinstance(block.get("id"), str):
            self._server_calls[block["id"]] = provided.call_name(block)
            return
        if provided.is_result(kind):
            name = self._server_calls.get(block.get("tool_use_id")) or kind.removesuffix("_tool_result")
            text = provided.result_text(block)
        elif kind == "text" and block.get("citations"):
            name, text = "web_search", provided.cited_text(block)
        else:
            return
        if not text:
            return
        key = self._key(text)
        new = key not in self._provided_seen
        self._provided_seen[key] = None
        self._provided_seen.move_to_end(key)
        if len(self._provided_seen) > self._cache_size:
            self._provided_seen.popitem(last=False)
        self.tool_results.append((provided.source(name), text, new))
        if self.context:
            self.shown[text] = as_types(text)

    def _item_values(self, value):
        """_values for a Responses item's content: its encrypted fields stay as they are (RESPONSES_OPAQUE_KEYS)."""
        if isinstance(value, dict):
            return {k: v if k in RESPONSES_OPAQUE_KEYS else self._item_values(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._item_values(v) for v in value]
        return self._values(value)

    def _values(self, value):
        """Every string value in a JSON tree, recursively. Keys are never changed."""
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return {k: self._values(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._values(v) for v in value]
        return value
