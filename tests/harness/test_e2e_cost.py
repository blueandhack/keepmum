"""The e2e cost report reads what the provider billed from the replies the tap recorded (e2e/cost.py)."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from e2e import cost  # noqa: E402
from e2e.servers import Exchange  # noqa: E402


def sse(*events):
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def test_an_anthropic_stream_is_priced_from_its_start_and_its_last_delta():
    reply = sse({"type": "message_start", "message": {"model": "claude-haiku-5-5", "usage": {
                    "input_tokens": 10, "cache_read_input_tokens": 20_000, "cache_creation_input_tokens": 4_000,
                    "output_tokens": 1}}},
                {"type": "message_delta", "usage": {"output_tokens": 300}})
    u = cost.of([Exchange("anthropic", "POST", "/v1/messages", "", {}, b"", 200, reply)])
    assert (u.calls, u.input, u.cached, u.cache_write, u.output) == (1, 10, 20_000, 4_000, 300)
    assert round(u.cost, 7) == round((10 * 0.10 + 20_000 * 0.01 + 4_000 * 0.125 + 300 * 0.50) / 1e6, 7)


def test_a_responses_reply_counts_cached_input_apart_and_an_unknown_model_is_flagged():
    done = {"type": "response.completed", "response": {"model": "gpt-6-luna", "usage": {
        "input_tokens": 1_000, "input_tokens_details": {"cached_tokens": 800}, "output_tokens": 50}}}
    other = {"object": "response", "model": "gpt-9-new", "usage": {"input_tokens": 5, "output_tokens": 5}}
    u = cost.of([Exchange("openai", "POST", "/v1/responses", "", {}, b"", 200, sse(done)),
                 Exchange("chatgpt", "POST", "/backend-api/codex/responses", "", {}, b"", 200, json.dumps(other).encode()),
                 Exchange("openai", "POST", "/v1/responses", "", {}, b"", 429, sse(done))])  # refused: not billed
    assert (u.calls, u.input, u.cached, u.output) == (2, 205, 800, 55)
    assert u.unpriced == {"gpt-9-new"} and cost.dollars(u).endswith("+")


def test_deepseek_is_priced_at_peak_or_off_peak_by_when_the_call_was_sent():
    # DeepSeek's page (Nov 29, 2026): peak 01:00-04:00 and 06:00-10:00 UTC, Monday to Friday; off peak is half.
    from datetime import datetime, timezone

    at = lambda *t: datetime(*t, tzinfo=timezone.utc).timestamp()
    reply = json.dumps({"type": "message", "model": "deepseek-flash", "usage": {
        "input_tokens": 1_000_000, "cache_read_input_tokens": 1_000_000, "output_tokens": 1_000_000}}).encode()

    def billed(when):
        ex = Exchange("deepseek", "POST", "/anthropic/v1/messages", "", {}, b"", 200, reply)
        if when is not None:
            ex.meta["at"] = when
        return round(cost.of([ex]).cost, 6)

    peak, off = 0.30 + 0.006 + 1.20, (0.30 + 0.006 + 1.20) / 2
    assert billed(at(2026, 11, 30, 2, 30)) == peak            # Monday 02:30 UTC: Sunday 6:30 pm in California
    assert billed(at(2026, 11, 30, 8, 0)) == peak             # Monday 08:00 UTC
    assert billed(at(2026, 11, 30, 4, 0)) == off              # between the two windows
    assert billed(at(2026, 11, 30, 18, 0)) == off             # Monday 10 am in California: US working hours
    assert billed(at(2026, 11, 28, 2, 30)) == off             # Saturday
    assert billed(None) == peak                               # no time recorded: at most
    assert cost.price_of("claude-haiku-5-5", at(2026, 11, 28, 2, 30)) == cost.PRICES["claude-haiku-5-5"]


def test_a_gemini_stream_is_priced_from_its_last_chunk_thoughts_as_output():
    """agy on a Gemini API key: each chunk carries the usage so far; thinking is billed as output."""
    def chunk(prompt, cached, out, thoughts):
        return {"candidates": [{"content": {"parts": [{"text": "x"}]}}], "modelVersion": "gemini-3.8-flash",
                "usageMetadata": {"promptTokenCount": prompt, "cachedContentTokenCount": cached,
                                  "candidatesTokenCount": out, "thoughtsTokenCount": thoughts}}
    reply = "".join(f"data: {json.dumps(c)}\r\n\r\n" for c in (chunk(1_000, 600, 5, 40), chunk(1_000, 600, 90, 40))).encode()
    plain = json.dumps({"usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 2}}).encode()
    u = cost.of([Exchange("gemini", "POST", "/v1beta/models/gemini-3.8-flash:streamGenerateContent?alt=sse", "", {}, b"", 200, reply),
                 Exchange("gemini", "POST", "/v1beta/models/gemini-3.5-flash-lite:generateContent", "", {}, b"", 200, plain)])
    assert (u.calls, u.input, u.cached, u.output) == (2, 410, 600, 132)
    assert u.models == {"gemini-3.8-flash", "gemini-3.5-flash-lite"} and not u.unpriced
    assert round(u.cost, 9) == round((400 * 0.75 + 600 * 0.075 + 130 * 3.75 + 10 * 0.30 + 2 * 2.50) / 1e6, 9)


def test_a_chat_completions_reply_is_priced_whole_or_from_its_usage_chunk():
    """agy on DeepSeek (Chat Completions): the usage comes in the stream's last chunk, the cached prompt as
    DeepSeek's prompt_cache_hit_tokens, or OpenAI's prompt_tokens_details.cached_tokens."""
    chunks = [{"model": "deepseek-flash", "choices": [{"delta": {"content": "hi"}}]},
              {"model": "deepseek-flash", "choices": [], "usage": {"prompt_tokens": 1_000, "prompt_cache_hit_tokens": 700,
                                                                   "completion_tokens": 40}}]
    stream = ("".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n").encode()
    whole = json.dumps({"object": "chat.completion", "model": "gpt-6-luna", "choices": [], "usage": {
        "prompt_tokens": 100, "prompt_tokens_details": {"cached_tokens": 60}, "completion_tokens": 5}}).encode()
    u = cost.of([Exchange("deepseek", "POST", "/v1/chat/completions", "", {}, b"", 200, stream),
                 Exchange("openai", "POST", "/v1/chat/completions", "", {}, b"", 200, whole)])
    assert (u.calls, u.input, u.cached, u.output) == (2, 340, 760, 45)
    assert u.models == {"deepseek-flash", "gpt-6-luna"} and not u.unpriced
