"""What a live run cost: the tokens each provider reported in its replies, priced per model.

Read from the replies the tap recorded (the provider's own `usage`), so it is what was billed, not an
estimate: Anthropic's Messages API (input, cache reads and writes, output), OpenAI's Responses API
(input, of it cached, output) and the Gemini API (prompt, of it cached, candidates and thoughts). A model with no price here is counted in tokens and costed as unknown.
On a login (a ChatGPT or Claude subscription), the same figure is what the run would cost on an API
key: the subscription is billed differently.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

# US$ per million tokens: (input, cached input read, cache write, output). Anthropic: its published
# rates (cache writes 1.25x input, reads 0.1x). OpenAI: third-party price lists, Nov 2026; check
# https://openai.com/api/pricing before relying on them. Matched by prefix, longest first.
PRICES: dict[str, tuple[float, float, float, float]] = {
    "claude-opus-5-5": (4.00, 0.40, 5.00, 20.00),
    "claude-opus-5": (5.00, 0.50, 6.25, 25.00),
    "claude-sonnet-5-5": (2.00, 0.20, 2.50, 10.00),
    "claude-sonnet-5": (2.00, 0.20, 2.50, 10.00),
    "claude-haiku-5-5": (0.10, 0.01, 0.125, 0.50),
    "claude-haiku-4-5": (1.00, 0.10, 1.25, 5.00),
    # DeepSeek: its own page (https://api-docs.deepseek.com/quick_start/pricing, Nov 29, 2026), at peak; off
    # peak is half (OFF_PEAK). It bills no cache writes: input not read from its cache is a cache miss.
    "deepseek-flash": (0.30, 0.006, 0.30, 1.20),
    "deepseek-v4-pro": (1.32, 0.044, 1.32, 3.96),
    # Gemini API, Standard tier: https://aistudio.google.com/docs/pricing, Dec 3, 2026. Thinking is billed
    # as output. Its cache writes are not billed per token (storage per hour, which a run does not keep).
    # 3.8 and 3.6 Flash double on Jan 1, 2027; 3.1 Pro doubles input over 200k tokens of prompt (not modelled).
    "gemini-3.8-flash": (0.75, 0.075, 0.0, 3.75),
    "gemini-3.6-flash": (0.75, 0.075, 0.0, 3.75),
    "gemini-3.5-flash-lite": (0.30, 0.03, 0.0, 2.50),
    "gemini-3.1-flash-lite": (0.25, 0.025, 0.0, 1.50),
    "gemini-3-flash-preview": (0.50, 0.05, 0.0, 3.00),
    "gemini-3.1-pro-preview": (2.00, 0.20, 0.0, 12.00),
    "gemini-4-hydrogen": (1.50, 0.075, 0.0, 7.50),
    "gemini-4-neon": (3.00, 0.15, 0.0, 15.00),
    "gemini-4-carbon": (4.00, 0.20, 0.0, 20.00),
    "gemini-2.5-flash-lite": (0.10, 0.01, 0.0, 0.40),
    "gpt-5-nano": (0.05, 0.005, 0.0, 0.40),
    "gpt-5-mini": (0.25, 0.025, 0.0, 2.00),
    "gpt-6-luna": (0.10, 0.01, 0.0, 0.50),
    "gpt-6.1-terra": (1.00, 0.05, 0.0, 5.00),
    "gpt-6.1-sol": (2.00, 0.10, 0.0, 10.00),
    "gpt-6-astra": (10.00, 1.00, 0.0, 50.00),
}


# Providers that charge less off peak: model prefix -> the share of its price off peak. DeepSeek's peak hours
# are 01:00-04:00 and 06:00-10:00 UTC, Monday to Friday; the rest is off peak, US working hours included. Its
# page does not say whether a call's start or end decides: the time the request was sent is used. Chinese
# public holidays are off peak in full and are not known here, so a run on one is costed at most.
OFF_PEAK = {"deepseek-": 0.5}
PEAK_HOURS_UTC = ((1, 4), (6, 10))


def peak(at: float) -> bool:
    """Whether a Unix time is in DeepSeek's peak hours."""
    t = datetime.fromtimestamp(at, timezone.utc)
    return t.weekday() < 5 and any(a <= t.hour < b for a, b in PEAK_HOURS_UTC)


def price_of(model: str | None, at: float | None = None) -> tuple[float, float, float, float] | None:
    """A model's prices per million tokens; for a call at `at` (Unix time) off peak, its off-peak prices.
    Without a time, the peak price: at most what was billed."""
    if not model:
        return None
    for name in sorted(PRICES, key=len, reverse=True):
        if model == name or model.startswith(name + "-") or model.startswith(name + "@"):
            share = next((v for k, v in OFF_PEAK.items() if model.startswith(k)), 1.0)
            if share != 1.0 and at is not None and not peak(at):
                return tuple(x * share for x in PRICES[name])
            return PRICES[name]
    return None


@dataclass
class Usage:
    calls: int = 0
    input: int = 0  # not cached (Anthropic: input_tokens; OpenAI: input minus cached)
    cached: int = 0  # read from the provider's cache
    cache_write: int = 0  # Anthropic only
    output: int = 0
    cost: float = 0.0
    unpriced: set[str] = field(default_factory=set)  # models with no price: cost is a lower bound
    models: set[str] = field(default_factory=set)

    def add(self, model: str | None, inp: int, cached: int, write: int, out: int, at: float | None = None) -> None:
        self.calls += 1
        self.input, self.cached, self.cache_write, self.output = (
            self.input + inp, self.cached + cached, self.cache_write + write, self.output + out)
        if model:
            self.models.add(model)
        p = price_of(model, at)
        if p is None:
            self.unpriced.add(model or "?")
        else:
            self.cost += (inp * p[0] + cached * p[1] + write * p[2] + out * p[3]) / 1e6

    def merge(self, other: "Usage") -> None:
        for k in ("calls", "input", "cached", "cache_write", "output", "cost"):
            setattr(self, k, getattr(self, k) + getattr(other, k))
        self.unpriced |= other.unpriced
        self.models |= other.models

    def as_dict(self) -> dict:
        return {"calls": self.calls, "input": self.input, "cached": self.cached, "cache_write": self.cache_write,
                "output": self.output, "cost": round(self.cost, 6), "models": sorted(self.models),
                "unpriced": sorted(self.unpriced)}

    @classmethod
    def from_dict(cls, d: dict) -> "Usage":
        return cls(d["calls"], d["input"], d["cached"], d["cache_write"], d["output"], d["cost"],
                   set(d.get("unpriced", ())), set(d.get("models", ())))


def _events(reply: str) -> list[dict]:
    """The JSON documents in a reply: each `data:` line of a stream, or the whole body."""
    out = []
    for line in reply.splitlines():
        if line.startswith("data:"):
            try:
                out.append(json.loads(line[5:]))
            except ValueError:
                pass
    if not out:
        try:
            out.append(json.loads(reply))
        except ValueError:
            pass
    return [e for e in out if isinstance(e, dict)]


def _anthropic(events: list[dict]) -> tuple | None:
    usage, model = {}, None
    for e in events:
        if e.get("type") == "message_start":
            usage.update((e.get("message") or {}).get("usage") or {})
            model = (e.get("message") or {}).get("model") or model
        elif e.get("type") == "message_delta":
            usage.update({k: v for k, v in (e.get("usage") or {}).items() if v is not None})
        elif e.get("type") == "message":  # a whole reply
            usage.update(e.get("usage") or {})
            model = e.get("model") or model
    if not usage:
        return None
    return (model, usage.get("input_tokens") or 0, usage.get("cache_read_input_tokens") or 0,
            usage.get("cache_creation_input_tokens") or 0, usage.get("output_tokens") or 0)


def _responses(events: list[dict]) -> tuple | None:
    for e in events:
        r = e.get("response") if e.get("type") == "response.completed" else e if e.get("object") == "response" else None
        if r and r.get("usage"):
            u = r["usage"]
            cached = (u.get("input_tokens_details") or {}).get("cached_tokens") or 0
            return r.get("model"), (u.get("input_tokens") or 0) - cached, cached, 0, u.get("output_tokens") or 0
    return None


def _chat(events: list[dict]) -> tuple | None:
    """A Chat Completions reply, whole or streamed (the usage in its last chunk). DeepSeek counts the cached
    part of the prompt in prompt_cache_hit_tokens, OpenAI in prompt_tokens_details.cached_tokens."""
    model, u = None, None
    for e in events:
        model = e.get("model") or model
        u = e.get("usage") or u
    if not u:
        return None
    cached = u.get("prompt_cache_hit_tokens") or (u.get("prompt_tokens_details") or {}).get("cached_tokens") or 0
    return model, (u.get("prompt_tokens") or 0) - cached, cached, 0, u.get("completion_tokens") or 0


def _gemini(events: list[dict], path: str) -> tuple | None:
    """A Gemini reply: each chunk of a stream carries the usage so far; the last one is the call's.
    The model is the reply's modelVersion, else the one in the request's path."""
    u, model = None, None
    for e in events:
        for doc in (e, e.get("response") or {}):  # Code Assist wraps the reply in `response`
            if doc.get("usageMetadata"):
                u = doc["usageMetadata"]
            model = doc.get("modelVersion") or model
    if not u:
        return None
    if not model and "/models/" in path:
        model = path.split("/models/", 1)[1].split(":", 1)[0]
    cached = u.get("cachedContentTokenCount") or 0
    return (model, (u.get("promptTokenCount") or 0) - cached, cached, 0,
            (u.get("candidatesTokenCount") or 0) + (u.get("thoughtsTokenCount") or 0))


def of(exchanges) -> Usage:
    """The usage every model call in a run reported."""
    total = Usage()
    for ex in exchanges:
        if ex.method != "POST" or ex.status != 200:
            continue
        events = _events(ex.reply.decode("utf-8", "replace"))
        # DeepSeek answers in the format it was asked in: Messages, Responses for Codex, Chat Completions for agy.
        path = ex.path.split("?")[0]
        responses = ex.target in ("openai", "chatgpt") or ex.target == "deepseek" and path.endswith("/responses")
        hit = (_chat(events) if path.endswith("/chat/completions") else _responses(events) if responses
               else _anthropic(events) if ex.target in ("anthropic", "deepseek")
               else _gemini(events, ex.path) if ex.target == "gemini" else None)
        if hit:
            total.add(*hit, at=ex.meta.get("at"))
    return total


def dollars(u: Usage | dict) -> str:
    u = Usage.from_dict(u) if isinstance(u, dict) else u
    return f"${u.cost:.4f}" + ("+" if u.unpriced else "")
