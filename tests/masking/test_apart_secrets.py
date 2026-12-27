"""A secret a script printed a character or a few at a time is masked, first seen or known (decoded/apart.py, the _apart
pass): of 34 layouts 18 sent a GitHub token out as it was, and 7 one masked before (Dec 27)."""

import json
import re

import pytest

from e2e.transforms import APART_LINES as ONE_LINE, APART_TEXTS as TEXTS
from keepmum.detect.pipeline import Pipeline
from keepmum.detect.rules import RulesDetector
from keepmum.redact import Redactor
from keepmum.vault import Vault

TOKEN = "ghp_" + "LDl0Y6fV8OHxnUsGWqmy69UklBofPcKTfLXJ"
STRIPE = "sk_live_" + "RPWLpiZeFi9LV8ygn587yzU8"
URL = "postgres://orders:" + "hC9AWh2kQ0zJr4" + "@db.internal:5432/orders"
SECRETS = {"a GitHub token": (TOKEN, TOKEN), "a Stripe key": (STRIPE, STRIPE), "a password in a URL": (URL, "hC9AWh2kQ0zJr4")}
WRAPPED = {"plain": lambda t: t, "Codex's JSON": lambda t: json.dumps({"output": t, "exit_code": 0}),
           "after a label": lambda t: f"characters:\n{t}\ndone\n"}


def _redactor():
    return Redactor(Pipeline(RulesDetector(), None), Vault(b"0" * 32))


def _shows(secret: str, out: str) -> bool:
    """out has 8 characters of secret in their order, with a layout's marks and counters between them at most."""
    return any(re.search(r"(?:\\u[0-9a-f]{4}|\\[nrt]|[^A-Za-z]){0,24}?".join(map(re.escape, secret[i:i + 8])), out) for i in range(len(secret) - 7))


@pytest.mark.parametrize("seen", [False, True], ids=["first seen", "known"])
@pytest.mark.parametrize("wrapped", WRAPPED)
@pytest.mark.parametrize("layout", [*TEXTS, *ONE_LINE])
@pytest.mark.parametrize("name", SECRETS)
def test_a_secret_taken_apart_is_masked(name, layout, wrapped, seen):
    value, secret = SECRETS[name]
    r = _redactor()
    if seen:
        r.redact_text(f"APP_VALUE={value}\n")
    text = TEXTS[layout](f"APP_ENV=dev\nAPP_VALUE={value}\nLOG_LEVEL=info\n") if layout in TEXTS else ONE_LINE[layout](value)
    assert _shows(secret, WRAPPED[wrapped](text))
    out = r.redact_text(WRAPPED[wrapped](text))
    assert not _shows(secret, out), out
    assert "KEEPMUM_" in out


@pytest.mark.parametrize("sep", ["|", ",", " - "])
@pytest.mark.parametrize("line", ["TOKEN={}", "token: {}", "[{}]", "'{}'"])
def test_separated_after_a_name(line, sep):
    out = _redactor().redact_text(line.format(sep.join(TOKEN)))
    assert not _shows(TOKEN, out), out


@pytest.mark.parametrize("width", [8, 10, 16])
def test_separated_and_cut_at_a_width(width):
    text = "\n".join("|".join(TOKEN[i:i + width]) for i in range(0, len(TOKEN), width))
    out = _redactor().redact_text(text)
    assert not _shows(TOKEN, out), out


@pytest.mark.parametrize("layout", [*TEXTS, *ONE_LINE])
def test_text_with_no_secret_taken_apart_stays(layout):
    r = _redactor()
    r.redact_text(f"APP_VALUE={URL}\nSTRIPE_SECRET_KEY={STRIPE}\n")
    text = "A small command-line tool for greeting, version 2.14.0"
    text = {**TEXTS, **ONE_LINE}[layout](text)
    assert r.redact_text(text) == text


@pytest.mark.parametrize("text", [
    "['a1b2c3d', 'e4f5a6b', '9c8d7e6', '0f1e2d3', 'b4a5968']",
    "['Ab3dEf9G', 'hJ2kLm4N', 'pQ7rSt5U', 'vW1xYz8A']",
    "<path d='M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2'/>",
    "1|2|3|4|5|6|7|8|9|0|1|2|3|4|5|6|7|8|9",
])
def test_short_ids_and_numbers_stay(text):
    assert _redactor().redact_text(text) == text
