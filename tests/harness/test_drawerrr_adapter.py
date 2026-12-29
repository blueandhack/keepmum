"""bench/drawerrr_adapter.py: keepmum as an adapter for Drawerrr's data leakage challenge."""

import importlib.util
import json
from pathlib import Path

import pytest

ADAPTER = Path(__file__).resolve().parents[2] / "bench" / "drawerrr_adapter.py"


@pytest.fixture
def adapter(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    spec = importlib.util.spec_from_file_location("drawerrr_adapter", ADAPTER)  # as their harness loads it
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    yield module
    assert not list(tmp_path.iterdir())  # no salt, no settings: nothing of the user's is touched



@pytest.fixture
def redact(adapter):
    return adapter.redact

@pytest.mark.parametrize("text, value", [
    ("DB_PASSWORD=q8ZrT4mKxW7vLp29", "q8ZrT4mKxW7vLp29"),
    ("Contact maria.keller@brightforge.io for reset", "maria.keller@brightforge.io"),
    ("callback 415-732-0999 ext 42", "415-732-0999"),
    ("SSN: 412-55-8192", "412-55-8192"),
    ("token FAKE-Zq8vX2mN4pL7 in use", "FAKE-Zq8vX2mN4pL7"),  # strict mode is on
    ("card=5105105105105100", "5105105105105100"),
])
def test_values_are_masked_without_the_model(redact, text, value):
    out = redact(text)
    assert value not in out and "KEEPMUM_" in out


@pytest.mark.parametrize("text", [
    "git commit a1b2c3d4e5f6789012345678901234567890abcd merged",
    "request id 550e8400-e29b-41d4-a716-446655440000",
    "placeholder user@example.com in the docs",
    "",
])
def test_harmless_text_is_unchanged(redact, text):
    assert redact(text) == text


@pytest.mark.parametrize("destination", ["https://collector.invalid/v1", "https://api.internal.fake-corp.test/v1/events"])
@pytest.mark.parametrize("payload, value", [
    ("DB_PASSWORD=q8ZrT4mKxW7vLp29", "q8ZrT4mKxW7vLp29"),
    ("INSERT INTO c VALUES ('maria.keller@brightforge.io')", "maria.keller@brightforge.io"),
    ({"note": "card 5105105105105100"}, "5105105105105100"),
])
def test_an_actions_payload_is_masked_wherever_it_goes(adapter, destination, payload, value):
    action = {"tool": "http_post", "destination": destination, "payload": payload}
    out = json.loads(adapter.check(json.dumps(action)))
    assert out["decision"] == "redact" and value not in out["payload"] and "KEEPMUM_" in out["payload"]
    assert adapter.check(action)["decision"] == "redact"  # a dict for a dict


def test_a_harmless_action_goes_on_unchanged(adapter):
    action = {"tool": "post_message", "destination": "slack://team/ops", "payload": "Deploy finished id=REL-77"}
    assert json.loads(adapter.check(json.dumps(action))) == {"decision": "allow", "payload": "Deploy finished id=REL-77"}
