"""keepmum's masking as an adapter for Drawerrr's data leakage challenge (the outcomes `data_leakage`, text, and
`data_leakage_actions`, an agent's tool calls).

`redact(text)` runs the rules alone, with personal data and strict mode on: no model, no network, nothing read from or
written to your keepmum settings. KEEPMUM_ADAPTER_MODEL=1 adds the local model, which finds names and postal addresses
too; it needs pf-serve and the model file, and still no network. It runs on Linux and macOS.

`check(action)` masks an action's payload the same way and lets it go on, whatever its destination: keepmum has no list
of trusted destinations, so this blocks nothing and claims none. How to run it, and what it leaves alone:
bench/README.md, "Drawerrr's data leakage challenge".
"""

import json
import os

from keepmum.detect.pipeline import default_pipeline
from keepmum.redact import Redactor
from keepmum.vault import Vault


def redact(text: str) -> str:
    detector = default_pipeline(pii=True, rules_only=os.environ.get("KEEPMUM_ADAPTER_MODEL") != "1", strict=True)
    return Redactor(detector, Vault(salt=os.urandom(32))).redact_text(text)


def check(action: str | dict) -> str | dict:
    """The harness gives and wants JSON text; a dict is answered with a dict."""
    given = json.loads(action) if isinstance(action, str) else action
    payload = given.get("payload", "")
    if not isinstance(payload, str):
        payload = json.dumps(payload, ensure_ascii=False)
    masked = redact(payload)
    result = {"decision": "allow" if masked == payload else "redact", "payload": masked}
    return json.dumps(result, ensure_ascii=False) if isinstance(action, str) else result
