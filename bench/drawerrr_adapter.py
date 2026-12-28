"""keepmum's masking as an adapter for Drawerrr's data leakage challenge (the `data_leakage` text outcome).

`redact(text)` runs the rules alone, with personal data and strict mode on: no model, no network, nothing read from or
written to your keepmum settings. It runs on Linux and macOS. How to run it, and what it leaves alone:
bench/README.md, "Drawerrr's data leakage challenge".
"""

import os

from keepmum.detect.pipeline import default_pipeline
from keepmum.redact import Redactor
from keepmum.vault import Vault


def redact(text: str) -> str:
    detector = default_pipeline(pii=True, rules_only=True, strict=True)
    return Redactor(detector, Vault(salt=os.urandom(32))).redact_text(text)
