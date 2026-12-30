"""Tests run in a HOME of their own, so they never write the developer's salt, history or
settings. pf-serve and the model are still found where this Mac keeps them, read only."""

import os
import tempfile
from pathlib import Path

import pytest

_real = Path.home()
_pf_serve = _real / ".local" / "share" / "keepmum" / "bin" / "pf-serve"
if _pf_serve.exists():
    os.environ.setdefault("KEEPMUM_PF_SERVE", str(_pf_serve))
_pf_models = sorted((_real / ".local" / "share" / "keepmum" / "models").glob("privacy-filter-q8-*.gguf"))
if _pf_models:
    os.environ.setdefault("KEEPMUM_PF_MODEL", str(_pf_models[-1]))
_llama = _pf_serve.with_name("llama-server")
if _llama.exists():
    os.environ.setdefault("KEEPMUM_LLAMA_SERVER", str(_llama))
os.environ.setdefault("HF_HOME", str(_real / ".cache" / "huggingface"))
# The checks' models, for the end-to-end tests that run them (read only, linked into their HOME).
os.environ.setdefault("KEEPMUM_TEST_GUARD_DIR", str(_real / ".local" / "share" / "keepmum" / "guard"))
os.environ["HOME"] = tempfile.mkdtemp(prefix="keepmum-tests-")


@pytest.fixture(autouse=True)
def _no_codex_processes(monkeypatch):
    """Codex conversations open on this Mac must not turn up in a test's Codex status as a warning."""
    from keepmum import clients

    monkeypatch.setattr(clients, "_codex_pids", lambda: [])


@pytest.fixture(autouse=True)
def _no_claude_sessions(monkeypatch, tmp_path):
    """keepmum's switching lines go at once in tests (protect.SETTLE_S), and each test notes them in a
    place of its own."""
    from keepmum import protect

    monkeypatch.setattr(protect, "SETTLE_S", 0.0)
    monkeypatch.setattr(protect, "_off_file", lambda: tmp_path / "keepmum-claude-off.json")


@pytest.fixture(autouse=True)
def _splash_as_on_a_mac(monkeypatch):
    """The Splash tests stand in for launchctl and Splash itself, so they run on Linux too."""
    from keepmum import splashsvc

    monkeypatch.setattr(splashsvc, "on_a_mac", lambda: True)
