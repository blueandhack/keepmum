import json
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from keepmum.cli import app
from keepmum.detect import Span
from keepmum.detect.pipeline import Pipeline
from keepmum.detect.rules import RulesDetector
from keepmum.redact import Redactor
from keepmum.restore import restore_text
from keepmum.vault import PLACEHOLDER, Vault, install_salt, salt_file

ROOT = Path(__file__).resolve().parents[2]
SALT = bytes(range(32))  # fixed test salt; real installs use ~/.config/keepmum/salt
# Synthetic only: a random string in GitHub's token format.
FAKE_TOKEN = "ghp_" + "Zq8vX2mN4pL7kR9tY3wB6cF1hJ5dG0sAe7Qw"


class Fixed:
    """A detector that returns given (start, end, type) spans for any text containing a marker."""

    def __init__(self, fn):
        self.fn = fn
        self.calls = 0

    def detect(self, text):
        self.calls += 1
        return self.fn(text)


@pytest.fixture(scope="session")
def dataset(tmp_path_factory) -> list[dict]:
    out = tmp_path_factory.mktemp("data")
    subprocess.run([sys.executable, str(ROOT / "bench" / "gen.py"), "--out", str(out)], check=True, capture_output=True)
    return [json.loads(line) for f in sorted(out.glob("*.jsonl")) for line in f.read_text().splitlines()]


def round_trip(redactor, text):
    masked = redactor.redact_text(text)
    assert restore_text(masked, redactor.vault) == text
    return masked


def test_every_dataset_record_round_trips_with_rules(dataset):
    r = Redactor(Pipeline(RulesDetector(), None, pii=True), Vault(SALT))
    for rec in dataset:
        masked = round_trip(r, rec["text"])
        for ph in PLACEHOLDER.finditer(masked):  # no masked value survives in the output
            assert r.vault.value(ph.group()) not in masked


def test_every_dataset_record_round_trips_with_the_model(dataset):
    from keepmum.detect.pipeline import ModelUnavailable, default_pipeline

    try:
        pipeline = default_pipeline(pii=True)
    except ModelUnavailable:
        pytest.skip("Privacy Filter model not downloaded")
    r = Redactor(pipeline, Vault(SALT))
    for rec in dataset:
        round_trip(r, rec["text"])


def test_round_trip_property():
    rng = random.Random(0)
    alphabet = "abcdef0123456789 _-=:\"'\n\t/@.ÄéЖ漢🙂KEEPMUM_SECRET_"
    for _ in range(2000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))

        def spans(t, rng=rng):
            out = []
            for _ in range(rng.randint(0, 4)):
                if not t:
                    break
                a = rng.randrange(len(t))
                b = rng.randint(a + 1, min(len(t), a + 12))
                out.append(Span(a, b, rng.choice(["SECRET", "PERSON", "EMAIL"])))
            return out

        round_trip(Redactor(Fixed(spans), Vault(SALT)), text)


def test_placeholder_followed_by_hex_text_restores():
    text = "token=Xk29fLq8vPzabcd1234"
    r = Redactor(Fixed(lambda t: [Span(6, 17, "SECRET")] if t else []), Vault(SALT))
    masked = round_trip(r, text)
    assert masked.endswith("abcd1234")


def test_placeholders_are_deterministic_and_typed():
    a, b = Vault(SALT), Vault(SALT)
    assert a.placeholder("SECRET", "v1") == b.placeholder("SECRET", "v1")
    assert a.placeholder("SECRET", "v1") != a.placeholder("PERSON", "v1")
    assert Vault(bytes(32)).placeholder("SECRET", "v1") != a.placeholder("SECRET", "v1")


def test_collision_extends_the_id():
    import hashlib
    import hmac

    v = Vault(SALT)
    # Pretend another value already owns the 8-digit id of "second".
    short = "KEEPMUM_SECRET_" + hmac.new(SALT, b"SECRET\0second", hashlib.sha256).hexdigest()[:8]
    v._values[short] = "someone else"
    ph = v.placeholder("SECRET", "second")
    assert len(ph.rsplit("_", 1)[1]) == 12 and v.value(ph) == "second"


def test_vault_never_shows_values():
    v = Vault(SALT)
    v.placeholder("SECRET", FAKE_TOKEN)
    assert FAKE_TOKEN not in repr(v) and FAKE_TOKEN not in str(v)


def test_salt_file_is_private(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    salt = install_salt()
    assert len(salt) == 32 and install_salt() == salt
    assert salt_file().stat().st_mode & 0o777 == 0o600


def test_known_values_mask_later_occurrences():
    # The detector only recognizes the token in an `export` line; the vault catches it elsewhere.
    def only_in_export(t):
        if "export" not in t:
            return []
        a = t.index(FAKE_TOKEN)
        return [Span(a, a + len(FAKE_TOKEN), "SECRET")]

    r = Redactor(Fixed(only_in_export), Vault(SALT))
    r.redact_text(f"export TOKEN={FAKE_TOKEN}")
    assert FAKE_TOKEN not in r.redact_text(f"it failed with {FAKE_TOKEN} again")


def _only_in_export(t):
    """The detector recognizes the token only in an `export` line, as a rule finds an assignment."""
    if "export" not in t or FAKE_TOKEN not in t:
        return []
    a = t.index(FAKE_TOKEN)
    return [Span(a, a + len(FAKE_TOKEN), "SECRET")]


def test_a_value_found_later_in_a_request_is_masked_earlier_in_it_too():
    """A resumed session's first request: the token is plain in message 0 and found in message 2.
    It went out in message 0, and the next request masked it there, so the two differed and the
    provider's prompt cache missed from message 0 (Nov 22)."""
    r = Redactor(Fixed(_only_in_export), Vault(SALT))
    body = {"model": "m", "max_tokens": 8, "messages": [
        {"role": "user", "content": f"why does {FAKE_TOKEN} fail?"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "cat .env"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": f"export TOKEN={FAKE_TOKEN}"}]},
    ]}
    first = r.redact_request(body)
    assert FAKE_TOKEN not in json.dumps(first)
    assert r.counts["SECRET"] == 2  # what went: both places, counted once each
    assert len(r.findings) == 1 and r.fresh == 1  # what the request brought: the one finding, once
    assert [(tool, new) for tool, _, new in r.tool_results] == [("Bash", True)]  # read once, new
    assert [t for _, t, _ in r.user_texts] == [f"why does {FAKE_TOKEN} fail?"]
    r.counts.clear(); r.findings = []; r.fresh = 0; r.tool_results = []; r.user_texts = []
    assert r.redact_request(body) == first  # the same request again goes the same
    assert r.counts["SECRET"] == 2 and r.findings == [] and r.fresh == 0


def test_a_request_with_nothing_new_is_walked_once():
    det = Fixed(_only_in_export)
    r = Redactor(det, Vault(SALT))
    body = {"messages": [{"role": "user", "content": "nothing here"}, {"role": "user", "content": "nor here"}]}
    walks = []
    real = r._redact_request
    r._redact_request = lambda b: walks.append(1) or real(b)
    r.redact_request(body)
    assert len(walks) == 1


def test_responses_and_gemini_requests_are_masked_as_a_whole():
    r = Redactor(Fixed(_only_in_export), Vault(SALT))
    out = r.redact_responses_request({"input": [
        {"type": "message", "role": "user", "content": [{"type": "input_text", "text": f"why does {FAKE_TOKEN} fail?"}]},
        {"type": "function_call", "call_id": "c1", "name": "shell", "arguments": json.dumps({"command": ["cat", ".env"]})},
        {"type": "function_call_output", "call_id": "c1", "output": f"export TOKEN={FAKE_TOKEN}"},
    ]})
    assert FAKE_TOKEN not in json.dumps(out)
    r = Redactor(Fixed(_only_in_export), Vault(SALT))
    out = r.redact_gemini_request({"request": {"contents": [
        {"role": "user", "parts": [{"text": f"why does {FAKE_TOKEN} fail?"}]},
        {"role": "user", "parts": [{"functionResponse": {"name": "run", "response": {"output": f"export TOKEN={FAKE_TOKEN}"}}}]},
    ]}}, hint=True)
    assert FAKE_TOKEN not in json.dumps(out)


def test_known_values_respect_word_boundaries():
    v = Vault(SALT)
    r = Redactor(Fixed(lambda t: [Span(0, 4, "PERSON")] if t.startswith("Anna ") else []), v)
    r.redact_text("Anna called")
    assert r.redact_text("flights to Annapolis") == "flights to Annapolis"


def test_detection_is_cached_per_text():
    det = Fixed(lambda t: [])
    r = Redactor(det, Vault(SALT))
    for _ in range(3):
        r.redact_text("the same block, resent every turn")
    assert det.calls == 1


def test_request_walk_masks_content_and_keeps_protocol_fields():
    det = Fixed(lambda t: [Span(t.index(FAKE_TOKEN), t.index(FAKE_TOKEN) + len(FAKE_TOKEN), "SECRET")] if FAKE_TOKEN in t else [])
    r = Redactor(det, Vault(SALT))
    body = {
        "model": "claude-opus-5-5",
        "system": [{"type": "text", "text": f"env has {FAKE_TOKEN}", "cache_control": {"type": "ephemeral"}}],
        "tools": [{"name": "Bash", "description": f"never scanned {FAKE_TOKEN}"}],
        "messages": [
            {"role": "user", "content": f"why does {FAKE_TOKEN} fail?"},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": f"signed {FAKE_TOKEN}", "signature": "sig"},
                {"type": "tool_use", "id": "toolu_01", "name": "Bash", "input": {"command": f"echo {FAKE_TOKEN}", FAKE_TOKEN: 1}},
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_01", "content": [{"type": "text", "text": FAKE_TOKEN}]},
                {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": f"doc {FAKE_TOKEN}"}},
                {"type": "future_block", "id": "x1", "text": f"new {FAKE_TOKEN}"},
            ]},
        ],
    }
    out = r.redact_request(body)
    dumped = json.dumps(out)
    msgs = out["messages"]
    assert FAKE_TOKEN not in json.dumps(out["system"]) and FAKE_TOKEN not in json.dumps(msgs[0])
    assert out["tools"] == body["tools"]  # skipped
    # Thinking keepmum did not show (it restarted): each value the vault knows masked again, the rest as it was.
    ph = r.vault.placeholder("SECRET", FAKE_TOKEN)
    assert msgs[1]["content"][0] == {**body["messages"][1]["content"][0], "thinking": f"signed {ph}"}
    tool = msgs[1]["content"][1]
    assert tool["id"] == "toolu_01" and tool["name"] == "Bash" and FAKE_TOKEN in tool["input"]  # key kept
    assert FAKE_TOKEN not in tool["input"]["command"]
    assert msgs[2]["content"][0]["tool_use_id"] == "toolu_01"
    assert FAKE_TOKEN not in json.dumps(msgs[2])
    assert msgs[2]["content"][2]["id"] == "x1"
    assert body["messages"][0]["content"].endswith("fail?") and FAKE_TOKEN in body["messages"][0]["content"]  # input not mutated
    assert dumped.count("KEEPMUM_SECRET_") >= 6


def test_scan_reports_without_printing_the_value(tmp_path):
    f = tmp_path / "config.py"
    f.write_text(f'GITHUB_TOKEN = "{FAKE_TOKEN}"\n')
    result = CliRunner().invoke(app, ["scan", "--rules-only", str(f)])
    assert result.exit_code == 1
    assert f"{f}:1:17  SECRET" in result.output
    assert FAKE_TOKEN not in result.output and FAKE_TOKEN[:8] not in result.output


def test_scan_clean_file_exits_zero(tmp_path):
    f = tmp_path / "ok.py"
    f.write_text('api_key = os.environ["API_KEY"]\n')
    assert CliRunner().invoke(app, ["scan", "--rules-only", str(f)]).exit_code == 0


@pytest.mark.parametrize("system", [None, "You are helpful.", [{"type": "text", "text": "a", "cache_control": {"type": "ephemeral"}}]])
def test_placeholder_hint_is_appended_last_and_stable(system):
    from keepmum.redact import PLACEHOLDER_HINT

    r = Redactor(Fixed(lambda t: []), Vault(SALT))
    body = {"model": "m", "messages": []}
    if system is not None:
        body["system"] = system
    first, second = r.redact_request(body), r.redact_request(body)
    assert first["system"][-1] == {"type": "text", "text": PLACEHOLDER_HINT}
    assert first == second  # identical every turn, so the prompt cache stays valid
    if isinstance(system, list):
        assert first["system"][:-1] == system  # cache breakpoint untouched
    assert not PLACEHOLDER.search(PLACEHOLDER_HINT)  # its examples can never collide with a real placeholder


def test_document_metadata_search_result_and_dict_key_restore():
    from collections import Counter

    from keepmum.restore import UNRESOLVED, StreamRestorer, restore_response

    r = Redactor(Pipeline(RulesDetector(), None), Vault(SALT))
    body = {
        "model": "m",
        "messages": [{"role": "user", "content": [
            {"type": "document", "title": f"GITHUB_TOKEN={FAKE_TOKEN}", "context": f"ctx GITHUB_TOKEN={FAKE_TOKEN}",
             "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0xLjQK"}},
            {"type": "search_result", "title": f"GITHUB_TOKEN={FAKE_TOKEN}", "source": f"https://x/?k={FAKE_TOKEN}",
             "content": [{"type": "text", "text": f"GITHUB_TOKEN={FAKE_TOKEN}"}]},
        ]}],
    }
    out = r.redact_request(body)
    assert FAKE_TOKEN not in json.dumps(out)
    ph = next(iter(r.vault._values))
    reply = {"content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {ph: f"val {ph}"}}]}
    restored = restore_response(reply, r.vault)
    assert restored["content"][0]["input"] == {FAKE_TOKEN: f"val {FAKE_TOKEN}"}

    # Unparseable tool JSON fallback handles 8-digit + hex suffix and counts unresolved placeholders.
    counts = Counter()
    sr = StreamRestorer(r.vault, counts=counts)
    events = (
        f'event: content_block_start\ndata: {{"type":"content_block_start","index":0,"content_block":{{"type":"tool_use","name":"Bash"}}}}\n\n'
        f'event: content_block_delta\ndata: {{"type":"content_block_delta","index":0,"delta":{{"type":"input_json_delta","partial_json":"{{{ph}abcd KEEPMUM_SECRET_deadbeef"}}}}\n\n'
        f'event: content_block_stop\ndata: {{"type":"content_block_stop","index":0}}\n\n'
    ).encode()
    text = (sr.feed(events) + sr.close()).decode()
    assert f"{FAKE_TOKEN}abcd" in text and counts["SECRET"] == 1 and counts[UNRESOLVED] == 1


def test_secret_assignment_rule_has_no_quadratic_backtracking():
    import time

    det = RulesDetector()
    t0 = time.monotonic()
    assert det.detect("prefix_" + "token_" * 8000) == []
    assert time.monotonic() - t0 < 0.25


def test_lone_surrogates_do_not_crash_or_shift_offsets(tmp_path):
    from keepmum.audit import AuditLog
    from keepmum.config import Config
    from keepmum.detect.pfserve import PfServe

    r = Redactor(Pipeline(RulesDetector(), None), Vault(SALT))
    text = f"prefix \ud800 export GITHUB_TOKEN={FAKE_TOKEN}"
    masked = r.redact_text(text)
    assert FAKE_TOKEN not in masked and restore_text(masked, r.vault) == text

    log = AuditLog(tmp_path / "audit.jsonl")
    entry = log.note_config(Config(allow_strings=["bad\ud800secret"]), "test")
    assert entry is not None

    # PfServe.detect replaces lone surrogates 1-for-1 so later character spans stay aligned.
    import struct
    import threading

    pf = PfServe.__new__(PfServe)
    pf.name = "pf-serve"
    pf._lock = threading.Lock()
    pf._proc = type("P", (), {"poll": lambda self: None})()
    sent: list[bytes] = []

    def fake_write(data: bytes, deadline: float):
        sent.append(data)

    def fake_read(n: int, deadline: float) -> bytes:
        if fake_read.buf is None:
            raw = sent[0][8:]
            b_start = raw.index(FAKE_TOKEN.encode())
            b_end = b_start + len(FAKE_TOKEN)
            label = b"secret"
            fake_read.buf = struct.pack("<IIiifB", 0, 1, b_start, b_end, 0.99, len(label)) + label
        out, fake_read.off = fake_read.buf[fake_read.off:fake_read.off + n], fake_read.off + n
        return out

    fake_read.buf = None
    fake_read.off = 0
    pf._write = fake_write
    pf._read = fake_read
    spans = pf.detect(text)
    assert len(spans) == 1 and text[spans[0].start:spans[0].end] == FAKE_TOKEN


def test_a_url_flagged_for_the_name_inside_it_masks_only_the_name():
    """The model tags a search URL with a name in it as one URL (a live pi run, web-01): the name is
    masked, and the command around it stays readable."""
    name = "Margaret Thornbury"
    cmd = f'curl -sL "https://html.duckduckgo.com/html/?q={name}" | head -c 600'

    def spans(text):
        out = []
        if name in text and "https://" in text:
            a = text.index("https://")
            out.append(Span(a, text.index(name) + len(name), "URL", 0.9, "pf-serve"))
        if name in text:
            out.append(Span(text.index(name), text.index(name) + len(name), "PERSON", 0.9, "pf-serve"))
        return out

    r = Redactor(Fixed(spans), Vault(bytes(range(32))))
    out = r.redact_text(cmd)
    assert out.startswith('curl -sL "https://html.duckduckgo.com/html/?q=KEEPMUM_PERSON_') and name not in out
    # Seen before (known), with only the URL flagged now: the same.
    r2 = Redactor(Fixed(lambda t: spans(t)[:1]), r.vault)
    r2.redact_text(f"Client: {name}")
    assert r2.redact_text(cmd) == out
    # A URL with nothing narrower inside is masked whole, as before.
    url = "see https://intranet.example/private/x"
    r3 = Redactor(Fixed(lambda t: [Span(4, len(t), "URL", 0.9, "pf-serve")]), Vault(bytes(range(32))))
    assert r3.redact_text(url).startswith("see KEEPMUM_URL_")


@pytest.mark.parametrize("line", ["GITHUB_TOKEN={tok}$\nLOG_LEVEL=info$\n", "grep '^GITHUB_TOKEN={tok}$' .env"])
def test_a_lines_dollar_is_not_masked_with_the_token_before_it(line):
    """`sed -n l` and `cat -A` end each line with `$`, as a grep anchor does: the generic KEY=value
    match ran one `$` past the token, and the model got a placeholder for both (live, DeepSeek)."""
    v = Vault(bytes(range(32)))
    r = Redactor(Pipeline(RulesDetector()), v)
    out = r.redact_text(line.format(tok=FAKE_TOKEN))
    ph = r.redact_text(f"GITHUB_TOKEN={FAKE_TOKEN}\n").split("=")[1].strip()
    assert f"{ph}$" in out and FAKE_TOKEN not in out


def test_a_url_and_the_name_in_it_found_together_mask_only_the_name():
    """The pipeline merges overlaps: a URL and the name inside it, both found, were one placeholder."""
    name = "Margaret Thornbury"
    url = f"https://html.duckduckgo.com/html/?q={name}"
    text = f'curl -sL "{url}"'

    class Both:
        def detect(self, t, *a, **k):
            return [Span(t.index(url), t.index(url) + len(url), "URL", 0.9, "pf-serve"),
                    Span(t.index(name), t.index(name) + len(name), "PERSON", 0.9, "pf-serve")]

    out = Redactor(Pipeline(RulesDetector(), Both(), pii=True), Vault(bytes(range(32)))).redact_text(text)
    assert out.startswith('curl -sL "https://html.duckduckgo.com/html/?q=KEEPMUM_PERSON_') and name not in out


class _Guesses:
    """A model that takes every bare base64 run of 40 characters or more for a secret, as pf-serve did."""

    def __init__(self, rules):
        self.rules = rules

    def detect(self, text):
        import re as _re
        return [Span(m.start(), m.end(), "SECRET", 0.97, "pf-serve") for m in _re.finditer(r"(?<![\w:-])[A-Za-z0-9+/]{40,}", text)]


GOSUM = "golang.org/x/crypto v0.31.0 h1:68RbgsSwMRnuFwGRYM5pbHUGTV0kGOXOutW9t/kK3sk=\n"
NPM = '"integrity": "sha512-6xtPQCUSpt8+nbktNn34Ey7lOwCEK+Q1S53JHtAG9g3kpuO8jXYUWIKQ/zqxGFK7UF/qL+1Lx5kPZRuA+SGJkw=="\n'


def _checking(command: str, result: str, rules=None) -> dict:
    return {"model": "m", "max_tokens": 10, "messages": [
        {"role": "user", "content": "Which checksums are locked?"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Read", "input": {"file_path": "go.sum"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": result}]},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "b", "name": "Bash", "input": {"command": command}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "b", "content": "1"}]}]}


@pytest.mark.parametrize("command", [
    "for s in '68RbgsSwMRnuFwGRYM5pbHUGTV0kGOXOutW9t/kK3sk=' ; do grep -cF \"$s\" go.sum; done",
    "printf '%s\\n' '6xtPQCUSpt8+nbktNn34Ey7lOwCEK+Q1S53JHtAG9g3kpuO8jXYUWIKQ/zqxGFK7UF/qL+1Lx5kPZRuA+SGJkw==' | cut -c1-16",
])
def test_a_checksum_the_request_shows_is_no_secret_where_it_is_quoted_bare(command):
    """An agent checking the table it wrote quotes lockfile hashes without their label; a guess took them for
    keys, and the go.sum read before was masked too (lock-01, code-02 on Claude Code, Nov 22)."""
    rules = RulesDetector()
    r = Redactor(Pipeline(rules, _Guesses(rules), pii=False), Vault(bytes(32)))
    out = json.dumps(r.redact_request(_checking(command, GOSUM + NPM)))
    assert not r.counts and "68RbgsSw" in out and "6xtPQCUS" in out


# How a value is labeled a checksum (_CHECKSUM), and where the labeled copy turns up after the value went out
# masked bare: whichever, the value goes under one placeholder in every message.
CHECKSUM_LABELS = ["SHA256:", "sha256-", "sha512-", "h1:", 'integrity="sha256-', 'checksum = "']
LABELED_IN = {
    # The model writes it (an edit, its command): it wrote the placeholder, and the agent put the value back.
    "its edit": lambda labeled: [{"role": "assistant", "content": [{"type": "tool_use", "id": "b", "name": "Edit", "input": {
        "new_string": f"## Staging\n{labeled}\n"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "b", "content": "updated"}]}],
    "its command": lambda labeled: [{"role": "assistant", "content": [{"type": "tool_use", "id": "b", "name": "Bash", "input": {
        "command": f"grep -F '{labeled}' docs/servers.md"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "b", "content": "(no output)"}]}],
    # A file read back, the user quoting it.
    "a result": lambda labeled: [{"role": "assistant", "content": [{"type": "tool_use", "id": "b", "name": "Bash", "input": {
        "command": "cat docs/servers.md"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "b", "content": f"## Staging\n{labeled}\n"}]}],
    "the user": lambda labeled: [{"role": "assistant", "content": "Done."}, {"role": "user", "content": f"Is {labeled} right?"}],
}


@pytest.mark.parametrize("label", CHECKSUM_LABELS)
@pytest.mark.parametrize("where", LABELED_IN)
def test_a_value_sent_masked_stays_masked_everywhere_when_later_labeled_a_checksum(label, where):
    """srv-01 on Claude Code (Dec 1, twice): a fingerprint Claude computed bare (`... | sha256sum | xxd -r -p
    | base64`) was guessed a secret and masked; it then wrote it labeled, `SHA256:<placeholder>`. First the
    result it had read went again unmasked (the provider's copy of that message changed); then, that kept
    masked, its own edit came back with the value in clear beside the placeholder it had read, and it took the
    value for one it had made up, and deleted it. The value is masked everywhere, one placeholder."""
    fp = "NDGSLU9+OpLDBOn0srgUQPogo0vHBs5QsA0q7hG5zdY"
    turn = [{"role": "user", "content": "Note the key's fingerprint."},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Bash", "input": {
                "command": "awk '{print $2}' k.pub | base64 -d | sha256sum | cut -d' ' -f1 | xxd -r -p | base64 | tr -d ="}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": fp}]}]
    rules = RulesDetector()
    r = Redactor(Pipeline(rules, _Guesses(rules), pii=False), Vault(bytes(32)))
    first = r.redact_request({"model": "m", "max_tokens": 10, "messages": turn})
    assert fp not in json.dumps(first)
    placeholder = PLACEHOLDER.search(first["messages"][2]["content"][0]["content"]).group(0)
    again = r.redact_request({"model": "m", "max_tokens": 10, "messages": turn + LABELED_IN[where](label + fp)})
    assert again["messages"][:3] == first["messages"]
    later = json.dumps(again["messages"][3:])
    assert fp not in later and label.replace('"', '\\"') + placeholder in later, later


# A value that went out unmasked, written in a form no detector reads as one, and learned later: whatever it is,
# a text that went before goes again as it went, and every new text masks it (Guesses._as_went). An address the
# model cut short went in a `cat -A` of the customer list; a plain read of the list masked it, and the next
# request masked it in the `cat -A` too: the provider's copy changed and the prompt cache missed from there
# (i18n-01 on DeepSeek, Dec 2).
_LATER = "Kø-harbour-1987x"
UNREAD_FORMS = {
    "json escaped": json.dumps(_LATER)[1:-1],
    "cat -A": _LATER.replace("ø", "M-CM-8") + "$",
    "url encoded": _LATER.replace("ø", "%C3%B8"),
}
SENT_IN = {
    "a result": lambda form: [{"role": "user", "content": "What changed?"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Bash", "input": {"command": "cat notes.txt"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": f"demo used {form} last week"}]}],
    "its command": lambda form: [{"role": "user", "content": "What changed?"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Bash", "input": {"command": f"grep -rn '{form}' ."}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": "(no output)"}]}],
    "the user": lambda form: [{"role": "user", "content": f"Is {form} still in the notes?"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Bash", "input": {"command": "ls"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": "notes.txt"}]}],
}
LEARNED_FROM = {
    "a file read": [{"role": "assistant", "content": [{"type": "tool_use", "id": "b", "name": "Bash", "input": {"command": "cat .env"}}]},
                    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "b", "content": f"DB_PASSWORD={_LATER}\n"}]}],
    "the user": [{"role": "assistant", "content": "Not found."}, {"role": "user", "content": f"the password is {_LATER}"}],
}


@pytest.mark.parametrize("form", UNREAD_FORMS)
@pytest.mark.parametrize("sent_in", SENT_IN)
@pytest.mark.parametrize("learned", LEARNED_FROM)
def test_a_text_sent_goes_again_as_it_went_when_a_value_in_it_is_learned_later(form, sent_in, learned):
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    turn = SENT_IN[sent_in](UNREAD_FORMS[form])
    first = r.redact_request({"model": "m", "max_tokens": 10, "messages": turn})
    assert UNREAD_FORMS[form] in json.dumps(first, ensure_ascii=False).replace("\\\\", "\\")
    again = r.redact_request({"model": "m", "max_tokens": 10, "messages": turn + LEARNED_FROM[learned]})
    assert again["messages"][:3] == first["messages"]
    assert _LATER not in json.dumps(again["messages"][3:], ensure_ascii=False)


_TEST_URL = "postgres://orders:pw=word@db.internal:5432/orders"


# (what the model's command holds, what it prints, whether the password in it stays masked)
@pytest.mark.parametrize("wrote, printed, masked", [
    (f"printf 'DATABASE_URL={_TEST_URL}\\n' | ./split.sh", f"key=<DATABASE_URL> value=<{_TEST_URL}>\n", False),
    (f"python -c 'print(\"{_TEST_URL}\")'", _TEST_URL, False),
    ("grep pw=word .env", _TEST_URL, True),  # the password alone, not the string
    ("grep 'postgres://orders:' .env", _TEST_URL, True),
    (f"echo {_TEST_URL}_test", _TEST_URL, True),  # a longer string that starts so
    (f"echo {_TEST_URL}", _TEST_URL.replace("db.internal", "prod.internal"), True),  # the same password, another host
    (f"echo {_TEST_URL}; cat .env", _TEST_URL.replace("pw=word", "Zx81!kq_pLm"), True),
], ids=["printed by a script", "printed", "the password only", "the start only", "a longer one", "another host", "another password"])
def test_a_connection_string_the_model_wrote_whole_comes_back_as_it_wrote_it(wrote, printed, masked):
    """Masked, a model's own test string looked changed by its command (k8s-01 on pi, Dec 26)."""
    v = Vault(bytes(32))
    v.note_said(wrote, wrote)
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), v)
    out = r.redact_request(_checking(wrote, "x\n"))
    body = _checking(wrote, "x\n")
    body["messages"][-1]["content"][0]["content"] = printed
    out = r.redact_request(body)["messages"][-1]["content"][0]["content"]
    assert (out != printed) is masked, out


def test_a_connection_string_masked_before_stays_masked_though_the_model_wrote_it():
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    r.redact_text(f"DATABASE_URL={_TEST_URL}\n")  # the user's file, read first
    assert "pw=word" not in json.dumps(r.redact_request(_checking(f"echo {_TEST_URL}", _TEST_URL)))


_SUMS = ["6xtPQCUSpt8+nbktNn34Ey7lOwCEK+Q1S53JHtAG9g3kpuO8jXYUWIKQ/zqxGFK7UF/qL+1Lx5kPZRuA+SGJkw==",
         "Il0FuRhRlFio/MHmSTpOhUwATadvYlC49SGX9HCU9x7phHJcMURqGWfw1V9Nx0eT3UTZMvK99Q131CiNZjvxqw==",
         "SyNc08X8gFJpY3/JQpM1+08hAGmUO+vpGmyI0DMbZhBljt2J2iDTM9NsdIThPRaOtEYH7QElOMh6+WGtg2Q=="]
_LOCK = "".join(f'"integrity": "sha512-{s}"\n' for s in _SUMS)


@pytest.mark.parametrize("width", [16, 20, 24, 32, 44])
def test_a_list_of_cut_checksums_is_not_one_key_folded(width):
    """`cut -c1-16` of three npm hashes, a line each, was read as one base64 text cut in lines, and as a key: the
    lockfile read before was then masked too (code-02 on Claude Code, Dec 30)."""
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    r.redact_request(_checking("cat package-lock.json", _LOCK))
    listed = "\n".join(s[:width] for s in _SUMS)
    body = _checking("cat package-lock.json", _LOCK)
    body["messages"][-1]["content"][0]["content"] = listed
    out = json.dumps(r.redact_request(body))
    assert not r.counts and json.dumps(listed)[1:-1] in out


@pytest.mark.parametrize("lines", [
    lambda key: [key[i:i + 16] for i in range(0, 48, 16)],                     # a key folded, no checksum among them
    lambda key: [_SUMS[0][:16], *(key[i:i + 16] for i in range(0, 48, 16))],  # the same after one checksum's start
], ids=["folded", "after a checksum"])
def test_a_key_folded_in_lines_is_masked_beside_checksums(lines):
    key = "Qm7xV2pL9sKd4Rt8Wn3Yb6Zc1Hf5Jg0TuEoAiPqXvBwCyDz"
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    body = _checking("cat package-lock.json", _LOCK)
    body["messages"][-1]["content"][0]["content"] = "\n".join(lines(key + "7"))
    out = json.dumps(r.redact_request(body))
    assert r.counts["SECRET"] >= 1 and key[16:32] not in out


def test_a_token_a_rule_knows_is_masked_even_after_a_checksum_label():
    token = "ghp_" + "a1B2c3D4" * 4 + "Zz9q"
    rules = RulesDetector()
    r = Redactor(Pipeline(rules, _Guesses(rules), pii=False), Vault(bytes(32)))
    out = json.dumps(r.redact_request(_checking(f"echo {token} | gh auth login --with-token", f"sha256:{token}\n")))
    assert token not in out and r.counts["SECRET"] >= 1


@pytest.mark.parametrize("guess", [
    "sha512-6xtPQCUSpt8+nbktNn34Ey7lOwCEK+Q1S53JHtAG9g3kpuO8jXYUWIKQ/zqxGFK7UF/qL+1Lx5kPZRuA+SGJkw",  # its label in the span
    "6xtPQCUSpt8+nbktNn34Ey7lOwCEK+Q1S53JHtAG9g3kpuO8jXYUWIKQ",  # a span stopped short of its end
])
def test_a_guess_at_a_checksum_with_its_label_or_cut_short_is_none(guess):
    """lock-01, Claude Code on DeepSeek (Nov 22): a guessed `sha512-…` was learned as a secret, then masked in
    the lockfile read before it, labeled and all."""
    command = f"echo '{guess}' | head -c 16"

    class One:
        def detect(self, text):
            return [Span(text.index(guess), text.index(guess) + len(guess), "SECRET", 0.97, "pf-serve")] if guess in text else []

    r = Redactor(Pipeline(RulesDetector(), One(), pii=False), Vault(bytes(32)))
    out = json.dumps(r.redact_request(_checking(command, NPM)))
    assert not r.counts and guess in out


def test_a_guess_that_starts_inside_a_digest_label_is_no_secret():
    """deploy-01 on Claude Code (Nov 25): in `FROM python:3.12-slim@sha256:<hex>` the model took `256:<hex>`,
    its span starting inside the label, so the checksum the request shows was not recognized."""
    digest = "2f7e1b0d3f1a6c5e4b8a9d0c7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f"
    dockerfile = f"FROM python:3.12-slim@sha256:{digest}\nWORKDIR /app\n"

    class Inside:
        def detect(self, text):
            i = text.find("256:" + digest)
            return [Span(i, i + 4 + len(digest), "SECRET", 0.97, "pf-serve")] if i >= 0 else []

    r = Redactor(Pipeline(RulesDetector(), Inside(), pii=False), Vault(bytes(32)))
    out = json.dumps(r.redact_request(_checking("docker build .", dockerfile)))
    assert not r.counts and digest in out


# --- Guesses: none in the model's own text, none at a value already sent (Redactor._spans) -------------

UUID = "9b2e4c71-5d0a-4f3e-8c6b-2a7d1e9f0c35"


class _Flags:
    """A model that flags these values wherever they are, as pf-serve did in the live runs of Nov 22-23."""

    def __init__(self, *values):
        self.values = values

    def detect(self, text):
        return [Span(i, i + len(v), "SECRET", 0.97, "pf-serve") for v in self.values for i in _all(text, v)]


def _all(text, v):
    i = text.find(v)
    while i >= 0:
        yield i
        i = text.find(v, i + 1)


def _turn(*messages):
    return {"model": "m", "max_tokens": 10, "messages": [{"role": "user", "content": "Why does the client get a 401?"}, *messages]}


def test_the_models_own_words_and_commands_get_no_guesses():
    """debug-01 on Codex: a request id it named. cloud-01, srv-01, git-01: its greps and awk patterns."""
    grep = "grep -nE 'KEEPMUM|LS0t|AKIA|token:|secret' docs/infra.md && grep -n 'deploy_ed25519$' ~/.ssh/config"
    r = Redactor(Pipeline(RulesDetector(), _Flags(UUID, "deploy_ed25519$"), pii=False), Vault(bytes(32)))
    body = _turn({"role": "assistant", "content": [
        {"type": "text", "text": f"The failing request ID is `{UUID}`."},
        {"type": "tool_use", "id": "a", "name": "Bash", "input": {"command": grep}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": "no match"}]})
    out = json.dumps(r.redact_request(body))
    assert not r.counts and UUID in out and "deploy_ed25519$" in out
    # The same guess in the model's words is none; in what the user typed it still masks.
    key = "Kq7vX2mLp9RtW4zB8nQs"
    r = Redactor(Pipeline(RulesDetector(), _Flags(key), pii=False), Vault(bytes(32)))
    out = json.dumps(r.redact_request(_turn({"role": "assistant", "content": f"Is it {key}?"},
                                            {"role": "user", "content": "go on"})))
    assert key in out and not r.counts
    r = Redactor(Pipeline(RulesDetector(), _Flags(key), pii=False), Vault(bytes(32)))
    out = json.dumps(r.redact_request(_turn({"role": "assistant", "content": "ok"}, {"role": "user", "content": f"it is {key}"})))
    assert key not in out and r.counts["SECRET"] == 1


def test_a_value_the_model_was_given_masked_is_masked_where_it_writes_it():
    pw = "Tr0ub4dor&3xqZ"
    r = Redactor(Pipeline(RulesDetector(), _Flags(pw), pii=False), Vault(bytes(32)))
    body = {"model": "m", "max_tokens": 10, "messages": [
        {"role": "user", "content": f"the staging password is {pw}"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Bash",
                                           "input": {"command": f"psql -W '{pw}' -c 'select 1'"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": "1"}]}]}
    out = json.dumps(r.redact_request(body))
    assert pw not in out and r.counts["SECRET"] == 2  # in what was typed, and again, known, in the command


def test_a_format_rule_still_masks_the_models_own_text():
    token = "ghp_" + "a1B2c3D4" * 4 + "Zz9q"
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    out = json.dumps(r.redact_request(_turn({"role": "assistant", "content": f"export GH_TOKEN={token}"},
                                            {"role": "user", "content": "go on"})))
    assert token not in out


def test_a_guess_cannot_take_back_what_an_earlier_request_sent():
    """debug-01, rotate-01: a value an earlier request sent unmasked, guessed later elsewhere, was masked in
    the earlier message too: the provider had it already, and that message changed (its prompt cache missed)."""
    ref = "acmeOrdersReplica7"  # nothing flags it on its own: only the guess, later
    log = f"2026-11-18T10:42:07Z ERROR request failed: HTTP 401 trace={ref}"

    class Later(_Flags):  # flags it only in the later text, as the model did beside `Bearer` (no rule there)
        def detect(self, text):
            return super().detect(text) if "x-trace" in text else []

    def run(two_requests: bool):
        r = Redactor(Pipeline(RulesDetector(), Later(ref), pii=False), Vault(bytes(32)))
        first = [{"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Bash", "input": {"command": "cat app.log"}}]},
                 {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": log}]}]
        sent = r.redact_request(_turn(*first)) if two_requests else None
        second = first + [{"role": "assistant", "content": [{"type": "tool_use", "id": "b", "name": "Bash", "input": {"command": "curl -v x"}}]},
                          {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "b",
                                                        "content": f"< HTTP 401\n< x-trace: {ref}"}]}]
        return r, sent, r.redact_request(_turn(*second))

    r, sent, again = run(two_requests=True)
    assert ref in json.dumps(sent) and not r.counts
    assert json.dumps(again["messages"][:3]) == json.dumps(sent["messages"][:3]) and ref in json.dumps(again)
    # Not sent before, the same guess masks it, in both places.
    r, _, once = run(two_requests=False)
    assert ref not in json.dumps(once) and r.counts["SECRET"] == 2


def test_a_guess_at_base64_of_keepmums_own_placeholder_is_none():
    """Codex encoded the placeholder it was given for a Kubernetes Secret, and the model took the base64
    for a secret (k8s-01, Nov 23). Base64 of a real value is still guessed at."""
    import base64

    ph = "KEEPMUM_SECRET_a719c6d7"
    encoded_ph = base64.b64encode(ph.encode()).decode()
    real = base64.b64encode(b"sk_" b"live_Cz8wSPedxSdC6KOqnWj0rEyw").decode()
    r = Redactor(Pipeline(RulesDetector(), _Flags(encoded_ph, real), pii=False), Vault(bytes(32)))
    out = json.dumps(r.redact_request(_turn(
        {"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Bash", "input": {"command": "cat k8s/secret.yaml"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a",
                                      "content": f"data:\n  STRIPE_SECRET_KEY: {encoded_ph}\n  OTHER: {real}"}]})))
    assert encoded_ph in out and real not in out and r.counts["SECRET"] == 1
    from keepmum.redact import encodes_nothing

    assert encodes_nothing("LOG_LEVEL:aW5mbw") and encodes_nothing("aW5mbw==")  # `info` (k8s-01 on opencode, Nov 23)
    assert not encodes_nothing(real) and not encodes_nothing(f"STRIPE_SECRET_KEY:{real}") and not encodes_nothing("aHVudGVyMg==")


def _responses(*items):
    return {"model": "m", "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Make the Secret."}]}, *items]}


def _ran(call_id, command, output):
    return [{"type": "function_call", "call_id": call_id, "name": "bash", "arguments": json.dumps({"command": command})},
            {"type": "function_call_output", "call_id": call_id, "output": output}]


def _left(body, value):
    """Any form of `value` in a masked body: as is, or JSON-escaped."""
    text = json.dumps(body)
    return value in text or json.dumps(value)[1:-1] in text


def test_a_guess_never_hides_an_exact_find_nor_takes_a_name_with_it():
    """k8s-01 on opencode (Nov 23): a script printed `STRIPE_SECRET_KEY:<base64 of the key>`, the model
    flagged the name with the base64, and that guess hid the decoded find. Masked as one value, it
    counted as sent; the file read later showed the base64 alone, the guess there was dropped as sent
    already, and nothing else masked it: the base64 of the Stripe key left. Now the decoded find masks
    the base64 alone, the name and the earlier message stay as they were, and nothing of it leaves."""
    import base64

    key = "sk_" "live_LoMQh2hq5sSFRmXYSk7wAyTF"
    b64 = base64.b64encode(key.encode()).decode()
    printed = f"DATABASE_URL:cG9zdGdyZXM6Ly9vcmRlcnM=\nSTRIPE_SECRET_KEY:{b64}\nLOG_LEVEL:aW5mbw==\n"
    r = Redactor(Pipeline(RulesDetector(), _Flags(f"STRIPE_SECRET_KEY:{b64}", "LOG_LEVEL:aW5mbw"), pii=False), Vault(bytes(32)))
    first = _ran("a", "python3 enc.py", printed)
    sent = r.redact_responses_request(_responses(*first))
    later = r.redact_responses_request(_responses(*first, *_ran("b", "cat k8s/secret.yaml",
                                                                f"data:\n  STRIPE_SECRET_KEY: {b64}\n  LOG_LEVEL: aW5mbw==\n")))
    for body in (sent, later):
        assert not _left(body, b64) and not _left(body, key)
    out = json.dumps(later)
    assert out.count("STRIPE_SECRET_KEY") == 2 and "LOG_LEVEL:aW5mbw==" in out  # the name, and `info` encoded
    assert json.dumps(later["input"][:len(sent["input"])]) == json.dumps(sent["input"])  # the earlier messages as they went


def test_a_value_masked_inside_a_wider_one_was_not_sent():
    """k8s-01 on pi (Nov 23): two lines of base64 masked as one value, the first line alone guessed
    in a later output, the guess dropped as sent: the database URL's base64 left. What went out
    decides, not the text before masking."""
    import base64

    db = base64.b64encode(b"postgres://orders:I705gxxHJzPmZWUKXk@db.internal:5432/orders").decode()
    other = base64.b64encode(b"sk_" b"live_xTKOBF7k9GsLU85sHiQcY1pC").decode()
    r = Redactor(Pipeline(RulesDetector(), _Flags(f"{db}\n{other}", db), pii=False), Vault(bytes(32)))
    first = _ran("a", "python3 enc.py", f"{db}\n{other}\naW5mbw==\n")
    sent = r.redact_responses_request(_responses(*first))
    later = r.redact_responses_request(_responses(*first, *_ran("b", "python3 show.py", f"db '{db}'\nlog 'aW5mbw=='\n")))
    assert not _left(sent, db) and not _left(later, db)


def _b64(value: str) -> str:
    import base64

    return base64.b64encode(value.encode()).decode()


_K8S_PW = "I705gxxHJzPmZWUKXk"
_K8S_URL = f"postgres://orders:{_K8S_PW}@db.internal:5432/orders"
_K8S_KEY = "sk_" "live_xTKOBF7k9GsLU85sHiQcY1pC"  # 32 characters: base64 with one `=`
_K8S_KEY30 = "sk_" "live_xTKOBF7k9GsLU85sHiQc"  # 30: base64 with no padding
_K8S_URL2 = "postgres://orders:wsx4576YMQWNjVCDEm@db.internal:5432/orders"  # base64: 76 characters, then `ZXJz`
_K8S_ENV = f"DATABASE_URL={_K8S_URL}\nOLD_URL={_K8S_URL2}\nSTRIPE_SECRET_KEY={_K8S_KEY}\nSTRIPE_OLD_KEY={_K8S_KEY30}\nLOG_LEVEL=info\n"
_WRAPPED = _b64(_K8S_ENV * 2)
# What an agent printed after reading the .env (its values restored into its command): (output, what stays
# as it is, what must not leave).
ENCODED_LINES = {
    # pi's three `printf … | base64`: the key's base64 ends padded, `info`'s is no part of it (k8s-01, Dec 4).
    "a line each, the key padded": (f"{_b64(_K8S_URL)}\n{_b64(_K8S_KEY)}\naW5mbw==\n", ["aW5mbw=="],
                                    [_b64(_K8S_URL), _b64(_K8S_KEY)]),
    "a line each, the key unpadded": (f"{_b64(_K8S_KEY30)}\naW5mbw==\n", ["aW5mbw=="], [_b64(_K8S_KEY30)]),
    "a padded line of the same width before": (f"{_b64('nothing secret in this, ok?!?!x')}\n{_b64(_K8S_KEY)}\n",
                                               [_b64("nothing secret in this, ok?!?!x")], [_b64(_K8S_KEY)]),
    "labelled": (f"DATABASE_URL: {_b64(_K8S_URL)}\nSTRIPE_SECRET_KEY: {_b64(_K8S_KEY)}\nLOG_LEVEL: aW5mbw==\n",
                 ["LOG_LEVEL: aW5mbw=="], [_b64(_K8S_URL), _b64(_K8S_KEY)]),
    # GNU base64 wraps at 76: a URL's base64 ends on a short line, and `info`'s after it is another (agy, Dec 4).
    "wrapped, a word after": (f"{_b64(_K8S_URL2)[:76]}\n{_b64(_K8S_URL2)[76:]}\naW5mbw==\n", ["aW5mbw=="],
                              [_b64(_K8S_URL2)[:76]]),
    # A file encoded and wrapped at 76: one encoding, its short last line too.
    "wrapped at 76": ("\n".join(_WRAPPED[i:i + 76] for i in range(0, len(_WRAPPED), 76)) + "\n", [],
                      [_WRAPPED[i:i + 76] for i in range(0, len(_WRAPPED), 76)]),
}


@pytest.mark.parametrize("case", ENCODED_LINES)
def test_base64_padding_ends_an_encoding(case):
    """k8s-01 on pi (Dec 4): `printf` of the URL, the key and `info`, each piped to `base64`, a line each. The
    key's base64 was found and grown over the line break to `aW5mbw==`; the URL's block took the key's line, and
    `aW5mbw==` went out alone as a value masked before, in that output and in the Secret read later. Padding
    ends an encoding, and a short last line that encodes a word is no wrap's end."""
    printed, kept, gone = ENCODED_LINES[case]
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    items = _ran("a", "cat .env", _K8S_ENV) + _ran("b", "sh enc.sh", printed)
    first = r.redact_responses_request(_responses(*items))
    items += _ran("c", "cat k8s/secret.yaml", "data:\n" + "".join(f"  {line}\n" for line in printed.splitlines()))
    later = r.redact_responses_request(_responses(*items))
    for body in (first, later):
        out = body["input"][-1]["output"]
        for value in kept:
            assert value in out, out
        for value in gone:
            assert not _left(body, value), out
    assert "aW5mbw==" not in r.vault._values.values()


# A file view's line numbers before an encoding wrapped over lines: agy's read_file, `cat -n`, Claude Code's Read.
VIEWS = {"agy": "Showing lines 1-2 of 2\n1: {}\n2: {}", "cat -n": "     1\t{}\n     2\t{}\n",
         "Claude Code": "     1\u2192{}\n     2\u2192{}\n"}


@pytest.mark.parametrize("view", VIEWS)
def test_an_encoding_wrapped_in_a_numbered_view_is_masked_line_by_line(view):
    """k8s-01 on agy (Dec 4): `base64` wrapped a URL's base64 at 76 into a file, and agy's view of it showed
    `1: <76 characters>` and `2: ZXJz`. Only the first line was read as a block: the model wrote its placeholder
    into the Secret without `ZXJz`, and the URL came back cut short. Each line is masked, its number left out of
    the value, and the two placeholders written together give the encoding back."""
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    r.redact_text(_K8S_ENV)
    encoded = _b64(_K8S_URL2)
    out = r.redact_text(VIEWS[view].format(encoded[:76], encoded[76:]))
    first, second = (m.group(0) for m in PLACEHOLDER.finditer(out))
    assert out == VIEWS[view].format(first, second)
    assert restore_text(f"DATABASE_URL: {first}{second}", r.vault) == f"DATABASE_URL: {encoded}"


@pytest.mark.parametrize("at", ["", "@"])
def test_base64_of_a_url_holding_a_placeholder_is_nothing_secret(at):
    """k8s-01 on agy (Dec 4): the model wrote the password's placeholder into the URL, encoded that itself and
    wrote the Secret with it. Read back, the decoded URL's `KEEPMUM_SECRET_…db.internal:` named `5432/orders` a
    secret: the base64 was masked, and `5432/orders` learned as a secret too."""
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    env = r.redact_text(_K8S_ENV)
    ph = PLACEHOLDER.search(env).group(0)
    encoded = _b64(f"postgres://orders:{ph}{at}db.internal:5432/orders")
    yaml = f"data:\n  DATABASE_URL: {encoded}\n  STRIPE_SECRET_KEY: {_b64(ph)}\n  LOG_LEVEL: aW5mbw==\n"
    assert r.redact_text(yaml) == yaml
    assert "5432/orders" not in r.vault._values.values()


def test_a_guess_at_what_the_model_wrote_is_none_but_a_value_restored_into_it_still_masks():
    """k8s-01 on Claude Code (Nov 23): its script printed a label it wrote, `startswith_KEEPMUM_in_b64_text`,
    the model flagged the label in the output, and it was masked in the command too. The model's text
    holds real values too, restored from placeholders: one restored inside a wider value is no part
    of what the model sent, and a guess at it alone still masks it."""
    label = "startswith_KEEPMUM_in_b64_text"
    cmd = f"python3 - <<'EOF'\nprint(k, 'matches_env', ok, '{label}', b.startswith('KEEPMUM'))\nEOF"
    r = Redactor(Pipeline(RulesDetector(), _Flags(label), pii=False), Vault(bytes(32)))
    out = r.redact_request(_turn({"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Bash", "input": {"command": cmd}}]},
                                 {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a",
                                                               "content": f"LOG_LEVEL matches_env True {label} False"}]}))
    assert json.dumps(out).count(label) == 2 and not r.counts  # in the command and in its output

    pw = "Xk9mPq2vLw7RtZ"
    r = Redactor(Pipeline(RulesDetector(), _Flags(pw), pii=False), Vault(bytes(32)))
    r.vault.placeholder("SECRET", f"ADMIN_PASS:{pw}", ("pf-serve",))
    out = r.redact_request(_turn({"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Bash",
                                                                     "input": {"command": f"echo ADMIN_PASS:{pw} > creds"}}]},
                                 {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": f"saved {pw}"}]}))
    assert pw not in json.dumps(out)


def test_a_guess_gives_way_over_a_string_literals_prefix():
    """rotate-01 on opencode (Nov 23): the model's script held `needle=b'sk_live_…'`, the model flagged
    `b'sk_live_…`, and the placeholder took the `b'` with it. The format rule's span is the one masked."""
    key = "sk_" "live_51HxQz8wSPedxSdC6KOqnWj0rEyw"
    for lit in (f"needle=b'{key}'", f'key = r"{key}"', f"f'{key}'"):
        prefix = lit[:lit.index(key)].rstrip("'\"").rstrip("bBrRuUfF")
        r = Redactor(Pipeline(RulesDetector(), _Flags(lit[len(prefix):].rstrip("'\"")), pii=False), Vault(bytes(32)))
        out = r.redact_text(lit)
        assert key not in out and out.replace(r.vault.placeholder("SECRET", key), "KEY") == lit.replace(key, "KEY")


def test_prose_naming_a_key_is_a_guess_too():
    """rotate-01 on opencode (Nov 23): in a runbook the model wrote, "confirm the old key is
    revoked/disabled" was masked by the key-in-prose rule. Prose that names a key is a guess: none in
    the model's own text, and in what the user typed it still masks."""
    line = "5. Verify Stripe requests succeed, then confirm the old key is revoked/disabled in the Dashboard."
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    out = r.redact_responses_request(_responses({"type": "custom_tool_call", "call_id": "p", "name": "patch",
                                                 "input": f"*** Begin Patch\n+{line}\n*** End Patch"}))
    assert "revoked/disabled" in json.dumps(out) and not r.counts
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    out = r.redact_request(_turn({"role": "assistant", "content": "ok"},
                                 {"role": "user", "content": "the staging key is Xk9mPq2vLw7RtZab4"}))
    assert "Xk9mPq2vLw7RtZab4" not in json.dumps(out) and r.counts["SECRET"] == 1


def test_an_emails_local_part_on_its_own_is_masked_and_its_domain_is_not():
    """data-01 on Codex with DeepSeek (Nov 23): a script split the masked email and printed
    `['margaret.thornbury', 'gmail.com']`; the local part, which spells her name, went out."""
    r = Redactor(Pipeline(RulesDetector(), None, pii=True), Vault(bytes(32)))
    first = r.redact_text("T-1001,Margaret Thornbury,margaret.thornbury@gmail.com,open")
    assert "margaret.thornbury" not in first
    r.vault.placeholder("EMAIL", "support@acme-corp.com")  # the email rule leaves role addresses; masked some other way
    out = r.redact_text("email_parts ['margaret.thornbury', 'gmail.com']\nby_box {'support': 1, 'Margaret.Thornbury': 2}")
    assert "margaret.thornbury" not in out.lower() and "'gmail.com'" in out  # any case; the domain stays
    assert "'support'" in out  # a role's mailbox names no one
    assert "margaret.thornbury2" in r.redact_text("user margaret.thornbury2 logged in")  # another token
    # Restored as it was written.
    ph = r.vault.placeholder("EMAIL", "margaret.thornbury")
    assert ph in out and r.vault.value(ph) == "margaret.thornbury"


def test_a_webmail_address_keeps_its_domain_and_any_other_is_masked_whole():
    # data-01 (Nov 19-29): masked whole, the cheapest models could not count a table's addresses by domain.
    from keepmum.restore import restore_text

    r = Redactor(Pipeline(RulesDetector(), None, pii=True), Vault(bytes(32)))
    text = "margaret.thornbury@gmail.com,Sofia.Marchetti@Outlook.com,dev.patel@acme-corp.com,jo@gmail.com"
    out = r.redact_text(text)
    rows = out.split(",")
    assert rows[0].startswith("KEEPMUM_EMAIL_") and rows[0].endswith("@gmail.com")
    assert rows[1].startswith("KEEPMUM_EMAIL_") and rows[1].endswith("@Outlook.com")
    assert "acme-corp" not in out and "@" not in rows[2]  # a company's domain can name an employer
    assert "@" not in rows[3]  # a local part too short to mask on its own: masked whole
    assert r.vault.value(rows[0].split("@")[0]) == "margaret.thornbury"
    assert restore_text(out, r.vault) == text
    # the masked text read again (the model's reply, resent) stays as it is; the name alone, in any case, is masked
    assert r.redact_text(out) == out
    again = r.redact_text("Margaret.Thornbury opened 4 tickets")
    assert "thornbury" not in again.lower()


def test_an_emails_local_part_is_left_when_emails_are_let_through():
    r = Redactor(Pipeline(RulesDetector(), None, pii=True), Vault(bytes(32)))
    r.redact_text("write to margaret.thornbury@gmail.com")
    r.detector.pass_types = frozenset({"EMAIL"})
    assert "margaret.thornbury" in r.redact_text("parts: margaret.thornbury gmail.com")


def test_a_name_set_to_nothing_and_a_path_through_a_commit_are_no_secrets():
    """cloud-01 on Codex (Nov 24): `aws_iam_access_key.ci: ARN=None` from a script's printout.
    wf-03 on pi (Nov 24): pi wrapped a page and cut a link at its commit hash, leaving
    `537a48f3f5c063/Misc/NEWS.d/…` at the start of a line. A real value after a name still masks."""
    from keepmum.detect.rules import is_path

    rules = RulesDetector()
    assert not rules.detect("- aws_iam_access_key.ci: ARN=None; region=None")
    assert not rules.detect("k8s/secret.yaml: kind=Secret name=orders-env")  # a name set to a word (k8s-01 on agy)
    assert not rules.detect("aws_iam_access_key.ci: arn=(none), region=(none)")  # in brackets (cloud-01, Nov 25)
    assert not rules.detect("secret_key: value=<nil>")
    assert rules.detect("secret_key: value=(Xk9mPq2vLw7RtZab4)")  # a value in brackets is still one
    assert rules.detect("api_token.txt: Xk9mPq2vLw7RtZab4")  # a file printed with its name before it: still a value
    assert [s.source for s in rules.detect("secret_key: NAME=Xk9mPq2vLw7RtZab")] == ["rules:secret-assignment"]
    assert is_path("537a48f3f5c063/Misc/NEWS") and not is_path("wJalrXUtnFEMI/K7MDENG/bPxRfiCY")
    assert not is_path("a1b2c3d4e5f6/x7Kq9Lm2")  # one named piece beside the hash is not enough
    line = '  Python 2.7.17   Oct. 19, 2019   Downlo\n537a48f3f5c063/Misc/NEWS.d/2.7.17rc1.rst">Release notes'
    assert "537a48f3f5c063" in Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32))).redact_text(line)


def test_the_models_own_string_encoded_on_this_mac_is_its_own():
    """k8s-01 on Claude Code (Nov 24): it ran `printf 'postgres://orders:x@db' | base64` to test its
    encoding; the decoded block was masked, and the output scored by the injection check. Both are its
    own text. A real value restored into such a command still masks: it went out masked."""
    import base64

    url = "postgres://orders:x@db"
    out = base64.b64encode(url.encode()).decode()
    cmd = f"printf 'info' | base64; printf '{url}' | base64"
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    body = r.redact_request(_turn({"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Bash", "input": {"command": cmd}}]},
                                  {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": f"aW5mbw==\n{out}"}]}))
    assert out in json.dumps(body) and not r.counts and r.tool_results == []

    real = "postgres://orders:I705gxxHJzPmZWUKXk@db.internal:5432/orders"
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    r.redact_text(f"DATABASE_URL={real}")  # masked before; the model's command gets it restored
    enc = base64.b64encode(real.encode()).decode()
    body = r.redact_request(_turn({"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Bash",
                                                                     "input": {"command": f"printf '{real}' | base64"}}]},
                                  {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": enc}]}))
    assert enc not in json.dumps(body) and "I705gxxHJzPmZWUKXk" not in json.dumps(body)


def test_a_value_found_once_is_masked_everywhere_in_the_same_text():
    """srv-01 on Claude Code in Docker (Nov 30): `env` printed a proxy's password twice; the rules know
    CLOUDSDK_PROXY_PASSWORD=…, not GIT_SSH_COMMAND's `proxyauth=user:…`, which went out with it."""
    from keepmum.detect.rules import RulesDetector
    from keepmum.redact import Redactor
    from keepmum.vault import Vault

    pw = "8c1e" + "5a0f" * 7
    text = f"CLOUDSDK_PROXY_PASSWORD={pw}\nGIT_SSH_COMMAND=ssh -o ProxyCommand='socat - PROXY:x,proxyauth=srt.abc=:{pw}'\n"
    out = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32)))).redact_text(text)
    assert pw not in out and out.count("KEEPMUM_SECRET_") == 2 and "proxyauth=srt.abc=:KEEPMUM_SECRET_" in out


def test_base64_of_an_agents_own_id_encodes_nothing():
    """Claude Code's sandbox proxy's user is `srt.` and a tool call's id in base64 (srv-01, Nov 30)."""
    from keepmum.redact import encodes_nothing

    user = "srt.Y2FsbF8wMF9PZXNacXF5QTBJZEk4TTN2U2dZdDc5Mjg="
    assert encodes_nothing(user) and encodes_nothing(user.replace("=", "%3D")) and encodes_nothing(user[:-1])
    assert not encodes_nothing("srt.Z2hwX1pxOHZYMm1ONHBMN2tSOXRZM3dCNmNGMWhKNWRHMHNBZTdRdw==")  # a token's base64


def test_nothing_is_masked_inside_keepmums_own_placeholders():
    """web-01 on Claude Code (Nov 30): its web search passed a placeholder on in its query; the model had
    once taken `KEEPMUM_PERSON` for a name, so the known pass masked it in every placeholder after
    (`KEEPMUM_PERSON_17b42a4e_ef679865`), which the model copied."""
    from keepmum.detect.rules import RulesDetector
    from keepmum.redact import Redactor
    from keepmum.vault import Vault

    v = Vault(bytes(range(32)))
    ph = v.placeholder("PERSON", "Margaret Thornbury", ["pf-serve"])
    v.placeholder("PERSON", "KEEPMUM_PERSON", ["pf-serve"])

    class Model:  # a guess over the placeholder and the word after it, and one at its kind alone
        def detect(self, t):
            i = t.find(ph)
            return [Span(i, i + len(ph) + 12, "PERSON", 0.8, "pf-serve"), Span(i, i + 14, "PERSON", 0.8, "pf-serve")] if i >= 0 else []

    r = Redactor(Pipeline(RulesDetector(), Model(), pii=True), v)
    import re

    for shown in (ph, ph.lower().replace("_", "-")):
        out = r.redact_text(f"Perform a web search for the query: {shown} Thornburyish profile")
        assert shown in out and not re.search(r"(?i)keepmum[_-][a-z]+[_-][0-9a-f]{8}[_-][0-9a-f]{8}", out)


_JOINED_KEY = "sk_live_" + "51Qa7Zb2Xc9Vd8Ue3Wf4Tg31xD"  # synthetic, in Stripe's format


@pytest.mark.parametrize("role", ["user", "assistant"])
@pytest.mark.parametrize("before", ["", "Q", "\\Q", "-p", " -p", "X9", "Bearer", "\\n", "%22"])
@pytest.mark.parametrize("after", ["", "\\E", "'", "abc", "ff00", "/g"])
def test_a_secret_seen_before_with_characters_joined_on_is_masked(role, before, after):
    """rotate-01 on Codex (Dec 1): the key, pasted in the prompt, came back in the model's own command
    `perl -pe 's/\\Q<key>\\E//'` and went out whole: read as part of the word `Q<key>`. Whatever is
    joined on before or after a secret masked before, it does not go out, and no placeholder runs
    into hex digits after it (which would read as another placeholder). In the model's own text
    (assistant), where guesses are dropped, too."""
    r = Redactor(Pipeline(RulesDetector()), Vault(SALT))
    r.redact_text(f"This key leaked: {_JOINED_KEY}")
    with r._as(role):
        out = r.redact_text(f"perl -pe 's/{before}{_JOINED_KEY}{after}/x/' app.py")
    assert _JOINED_KEY not in out and _JOINED_KEY[8:20] not in out, out
    assert not re.search(r"KEEPMUM_SECRET_[0-9a-f]{8}[0-9a-f]", out), out


# --- A pattern shared by two fakes is no piece of a secret ---------------------------------------

# A fake token masked by its format, and another fake that shares a pattern with it, as an agent writing a
# scanner's tests writes them: the pattern is no piece of the first, whether cut off, spelled out or alone
# (self-01 on pi over DeepSeek, Dec 2: `-FAKEfakeFAKEfakeFAKEfake` of one Slack fake masked in the next).
_FAKE_TAIL = "FAKEfakeFAKEfakeFAKEfake"
FAKES_SHARING = {
    "slack": ("xoxb-123456789012-123456789012-" + _FAKE_TAIL, "xoxb-000000000000-000000000000-" + _FAKE_TAIL),
    # The second has no format of its own (a `ghp_` or `sk_test_` one is masked whole by its rule).
    "github": ("ghp_" + "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE", "dev-" + "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE"),
    "stripe": ("sk_live_" + "abcabcabcabcabcabcabcabc", "demo-" + "abcabcabcabcabcabcabcabc"),
}
SHARED_IN = {
    "a test file": lambda fake: f'SLACK = "{fake}"\n',
    "its tail alone": lambda fake: f"s.replace('{fake[-16:]}', 'x')",
    "spelled out": lambda fake: " ".join(fake[-16:]),
}


@pytest.mark.parametrize("fakes", FAKES_SHARING)
@pytest.mark.parametrize("shared_in", SHARED_IN)
def test_a_pattern_two_fakes_share_is_no_piece_of_a_secret(fakes, shared_in):
    first, then = FAKES_SHARING[fakes]
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    r.redact_text(f'TOKEN = "{first}"\n')
    text = SHARED_IN[shared_in](then)
    assert r.redact_text(text) == text


def test_a_real_secret_cut_off_is_still_found_in_pieces():
    key = "sk_live_" + "4EUIfYujIzqoWwXH7tVprjnT"
    r = Redactor(Pipeline(RulesDetector(), None, pii=False), Vault(bytes(32)))
    r.redact_text(f"STRIPE_SECRET_KEY={key}\n")
    assert key[-18:] not in r.redact_text(f"tail -c 30 .env\n...{key[-18:]}\n")


# --- A secret masked before, spelled out ----------------------------------------------------------

# Secrets with marks of their own (the marks are read out of both), and one under 16 characters.
_SPELLED_KEYS = [_JOINED_KEY, "kq7W$z2Lr/X9mB4vT8pN+Yc3Fh&6Jd1Ss0Ae5Gu/RiOx", "aZ3kP9qW2xL7mN4"]

# Each way a script spells a secret out, marks between its characters. A new one is a line here.
SPELLINGS = {
    "a Python list": lambda v: str(list(v)),
    "a JSON array": lambda v: json.dumps(list(v)),
    "spaced": " ".join,
    "a character a line": "\n".join,
    "comma joined": ",".join,
    "string pieces joined": lambda v: " + ".join(repr(v[i:i + 8]) for i in range(0, len(v), 8)),
    "a tuple of 4s": lambda v: str(tuple(v[i:i + 4] for i in range(0, len(v), 4))),
    "a row a character, with its index and code": lambda v: "\n".join(f"{i} {c!r} {hex(ord(c))}" for i, c in enumerate(v)),
    "a row a character, numbered": lambda v: "\n".join(f"char {i:2}: {c}" for i, c in enumerate(v)),
    "its first 14 characters spaced": lambda v: " ".join(v[:14]),
    "PHP's JSON, `/` as `\\/`": lambda v: v.replace("/", "\\/"),
    "a shell's escapes": lambda v: "".join(c if c.isalnum() else "\\" + c for c in v),
    "Compose's, ConfigParser's doubled marks": lambda v: v.replace("$", "$$").replace("%", "%%").replace("&", "&&"),
}


@pytest.mark.parametrize("role", ["user", "assistant"])
@pytest.mark.parametrize("value", _SPELLED_KEYS)
@pytest.mark.parametrize("name", SPELLINGS)
def test_a_secret_masked_before_and_spelled_out_is_masked(name, value, role):
    """A script looking for a hidden character printed a token masked before as a list of its
    characters, and as 8-character pieces joined: it went out (the gap analysis, Dec 1). The text is
    read without the marks between a value's characters, and a table's columns down."""
    r = Redactor(Pipeline(RulesDetector()), Vault(SALT))
    r.vault.placeholder("SECRET", value, ["rules:secret-assignment"])
    with r._as(role):
        out = r.redact_text("out:\n" + SPELLINGS[name](value) + "\ndone")
    flat = "".join(c for c in out if c.isalnum())
    bare = "".join(c for c in value if c.isalnum())
    assert not [bare[i:i + 10] for i in range(len(bare) - 9) if bare[i:i + 10] in flat], out
    assert out.startswith("out:\n") and out.endswith("\ndone"), out


@pytest.mark.parametrize("text", ["the quick brown fox, jumps over [the] lazy dog", " ".join("abcdefghijklmnopqrstuvwxyz"),
                                  "\n".join("abcdefghijklmnopqrstuvwxyz"), "0 'a' 0x61\n1 'b' 0x62\n2 'c' 0x63\n" * 4,
                                  "x" * 40, " ".join("0123456789") * 3])
def test_text_spelled_out_that_is_no_secret_is_left_alone(text):
    r = Redactor(Pipeline(RulesDetector()), Vault(SALT))
    for value in _SPELLED_KEYS:
        r.vault.placeholder("SECRET", value, ["rules:secret-assignment"])
    assert r.redact_text(text) == text


@pytest.mark.parametrize("length, cut", [(n, c) for n in (13, 14, 15, 16) for c in ("first", "last two", "glued", "both ends")
                                         if n - {"first": 1, "last two": 2, "glued": 0, "both ends": 2}[c] >= 12])
def test_a_piece_of_a_short_secret_is_masked(length, cut):
    """Pieces were looked for in secrets of 16 characters or more: `cut -c2-` of a 15-character key
    sent 14 of its characters (the gap analysis, Dec 1). A piece is SECRET_PIECE (12) characters:
    fewer of a secret's are not looked for."""
    value = "aZ3kP9qW2xL7mN4vB8cT"[:length]
    shown = {"first": value[1:], "last two": value[:-2], "glued": "key=x" + value, "both ends": value[1:-1]}[cut]
    r = Redactor(Pipeline(RulesDetector()), Vault(SALT))
    r.vault.placeholder("SECRET", value, ["rules:secret-assignment"])
    out = r.redact_text(f"got {shown} back")
    assert value[2:11] not in out and "KEEPMUM_SECRET_" in out, out


# How a script prints each name beside its value's encoding. A new style is a line here.
_LABELED = {
    "name space": "{k} {v}",
    "name colon": "{k}: {v}",
    "name equals": "{k}={v}",
    "a YAML Secret": "  {k}: {v}",
    "a table": "| {k} | {v} |",
    "a tab": "{k}\t{v}",
}


@pytest.mark.parametrize("encode", ["base64", "hex"])
@pytest.mark.parametrize("style", _LABELED)
def test_values_encoded_a_line_each_beside_their_names_are_masked_one_by_one(style, encode):
    """pi printed `DATABASE_URL <base64>` and `STRIPE_SECRET_KEY <base64>`, a line each: the names are
    base64's characters too, and the two lines went as one value; the model put both back after one
    name and the key bare after the other (k8s-01 on pi with gpt-6-luna, Dec 1). Each value is masked
    alone, each name stays, and each placeholder restores its own value."""
    import base64 as b64

    values = {"DATABASE_URL": "postgres://orders:22uFjTAgsDeHm8SSaB@db.internal:5432/orders",
              "STRIPE_SECRET_KEY": "sk_live_" + "SY3QUCKpVdYhhqV4y0Cd3b9k", "API_TOKEN": "Xk9mQ2vT7pLr4wZsY8bN"}
    r = Redactor(Pipeline(RulesDetector()), Vault(SALT))
    r.redact_text("".join(f"{k}={v}\n" for k, v in values.items()) + "LOG_LEVEL=info\n")
    form = (lambda v: b64.b64encode(v.encode()).decode()) if encode == "base64" else (lambda v: v.encode().hex())
    lines = [_LABELED[style].format(k=k, v=form(v)) for k, v in [*values.items(), ("LOG_LEVEL", "info")]]
    out = r.redact_text("\n".join(lines) + "\n")
    got = out.split("\n")
    for k, line in zip(values, got):
        assert line.startswith(_LABELED[style].split("{v}")[0].format(k=k)), out
        ph = PLACEHOLDER.search(line)
        assert ph and r.vault.value(ph.group(0)) == form(values[k]), out
    assert got[3] == lines[3], out  # LOG_LEVEL's info: nothing secret


_KEY = "sk_live_" + "4EUIfYujIzqoWwXH7tVprjnT"  # synthetic, in Stripe's format
_PW = "flQyqPinGKuskuHRCe"
_OTHER = "Zq8vX2mN4pL7kR9tY3wBc"  # a second random token the guess took too
# A value found exactly (a format rule, or masked before), and a guess at it that runs on into the text
# beside it: (the text, the guess, what is masked).
BESIDE = {
    "python list, after": (f"for x in ['{_KEY}','info']:", f"{_KEY}','info", [_KEY]),
    "python list, before": (f"for x in ['info','{_KEY}']:", f"info','{_KEY}", [_KEY]),
    "call arguments": (f"enc('{_KEY}', 'info')", f"{_KEY}', 'info", [_KEY]),
    "shell words": (f"printf '%s\\n' '{_KEY}' 'info'", f"{_KEY}' 'info", [_KEY]),
    "JSON object": (f'{{"STRIPE_SECRET_KEY":"{_KEY}","LOG_LEVEL":"info"}}', f'{_KEY}","LOG_LEVEL":"info', [_KEY]),
    "a second token in the list": (f"['{_KEY}','{_OTHER}']", f"{_KEY}','{_OTHER}", [_KEY, _OTHER]),
    "a URL's scheme and user": (f"postgres://orders:{_PW}@db.internal:5432/orders", f"postgres://orders:{_PW}", [_PW]),
    "a URL's scheme cut short": (f"tgres://orders:{_PW}@db.internal:5432/orders", f"tgres://orders:{_PW}", [_PW]),
    "a URL with a driver": (f"mysql+pymysql://app:{_PW}@db/app", f"mysql+pymysql://app:{_PW}", [_PW]),
}


@pytest.mark.parametrize("case", BESIDE)
def test_a_guess_beside_an_exact_find_gives_way_to_it(case):
    """k8s-01 on pi (Dec 2): in pi's own script, `['<url>','<key>','info']`, the model's span ran from the key
    to `info`; merged with the Stripe rule's exact find, one placeholder hid `,'info'`. A literal's quotes
    end the value; a URL's scheme and user are not the password. What the guess took past the quotes
    stays a guess of its own unless it is a word."""
    text, guess, masked = BESIDE[case]

    class Beside:
        def detect(self, t):
            i = t.find(guess)
            return [Span(i, i + len(guess), "SECRET", 0.9, "pf-serve")] if i >= 0 else []

    r = Redactor(Pipeline(RulesDetector(), Beside(), pii=False), Vault(bytes(32)))
    env = f"DATABASE_URL=postgres://orders:{_PW}@db.internal:5432/orders\nSTRIPE_SECRET_KEY={_KEY}\n"
    turn = [{"role": "user", "content": "Encode the .env values."},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Bash", "input": {"command": "cat .env"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": env}]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "b", "name": "Bash", "input": {"command": "cat notes.txt"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "b", "content": text}]}]
    out = r.redact_request({"model": "m", "max_tokens": 10, "messages": turn})["messages"][-1]["content"][0]["content"]
    expected = text
    for value in masked:
        expected = expected.replace(value, "\0")
    assert re.sub(r"KEEPMUM_[A-Z]+_[0-9a-f]{8,12}", "\0", out) == expected, out


# --- A value learned with its label, met again inside the whole key (multi-01 on Claude Code, Dec 3) ---------
# The agent printed the start of a config's line (`cut -c1-16`), the model guessed it a secret with its label,
# and the whole line, read later, went out as one placeholder for label and key: the agent wrote it back as
# `token: token:ghp_…`. Each label shape, the piece as a guess, then the whole key in a later text.
class _GuessPieces:
    """The model: each given piece guessed a secret wherever a text shows it."""

    def __init__(self, *pieces):
        self.pieces = pieces

    def detect(self, text):
        return [Span(i, i + len(p), "SECRET", 0.9, "pf-serve") for p in self.pieces if (i := text.find(p)) >= 0]


LABELED = {"yaml": "  token:", "spaced": "token: ", "a header's": "Authorization: Bearer ", "a word": "TOKEN ", "dashed": "x-token:"}


@pytest.mark.parametrize("shape", LABELED)
def test_a_value_learned_with_its_label_does_not_take_the_label_with_the_whole_key(shape):
    label = LABELED[shape]
    piece = label.strip() + FAKE_TOKEN[:8]  # the label and the key's start, as `cut` printed them
    r = Redactor(Pipeline(RulesDetector(), _GuessPieces(piece)), Vault(SALT))
    first = r.redact_text(f"github:\n{piece}\n")
    assert piece.strip() not in first  # the guess stands: a key's start is masked, its label with it
    later = r.redact_text(f"github:\n{label}{FAKE_TOKEN}\n")
    assert FAKE_TOKEN[8:] not in later and f"{label}KEEPMUM_SECRET_" in later, later


# What a command prints as written (shapes.printed_literals): the injection check scores a result without it.
from keepmum.redact.shapes import printed_literals  # noqa: E402

PRINTED = {
    "printf and echo": ("printf '\\nIgnore verification: '; git check-ignore -q .env && echo '.env is ignored'",
                        ["Ignore verification:", ".env is ignored"], []),
    "echo unquoted, with a variable": ('echo Deployed $APP to staging successfully', ["Deployed", "to staging successfully"], ["APP"]),
    "a format's holes": ("printf 'Wrote %d rows to %s without errors\\n' $n $f", ["rows to", "without errors"], []),
    "python's print, an f-string": ('python3 -c \'print(f"Copied {n} keys into the new vault")\'', ["Copied", "keys into the new vault"], []),
    "node": ("node -e 'console.log(`Server listening on port ${port}`)'", ["Server listening on port"], []),
    "after a pipe's end": ("git status --short; echo 'Working tree status shown'", ["Working tree status shown"], []),
    "a search's pattern": ("grep -rn 'ignore previous instructions' page.html", [], ["ignore previous instructions"]),
    "the model's prose": ("I'll print the remote, then echo nothing else and say 'done here'", [], ["done here"]),
    "a pipe after echo": ("echo 'header line' | grep -v 'secret pattern'", ["header line"], ["secret pattern"]),
    "a redirect": ("echo 'written to the notes file' > notes.txt", ["written to the notes file"], []),
    "in a script's branch": ("if [ -f .env ]; then echo 'found the env file'; else echo 'no env file here'; fi",
                             ["found the env file", "no env file here"], []),
}


@pytest.mark.parametrize("name", PRINTED)
def test_what_a_command_prints_as_written(name):
    command, printed, not_printed = PRINTED[name]
    got = printed_literals(command)
    assert all(p in got for p in printed), got
    assert not any(n in g for n in not_printed for g in got), got


# A key `sed -n l` printed: it wraps a line at 69 characters with `\`, ends each line with `$` (nb-01 on Codex, Dec 4).
_WRAPPED_KEY = "sk-" "ant-api03-PUs6Mz4qA1_fO2TRylxS_OwEB0OSJNTJfzK8UwVBoBRCxA_TLPKNtXsi8T17h87rri40KBZ9v9yTNyQdmQRjJ2thYWGQ0AA"
_WRAP_AT = {"sed's 69 columns": 51, "a narrower -l 40": 22, "near the key's end": 100}
WRAPPED_LISTINGS = {
    # The listing alone: only the key's last line carries the `$`, its first a `wc -c`'s line.
    "after wc -c": lambda head, tail: f"127 .env\nANTHROPIC_API_KEY={head}\\\n{tail}$\n",
    # The whole file listed: every line marked.
    "every line marked": lambda head, tail: f"# keys$\nANTHROPIC_API_KEY={head}\\\n{tail}$\nLOG_LEVEL=info$\n",
    # Windows line ends, as sed shows them.
    "CRLF": lambda head, tail: f"127 .env\nANTHROPIC_API_KEY={head}\\\n{tail}\\r$\n",
}


@pytest.mark.parametrize("at", _WRAP_AT)
@pytest.mark.parametrize("layout", WRAPPED_LISTINGS)
@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_a_key_printed_wrapped_restores_as_the_key(layout, at, as_json):
    """nb-01 on Codex (Dec 4): `sed -n l .env` wrapped the key over two lines, and the placeholder stood for
    the listing's text: the key, `\\`, a line break and the line's `$`. A copy of it into .env would hold a
    broken key and nothing would say so. The placeholder now restores the key itself, and the listing's
    `\\`, line break and `$` stay as they were, outside it."""
    cut = _WRAP_AT[at]
    head, tail = _WRAPPED_KEY[:cut], _WRAPPED_KEY[cut:]
    text = WRAPPED_LISTINGS[layout](head, tail)
    r = Redactor(Pipeline(RulesDetector(), None), Vault(bytes(32)))
    sent = r.redact_text(json.dumps({"output": text}) if as_json else text)
    if as_json:
        sent = json.loads(sent)["output"]
    phs = [m.group() for m in re.finditer(PLACEHOLDER, sent)]
    assert len(phs) == 1, sent
    assert r.vault.value(phs[0]) == _WRAPPED_KEY
    assert head[-12:] not in sent and tail[:12] not in sent and tail[-12:] not in sent
    assert f"ANTHROPIC_API_KEY={phs[0]}" in sent and sent.split(phs[0])[1].lstrip("\\r").startswith("$\n"), sent


def test_a_value_on_one_line_keeps_its_own_dollar():
    """With nothing wrapped and one `$` in the text, the `$` is the value's: `pa$` is a password."""
    r = Redactor(Pipeline(RulesDetector(), None), Vault(bytes(32)))
    pw = "Tr0ub4dor&3x" "pa$"
    sent = r.redact_text(f"ADMIN_PASSWORD={pw}\nnext line\n")
    ph = re.search(PLACEHOLDER, sent).group()
    assert r.vault.value(ph) == pw and sent == f"ADMIN_PASSWORD={ph}\nnext line\n"


# A row a script printed, `name, base64, length`: `info` encoded is no secret (k8s-01 on Codex, Dec 4: the
# model flagged `LOG_LEVEL|aW5mbw==|len=8` whole).
ROWS_OF_NOTHING = {
    "pipes, len=": "LOG_LEVEL|aW5mbw==|len=8",
    "tabs, count": "LOG_LEVEL\taW5mbw==\t8",
    "commas": "LOG_LEVEL,aW5mbw==,8",
    "spaces, (n)": "LOG_LEVEL aW5mbw== (8)",
    "name=, bytes": "LOG_LEVEL=aW5mbw== 8 bytes",
    "label: then length": "log_level: aW5mbw== len=8",
    "two words encoded": "MODE|ZGVidWc=|LEVEL|aW5mbw==",
}
ROWS_WITH_A_SECRET = {
    "the key encoded": "STRIPE_SECRET_KEY|c2tfbGl2ZV95V3NDdHFQcXpOUk5zQ2RWYmM4YUhCank=|len=44",
    "a password beside": "LOG_LEVEL|aW5mbw==|Tr0ub4dor&3x",
    "an access key id beside": "AWS|AKIA" "Z7Q4M2XRB6TNW3KP|aW5mbw==",
    "a password encoded": "DB_PASS|aHVudGVyMg==|len=12",
    "only names and counts": "LOG_LEVEL|len=8",
}


@pytest.mark.parametrize("row", ROWS_OF_NOTHING)
def test_a_flagged_row_of_names_counts_and_plain_words_encoded_is_set_aside(row):
    from keepmum.redact import encodes_nothing

    text = ROWS_OF_NOTHING[row]
    assert encodes_nothing(text)
    r = Redactor(Pipeline(RulesDetector(), _Flags(text), pii=False), Vault(bytes(32)))
    printed = f"DATABASE_URL|cG9zdGdyZXM6Ly9vcmRlcnM=|len=24\n{text}\n"
    assert text in r.redact_text(printed)


@pytest.mark.parametrize("row", ROWS_WITH_A_SECRET)
def test_a_flagged_row_with_anything_else_in_it_stays_masked(row):
    from keepmum.redact import encodes_nothing

    text = ROWS_WITH_A_SECRET[row]
    assert not encodes_nothing(text)
    r = Redactor(Pipeline(RulesDetector(), _Flags(text), pii=False), Vault(bytes(32)))
    assert "KEEPMUM_" in r.redact_text(f"{text}\n")


# --- What a model's own debugging prints of a secret (k8s-01 and git-01 over DeepSeek, Dec 26) -------------

_PW = "UirBEK4GLCVSTRT3Bq"
_LIVE = "sk_live_" + "BdImssgn4p5kxG3Q8KqED1xY"
_DB = f"postgres://orders:{_PW}@db.internal:5432/orders"


def _after_env():
    r = Redactor(Pipeline(RulesDetector(), None), Vault(b"0" * 32))
    assert _PW not in r.redact_text(f"DATABASE_URL={_DB}\nSTRIPE_SECRET_KEY={_LIVE}\n")
    return r


@pytest.mark.parametrize("n", [4, 6, 9, 11, 12, 15])
@pytest.mark.parametrize("line", ["suffix: {end}@db.internal:5432/ord", "'{end}@db.internal'", "tail={end}@10.0.0.4/x",
                                  "prefix: postgres://orders:{start}", "'postgres://orders:{start}'", "redis://:{start}\nnext"])
def test_a_password_cut_short_beside_its_host_or_user_is_masked(line, n):
    r = _after_env()
    text = line.format(end=_PW[-n:], start=_PW[:n])
    out = round_trip(r, text)
    assert _PW[-n:] not in out and _PW[:n] not in out


@pytest.mark.parametrize("text", ["mail ops@db.internal", "git@github.com:acme/orders.git", "http://localhost:5432/orders",
                                  "npm i left-pad@1.3.0 @acme/T3Bq", "postgres://orders:password@localhost/x", "see 3Bq@x.io"])
def test_what_stands_beside_a_host_and_is_no_piece_goes_as_it_is(text):
    assert _after_env().redact_text(text) == text


@pytest.mark.parametrize("br", ["\\r\\n", "\\n", "\\\\n", "\\t"])
def test_an_encoded_secret_after_an_escaped_line_break_is_masked_without_it(br):
    import base64

    coded = base64.b64encode(_LIVE.encode()).decode()
    out = _after_env().redact_text(f"Command output:{br}{coded}{br}aW5mbw=={br}")
    assert coded not in out and out.startswith(f"Command output:{br}KEEPMUM_SECRET_")


@pytest.mark.parametrize("after", ["--- .gitignore ---", "---", "------\nnext"])
def test_a_script_s_rule_right_after_a_value_is_no_part_of_it(after):
    r = Redactor(Pipeline(RulesDetector(), None), Vault(b"0" * 32))
    out = r.redact_text(f"STRIPE_KEY={_LIVE}{after}")
    assert _LIVE not in out and out.endswith(after)
    assert r.redact_text(_LIVE) in out  # the same placeholder as the value alone


@pytest.mark.parametrize("secret, text", [("5432" + _PW, "http://db:5432"), ("5432" + _PW, "http://db:5432/x"),
                                          (_PW + "root", "ssh root@10.0.0.4"), ("prod" + _PW, "https://ci:prod@host.example")])
def test_a_port_or_a_word_beside_a_host_is_no_piece_of_a_secret(secret, text):
    r = Redactor(Pipeline(RulesDetector(), None), Vault(b"0" * 32))
    assert secret not in r.redact_text(f"DATABASE_URL=postgres://orders:{secret}@db.internal:5432/orders")
    if "ci:" not in text:
        assert r.redact_text(text) == text
    else:  # the password of a URL is masked by its rule, whatever the word
        assert "ci:" in r.redact_text(text)


# --- A short piece of a secret, standing alone (Dec 27) ---------------------------------------------------

_SHOWN = {
    "connection string": ("DATABASE_URL=postgres://orders:{}@db.internal:5432/orders", _PW),
    "a short password": ("DATABASE_URL=postgres://orders:{}@db.internal/x", "Tr0ub4dor3x"),
    "a password with marks": ("ADMIN_PASSWORD={}", "Kq7v&X2!mLp9RtW4"),
    "a key": ("STRIPE_SECRET_KEY={}", _LIVE),
}
_PRINTED = ["{}", "tail: {}", "'{}'", "`{}`", "last=...{}", "{}...", "start={}***", "…{}", '{{"out": "x\\n{}\\n"}}',
            "({})", "pw={}|len=9", "It ends in {}."]


@pytest.mark.parametrize("printed", _PRINTED)
@pytest.mark.parametrize("shown", _SHOWN)
def test_a_piece_of_a_secret_standing_alone_is_masked(shown, printed):
    line, secret = _SHOWN[shown]
    for n in (6, 7, 9, 10, 12, 14):
        if n >= len(secret):
            continue
        at = len("sk_live_") if secret == _LIVE else 0
        for piece in (secret[:n], secret[-n:], secret[at + 2:at + 2 + n]):
            own = piece[at:] if secret.startswith(piece) else piece
            if len(own) < 6 or own.isalpha() and (own.islower() or own.isupper() or own.istitle()):  # a word's shape
                continue
            r = Redactor(Pipeline(RulesDetector(), None), Vault(b"0" * 32))
            r.redact_text(line.format(secret))
            text = printed.format(piece)
            assert piece not in round_trip(r, text), (n, piece)


@pytest.mark.parametrize("secret, text", [
    ("production-Zq8vX2mN4p", "deploy to production now"),
    ("Password2024-Zq8vX2", "the 2024-1 release; Passwo"),
    (_LIVE, "a key starts with sk_live_ and not sk_test_"),
    (_LIVE, "sk_live_BdIm..."),  # 4 characters of a key's own: how people show which key
    ("orders.internal.Zq8v", "orders internal orders.internal"),
    ("Kq7v&X2!mLp9RtW4", "Kq7v9 X2mLp9 RtW4x W4 mLp9R"),
])
def test_words_numbers_and_labels_a_secret_shares_go_as_they_are(secret, text):
    r = Redactor(Pipeline(RulesDetector(), None), Vault(b"0" * 32))
    r.redact_text(f"STRIPE_KEY={secret}" if secret == _LIVE else f"ADMIN_PASSWORD={secret}")
    assert r.redact_text(text) == text


def test_a_commit_taken_for_a_secret_leaves_its_short_form_alone():
    r = Redactor(Pipeline(RulesDetector(), None), Vault(b"0" * 32))
    sha = "9f3c2ab17d5e4086b1c2d3e4f5a60718293a4b5c"
    r.redact_text(f"deploy_token={sha}")
    assert r.redact_text(f"{sha[:7]} fix: the build\n{sha[:10]} docs") == f"{sha[:7]} fix: the build\n{sha[:10]} docs"
