import json

import pytest

from keepmum.detect import Span
from keepmum.detect.merge import merge
from keepmum.detect.pipeline import Pipeline
from keepmum.detect.rules import RulesDetector, iban_valid, luhn_valid

# Synthetic values only: random strings in provider formats, never real credentials.
FAKE_GITHUB = "ghp_" + "Zq8vX2mN4pL7kR9tY3wB6cF1hJ5dG0sAe7Qw"
FAKE_AWS = "AKIA" + "QX7Z3M5N2P4R6T7V"


@pytest.fixture(scope="module")
def rules():
    return RulesDetector()


def values(text, spans):
    return [text[s.start : s.end] for s in spans]


def test_provider_keys(rules):
    text = f"export GITHUB_TOKEN={FAKE_GITHUB}\naws_access_key_id = {FAKE_AWS}\n"
    assert set(values(text, rules.detect(text))) >= {FAKE_GITHUB, FAKE_AWS}


def test_connection_string_marks_only_the_password(rules):
    text = "DATABASE_URL=postgres://app:Zx81!kq_pLm@db.internal:5432/orders"
    assert values(text, [s for s in rules.detect(text) if s.source.endswith("connection-string-password")]) == ["Zx81!kq_pLm"]


@pytest.mark.parametrize("text", [
    "aws_access_key_id = AKIAIOSFODNN7EXAMPLE",  # documented example
    "api_key = os.environ[\"OPENAI_API_KEY\"]",
    "STRIPE_SECRET_KEY=${STRIPE_SECRET_KEY}",
    "DB_PASSWORD=changeme",
    # The stand-in a local model server's docs give for a key it does not check (wf-01 on pi, Dec 26).
    '"apiKey": "ollama",',
    'OPENAI_API_KEY=ollama',
    'api_key="EMPTY"',
    'api_key: lm-studio',
    'api_key="sk-no-key-required"',
    'apiKey: "not-needed"',
    "SLACK_BOT_TOKEN=xoxb-your-token",
    "password: string;",
    "MAX_TOKENS = 4096",
    "postgres://user:password@localhost:5432/mydb",
    "KEEPMUM_SECRET_7f3a9c2e appears in a later turn",
    '"integrity": "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg=="',
    "len(tok.encode(text, add_special_tokens=False))",  # a keyword argument, closed by brackets
    "secret_ref = None]",
])
def test_hard_negatives(rules, text):
    assert rules.detect(text) == []


# How a card number is written, and digits in other groups that happen to pass Luhn (one in ten do).
def _card(head: str, n: int) -> str:
    """head, digits after it, and the Luhn check digit: n digits."""
    body = head + "3141592653589793"[:n - 1 - len(head)]
    return next(body + d for d in "0123456789" if luhn_valid(body + d))


def _grouped(digits: str, sizes, sep: str = " ") -> str:
    out, at = [], 0
    for n in sizes:
        out.append(digits[at:at + n])
        at += n
    return sep.join(out)


_MC, _AMEX, _VISA19 = _card("52", 16), _card("37", 15), _card("4", 19)
CARD_SPELLINGS = [_MC, _grouped(_MC, (4, 4, 4, 4)), _grouped(_MC, (4, 4, 4, 4), "-"), _grouped(_AMEX, (4, 6, 5)),
                  _grouped(_VISA19, (4, 4, 4, 4, 3))]
NOT_CARDS = ["345 267 262 345 217 221",  # `od -c` of 已发 (i18n-01 on Claude Code, Dec 1)
             _grouped(_MC, (2,) * 8), _grouped(_MC, (3, 3, 3, 3, 4)), _grouped(_MC, (4, 4), " ") + "-" + _grouped(_MC[8:], (4, 4)),
             " ".join(_MC)]


@pytest.mark.parametrize("text", CARD_SPELLINGS)
def test_a_card_number_written_as_cards_are_is_found(text):
    rules = RulesDetector()
    line = f"card: {text}\n"
    assert [line[s.start:s.end] for s in rules.detect(line) if "luhn" in s.source] == [text]


@pytest.mark.parametrize("text", NOT_CARDS)
def test_luhn_valid_digits_in_other_groups_are_no_card(text):
    assert luhn_valid(text.replace(" ", "").replace("-", ""))
    rules = RulesDetector()
    assert not [s for s in rules.detect(f"bytes: {text}\n") if "luhn" in s.source]


# Luhn-valid digits as bytes in hex: a dump's groups, or a piece of one hex run.
_G = _grouped(_MC, (4, 4, 4, 4))
IN_HEX = {
    "xxd, mid-row (i18n-01 on pi, Dec 2)": '00000000: 2253 6561 7263 6820 7072 6f64 7563 7473  "Search products\n',
    "xxd, row's end": f"00000010: 7065 6422 3a20 22ef {_G}  ped\": ........\n",
    "xxd, a short last row": f"00000020: {_G}                     ........\n",
    "groups on, no offset": f"6f6e {_G} a7c3\n",
    "xxd -p": f"8fab{_MC}ce91\n",
    "a hex token after a letter": f"sha a{_MC}\n",
}
CARDS_BESIDE_HEX = [f"card {_G} exp 04/29\n", f"0000000 card {_G}\n", f"Invoice 12345: {_G}\n", f"card:{_MC}\n",
                    f"card {_G}, 2029\n", f"card #{_MC} ok\n"]


@pytest.mark.parametrize("text", IN_HEX.values(), ids=IN_HEX.keys())
def test_luhn_valid_hex_bytes_are_no_card(text):
    assert not [text[s.start:s.end] for s in RulesDetector().detect(text) if "luhn" in s.source]


@pytest.mark.parametrize("text", CARDS_BESIDE_HEX)
def test_a_card_beside_other_digits_or_hex_is_still_found(text):
    assert [s for s in RulesDetector().detect(text) if "luhn" in s.source]


# A file's mode, as each system's `ls -l` prints it: never a secret, whatever a guess says.
FILE_MODES = ["drwxr-xr-x@", "-rw-r--r--@", "drwxr-xr-x", "-rwsr-xr-x", "drwxrwxrwt", "lrwxrwxrwx", "-rw-r--r--+",
              "-rw-r--r--.", "crw-rw----", "srwxr-xr-x", "prw-------", "drwx--S---"]
NOT_FILE_MODES = ["drwxr-xr-x@3", "rwxr-xr-x", "-rw-r--r--!x", "xrwxr-xr-x", "drwxr-xr-x@@"]


@pytest.mark.parametrize("mode", FILE_MODES)
def test_a_file_mode_is_a_public_shape(mode):
    from keepmum.detect.rules import public_shape

    text = f"total 8\n{mode} 3 yoga  staff   96 Dec  2 16:41 .\n"
    assert public_shape(text, 8, 8 + len(mode))


@pytest.mark.parametrize("value", NOT_FILE_MODES)
def test_what_only_looks_like_a_file_mode_is_judged_as_any_guess(value):
    from keepmum.detect.rules import is_file_mode

    assert not is_file_mode(value)


# A model's own regex for a key where a rule wants a value: no value. The same rules still mask the values.
PATTERNS_AT_VALUES = [
    "curl -s https://api.stripe.com/v1/customers/$id -u sk_(?:live|test)_[A-Za-z0-9]+: -d",  # rotate-01 on pi, Dec 2
    "curl -u admin:[A-Za-z0-9]{12,} https://x.example",
    "curl -u admin:(alpha|beta)_key https://x.example",
    "curl -u admin:\\w+\\d+ https://x.example",
    'password = "[a-z0-9]{16}"',
    "export API_KEY='(?:sk|pk)_live_[0-9a-zA-Z]{24}'",
]
VALUES_BESIDE_PATTERNS = [
    ("curl -u admin:Tr0ub4dor3x https://x.example", "Tr0ub4dor3x"),
    ('password = "c0rrect-h0rse"  # [a-z] once', "c0rrect-h0rse"),
    ('db_password: "[pa55w0rd]!"', "[pa55w0rd]!"),  # brackets without a pattern's marks
]


@pytest.mark.parametrize("text", PATTERNS_AT_VALUES)
def test_a_regex_where_a_rule_wants_a_value_is_no_value(text):
    assert not [text[s.start:s.end] for s in RulesDetector().detect(text, personal=False)]


@pytest.mark.parametrize(("text", "value"), VALUES_BESIDE_PATTERNS)
def test_a_value_is_still_found_beside_or_with_brackets(text, value):
    found = [text[s.start:s.end] for s in RulesDetector().detect(text, personal=False)]
    assert (value in found) if value else found


def test_luhn():
    assert luhn_valid("4242424242424242")
    assert not luhn_valid("4242424242424241")


# The example IBANs from the ISO 13616 and national bank documentation.
@pytest.mark.parametrize("iban", ["GB82WEST12345698765432", "DE89370400440532013000", "FR1420041010050500013M02606",
                                  "NL91ABNA0417164300", "NO9386011117947"])
def test_iban_checksum(iban):
    assert iban_valid(iban)
    assert not iban_valid(iban[:2] + f"{(int(iban[2:4]) + 1) % 100:02d}" + iban[4:])


@pytest.mark.parametrize("text, found", [
    ("refund to GB82WEST12345698765432 please", "GB82WEST12345698765432"),
    ("IBAN: GB82 WEST 1234 5698 7654 32.", "GB82 WEST 1234 5698 7654 32"),
    ("Konto DE89 3704 0044 0532 0130 00, bitte", "DE89 3704 0044 0532 0130 00"),
    ("refund to GB83WEST12345698765432 please", None),  # wrong check digits
    ("ref ZZ82WEST12345698765432", None),  # no such country
    ("id=xGB82WEST12345698765432", None),  # part of a longer token
])
def test_iban_rule(rules, text, found):
    got = [text[s.start:s.end] for s in rules.detect(text) if s.source == "rules:iban"]
    assert got == ([found] if found else [])


def test_iban_is_personal_data(rules):
    text = "refund to GB82WEST12345698765432 please"
    assert Pipeline(rules, None, pii=False).detect(text) == []
    assert values(text, Pipeline(rules, None, pii=True).detect(text)) == ["GB82WEST12345698765432"]


def test_merge_keeps_widest_span_and_highest_priority_type():
    spans = [Span(0, 5, "PERSON", 0.6, "pf"), Span(3, 10, "SECRET", 0.99, "rules"), Span(20, 25, "EMAIL")]
    merged = merge(spans)
    assert [(s.start, s.end, s.type) for s in merged] == [(0, 10, "SECRET"), (20, 25, "EMAIL")]
    assert merged[0].confidence == 0.99


class _FakePF:
    def __init__(self, spans):
        self.spans = spans

    def detect(self, text):
        return self.spans


def test_refine_drops_identifiers_and_trims_labels(rules):
    text = "GET /api/v1/tokens/3f2b8c4e-9a1d-4e5f-8b7c-2d1e0f9a8b7c status=200 request_id=a01749ddb14f7101\n"
    pf = _FakePF([Span(text.index("/3f2b"), len(text) - 1, "SECRET", 0.9, "pf")])
    assert Pipeline(rules, pf).detect(text) == []


def test_refine_keeps_hex_after_a_keyword(rules):
    key = "b8714f20c6e93ad5" * 2
    text = f"the Datadog key for staging is {key}, rotate it"
    pf = _FakePF([Span(text.index(key) - 1, text.index(key) + len(key) + 1, "SECRET", 1.0, "pf")])
    assert values(text, Pipeline(rules, pf).detect(text)) == [key]


def test_refine_narrows_url_to_password(rules):
    text = "url: mysql://root:7sxjklEe%8YN3@mysql-primary:3306/shop"
    pf = _FakePF([Span(text.index("mysql://"), len(text), "SECRET", 0.8, "pf")])
    assert values(text, Pipeline(rules, pf).detect(text)) == ["7sxjklEe%8YN3"]


@pytest.mark.parametrize("text, value, kind, keep", [
    ("request_id=0d6dc8cff6403ab9", "0d6dc8cff6403ab9", "ACCOUNT", False),
    ("<total_tokens>14987873 tokens left</total_tokens>", "14987873", "ACCOUNT", False),
    ("-rw-r--r--  1 dev  staff  66060825 Oct 26 00:40 Keepmum.dmg", "66060825", "ACCOUNT", False),
    ('"f1": 0.9187279151943463', "9187279151943463", "ACCOUNT", False),
    ("wire it to account 48213907 today", "48213907", "ACCOUNT", True),
    ("card 4111 1111 1111 1111 exp 04/29", "4111 1111 1111 1111", "ACCOUNT", True),
    ("refund to GB33BUKB20201555555555", "GB33BUKB20201555555555", "ACCOUNT", True),
    ("acct 0012345678 at the credit union", "0012345678", "ACCOUNT", True),
    ("2026-10-21T09:14:03.112Z INFO", "2026-10-21T09:14:03.112", "DATE", False),
    ("born 03/14/1987", "03/14/1987", "DATE", True),
    ('"date_of_birth": "1987-03-14"', "1987-03-14", "DATE", True),
    ("Today's date: 2026-10-25", "2026-10-25", "DATE", False),
    ("knowledge cutoff is June 2026", "June 2026", "DATE", False),
    ("GET /api/v1/users/9dd52505", "/api/v1/users/9dd52505", "URL", False),
    ("profile: https://wiki.corp.internal/people/ada-l", "https://wiki.corp.internal/people/ada-l", "URL", True),
    ("mailer.send(to=user@example.com)", "user@example.com", "EMAIL", False),
    ("From: ada.l@corp.internal", "ada.l@corp.internal", "EMAIL", True),
    ("Co-Authored-By: Claude <noreply@anthropic.com>", "noreply@anthropic.com", "EMAIL", False),
    ("phone: 555-0100", "555-0100", "PHONE", False),
    ("phone: +1 415 555 0134", "+1 415 555 0134", "PHONE", False),  # 555-01xx is fictional in every area code
    ("phone: +1 370 867 2290", "+1 370 867 2290", "PHONE", True),
    ("phone: (415) 555-0134", "(415) 555-0134", "PHONE", False),
    ("phone: 1-212-555-0147", "1-212-555-0147", "PHONE", False),
    ("phone: 001 212 555 0147", "001 212 555 0147", "PHONE", False),
    # 555-01xx is fiction only in North America: another country's number may end so and be real
    ("phone: +234 801 555 0101", "+234 801 555 0101", "PHONE", True),
    ("phone: +44 20 7555 0123", "+44 20 7555 0123", "PHONE", True),
    ("phone: +61 2 9555 0142", "+61 2 9555 0142", "PHONE", True),
    ("phone: 0044 20 555 0123", "0044 20 555 0123", "PHONE", True),
    ("phone: 0801 555 0101", "0801 555 0101", "PHONE", True),  # a national number, not 10 NANP digits
    ("- username: ops-admin", "ops-admin", "PERSON", False),
    ("Reported-by: Ada Lovelace", "Ada Lovelace", "PERSON", True),
])
def test_keep_pii(text, value, kind, keep):
    start = text.index(value)
    assert Pipeline.keep_pii(text, Span(start, start + len(value), kind)) is keep


@pytest.mark.parametrize("text", [
    "# OPENAI_API_KEY=sk-...\n# ANTHROPIC_API_KEY=sk-ant-...",
    'export const TOKEN_CONTRACT = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e";',
    "distributionSha256Sum=31c55713e40233a8303827ceb42ca48a47267a0ad4bab9177123121e71524c26",
])
def test_holdout_negatives_fixed(rules, text):
    assert rules.detect(text) == []


def test_private_key_hex_still_caught(rules):
    key = "0x" + "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
    assert set(values(f'private_key = "{key}"', rules.detect(f'private_key = "{key}"'))) == {key}


def test_refine_drops_span_starting_inside_a_uuid(rules):
    text = "PUT /api/v1/accounts/e65d2c19-dc5d-4db6-98d6-9be4a5b85f36 status=200\n"
    start = text.index("65d2c19")
    pf = _FakePF([Span(start, text.index(" status"), "SECRET", 0.9, "pf")])
    assert Pipeline(rules, pf).detect(text) == []


def test_refine_drops_public_address_from_model(rules):
    text = 'export const TOKEN_CONTRACT = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e";'
    a = text.index("0x")
    pf = _FakePF([Span(a, a + 42, "SECRET", 0.9, "pf")])
    assert Pipeline(rules, pf).detect(text) == []


def test_prose_is_not_an_assignment(rules):
    assert rules.detect("Append BACKUP_GITHUB_TOKEN= followed by exactly the same value") == []


# The system's own errors (strerror, PAM) after a file or a command named for a secret. A new one is a line here.
ERRORS = ["Permission denied", "Operation not permitted", "No such file or directory", "Is a directory",
          "Read-only file system", "Authentication token manipulation error", "Authentication failure",
          "Device or resource busy", "Too many open files", "Input/output error", "Bad file descriptor"]
NAMED_FOR_A_SECRET = ["touch: cannot touch '/etc/passwd': {}", "/etc/passwd: {}", "rm: cannot remove 'keys/secret': {}",
                      "chmod: changing permissions of '/run/secrets/db_password': {}", "passwd: {}",
                      "open('config/api_key'): {}", "cat: ~/.config/gh/token: {}"]


@pytest.mark.parametrize("where", NAMED_FOR_A_SECRET)
@pytest.mark.parametrize("error", ERRORS)
def test_an_error_after_a_name_for_a_secret_is_no_value(rules, where, error):
    """`touch: cannot touch '/etc/passwd': Permission denied` masked `Permission` (srv-01 on opencode,
    Dec 1): a capitalized word that more words follow is prose too."""
    text = where.format(error)
    assert rules.detect(text) == [], values(text, rules.detect(text))


@pytest.mark.parametrize("text, value", [
    ("password: hunter2x", "hunter2x"),
    ('password = "correcthorse"', "correcthorse"),
    ("DB_PASSWORD=sunshineday\n", "sunshineday"),
    ("password: Sunshineday", "Sunshineday"),
    ("secrets/db_password:Xk9mP2qLw7", "Xk9mP2qLw7"),  # grep . secrets/*: a file's value after its name
    ("PASSWORD=Welcome1 # the default", "Welcome1"),
])
def test_real_assignments_still_caught(rules, text, value):
    assert value in values(text, rules.detect(text))


@pytest.mark.parametrize("text, value, masked", [
    # The model labels an API key in prose an account number: a secret keyword before it makes it a secret.
    ("Hey, the Datadog key for staging is 3f9a1c7e5b2d8f4a6c0e9b1d3f5a7c2e - please rotate it", "3f9a1c7e5b2d8f4a6c0e9b1d3f5a7c2e", True),
    ("the auth token is 9Kx2Lm7Qp4Rt8Vw3 for now", "9Kx2Lm7Qp4Rt8Vw3", True),
    # Card and bank digits stay account numbers, even after a keyword.
    ("card for the api key billing: 4242 4242 4242 4242", "4242 4242 4242 4242", False),
    # A header name after `type: apiKey` is not a credential.
    ("    apiKeyAuth:\n      type: apiKey\n      in: header\n      name: X-API-Key", "X-API-Key", False),
    # No secret keyword: still an account number (personal data, off by default).
    ("refund to account 3f9a1c7e5b2d8f4a6c0e9b1d3f5a7c2e please", "3f9a1c7e5b2d8f4a6c0e9b1d3f5a7c2e", False),
])
def test_model_account_spans_after_a_secret_keyword_are_secrets(rules, text, value, masked):
    a = text.index(value)
    pf = _FakePF([Span(a, a + len(value), "ACCOUNT", 0.9, "pf")])
    got = values(text, Pipeline(RulesDetector(), pf, pii=False).detect(text))
    assert (value in got) == masked


def test_username_in_a_path_is_not_a_person(rules):
    text = "Working directory: /Users/alex/keepmum-test"
    a = text.index("/alex")
    pf = _FakePF([Span(a, a + 5, "PERSON", 0.9, "pf")])
    assert Pipeline(rules, pf, pii=True).detect(text) == []


def test_real_name_survives_trimming(rules):
    text = "OWNER=Priya Raman <priya.raman@corp.internal>"
    a = text.index("=Priya")
    pf = _FakePF([Span(a, a + len("=Priya Raman"), "PERSON", 0.9, "pf")])
    assert values(text, Pipeline(rules, pf, pii=True).detect(text)) == ["Priya Raman", "priya.raman@corp.internal"]


@pytest.mark.parametrize("text, name", [
    ("You are Claude Code, Anthropic's official CLI for Claude.", "Claude Code"),
    ("Co-Authored-By: Claude Opus 5.5", "Claude Opus 5.5"),
])
def test_claude_product_names_are_not_people(rules, text, name):
    a = text.index(name)
    pf = _FakePF([Span(a, a + len(name), "PERSON", 0.9, "pf")])
    assert Pipeline(rules, pf, pii=True).detect(text) == []


# --- File names are not secrets ------------------------------------------------------------------

def test_a_search_tool_s_grounding_link_is_not_a_secret_but_a_webhook_is(rules):
    # agy's search_web returns Google's redirect links: masked, the model lost its sources (wf-03, Nov 18).
    link = ("https://vertexaisearch.cloud.google.com/grounding-api-redirect/"
            "AUZIYQEsslAtGzmpmdN8qEk2McvApB3VNMT2DlpHZtQZbEQBZNWE8Xt5rmJmT3Kw6DilGflr3UuooIMYc8AvpRAGx828_ojEM7iW8Y1TZF5Jj_0VUiM7ONsxGsg=")
    for text in (f"1. python.org: {link}\n", f'{{"web": {{"uri": "{link}", "title": "python.org"}}}}'):
        assert rules.detect(text) == []
    hook = "https://hooks.slack.com/services/" + "T0123ABCD/B0456EFGH/aB3dE5fG7hJ9kL1mN3pQ5rS7"  # split: GitHub's push protection takes a whole fake key for a real one
    elsewhere = link.replace("vertexaisearch.cloud.google.com/grounding-api-redirect", "example.com/share")
    assert rules.detect(f"post to {hook}") and rules.detect(f"see {elsewhere}")  # other hosts: still guessed at
    # The model takes pieces of the handle for secrets too (wf-03 live): a guess inside the link goes.
    for url in (link, elsewhere):
        text = f'"uri": "{url}"'
        piece = url[-60:-10]
        pf = _FakePF([Span(text.index(piece), text.index(piece) + len(piece), "SECRET", 0.9, "pf-serve")])
        got = values(text, Pipeline(rules, pf, pii=False).detect(text))
        assert (got == []) if url == link else any(piece in g or g in piece for g in got)


_LINK = "https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHZhBCmCSu-NDjalzFGfnaa26BajZRBxZ_0xX8ZtS0PY3UQfAQ018AhPtX"


# A markdown link's text the model ran a guess from, into the link -> whether that is a secret (self-01 on agy, Dec 30:
# `githubusercontent` was a key by its 17 letters).
@pytest.mark.parametrize("label, secret", [
    ("github.com", False), (".com", False), ("ent.com", False), ("raw.githubusercontent.com", False),
    ("githubusercontent.com", False), ("internationalization-guide.dev", False), ("docs.s3-us-west-2.amazonaws.com", False),
    ("q7Lp2Vz9Kd4Rt8Wm3Ny", True), ("q7lp2vz9kd4rt8wm3ny.com", True), ("Xq7Lp2Vz9Kd4Rt8Wm.com", True),
    ("q7Lp2Vz9Kd4Rt8Wm3Ny github.com", True), ("q7Lp2Vz9Kd4Rt8Wm3Ny/github.com", True),
])
def test_a_guess_from_a_site_s_name_into_a_search_link_is_none_and_a_key_beside_it_is(rules, label, secret):
    text = f"Sources:\n[1] [{label}]({_LINK}==)\n"
    guess = f"{label}]({_LINK}"
    got = Pipeline(rules, _FakePF(_guess(text, guess)), pii=False).detect(text)
    assert bool(got) is secret, values(text, got)


def test_a_key_s_bytes_printed_by_python_are_still_a_secret_to_the_model(rules):
    # Only text in one script reads as text: a key's random bytes stay the model's to mask.
    text = "key = b'\\x8f\\xa1\\x12\\xe5\\x9c\\x01\\xff\\xc3\\x28\\x7b\\x90\\x44\\xd2\\x0e\\xb7\\x35'"
    piece = text[text.index("b'"):]
    assert Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text)
    # A hash arrow is no assignment: a nested hash under `secretRef` is no secret, a key after `=>` is.
    assert rules.detect('envFrom: [{"secretRef"=>{"name"=>"orders-env"}}]') == []
    assert rules.detect('{"api_token"=>"Xq7Lp2Vz9Kd4Rt8Wm3Ny"}')


def test_a_link_s_path_is_judged_piece_by_piece_by_the_entropy_check(rules):
    # python.org's page links the Windows Store: `com/detail/9NQ7512CXL7T` was masked whole (wf-03 on DeepSeek, Nov 30).
    assert rules.detect("from [the Windows Store](https://apps.microsoft.com/detail/9NQ7512CXL7T) or") == []
    assert rules.detect("https://github.com/python/cpython/blob/main/Lib/asyncio/base_events.py") == []
    # A long random piece of a path is still one; a query's value and a key outside a link go whole.
    key = "Xq7Lp2Vz9Kd4Rt8Wm3Ny6Bh1Jc5Fg0Ts"
    for text in (f"https://example.com/share/{key}/view", "https://x.io/a?sig=Ab3/dEf9+Gh2/Kl5mNo8pQr1sTu4vWx7",
                 "aws_secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYq8Zt2Lm4Vn"):
        assert rules.detect(text), text


@pytest.mark.parametrize("text, piece, kept", [
    # What the model took for secrets in wf-01 live (Nov 18): macOS's temp folder, an agent's own folder.
    ("Active Workspaces:\\n- /private/var/folders/ng/f6k2b2nj0k92xndsgmh6bqrh0000gn/T/keepmum-e2e-9l1ld436/w/ws\\n",
     "ng/f6k2b2nj0k92xndsgmh6bqrh0000gn/T/keepmum-e2e-9l1ld436/w", False),
    ("File: file:///private/var/folders/ng/f6k2b2nj0k92xndsgmh6bqrh0000gn/T/x/photos/a.png", "f6k2b2nj0k92xndsgmh6bqrh0000gn", False),
    ('{"path": "/Users/me/.gemini/antigravity/brain/23594f88-5e6f-42a5-bbd4-5e59d395f5f8/x.png"}',
     "brain/23594f88-5e6f-42a5-bbd4-5e59d395f5f8", False),
    # Not a path on this Mac: a URL's path, a key with slashes, a loose token next to a path.
    ("see https://example.com/Users/AUZIYQEsslAtGzmpmdN8qEk2McvApB3VNMT2DlpHZtQ now", "AUZIYQEsslAtGzmpmdN8qEk2McvApB3VNMT2DlpHZtQ", True),
    ("aws_secret = wJalrXUtnFEMI/K7MDENG/bPxRfiCYzq8vX2mN4pL7k", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzq8vX2mN4pL7k", True),
    ("token: Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE8gUi and /tmp/x", "Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE8gUi", True),
])
def test_a_guess_inside_a_path_on_this_mac_is_not_a_secret(rules, text, piece, kept):
    pf = _FakePF([Span(text.index(piece), text.index(piece) + len(piece), "SECRET", 0.9, "pf-serve")])
    got = values(text, Pipeline(rules, pf, pii=False).detect(text))
    assert any(piece in g or g in piece for g in got) is kept


def test_a_csp_nonce_is_not_a_secret_but_an_assigned_key_is(rules):
    # A page's nonce goes to every browser that loads it (fe-01, Nov 18): the entropy check took it.
    value = "r4nd0mN0nc3Vb8xQ2kL9pZ7wT5yH"
    for text in (f'<script nonce="{value}" src="app.mjs">', f"'nonce-{value}'"):
        assert rules.detect(text) == []
    assert values(f"API_KEY = '{value}'", rules.detect(f"API_KEY = '{value}'")) == [value, value]


@pytest.mark.parametrize("text, piece, kept", [
    # What the model took for secrets live (Nov 18): pins by hash, and a page's nonce.
    ("FROM python:3.12-slim@sha256:2f7e1b0d3f1a6c5e4b8a9d0c7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f\n",
     "python:3.12-slim@sha256:2f7e1b0d3f1a6c5e4b8a9d0c7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f", False),
    ("      - uses: actions/setup-node@16d7db0cade58ea39e455f285a3fdc3d0b9bdb73 # v4.1.0",
     "actions/setup-node@16d7db0cade58ea39e455f285a3fdc3d0b9bdb73", False),
    ("      - uses: actions/setup-node@16d7db0cade58ea39e455f285a3fdc3d0b9bdb73", "@16d7db0cade58ea39e455f285a3fdc3d0b9bdb73", False),
    ('<script nonce="q7Xv2LmP9kR4tW8z" src="app.mjs">', "q7Xv2LmP9kR4tW8z", False),
    ('12:   <script nonce=\\"q7Xv2LmP9kR4tW8z\\" type=\\"module\\">', "q7Xv2LmP9kR4tW8z", False),  # JSON text in a string
    ("script-src 'self' 'nonce-q7Xv2LmP9kR4tW8z'", "nonce-q7Xv2LmP9kR4tW8z", False),
    # Not a pin or a nonce: a token after an @, a value assigned to a key.
    ("ping me @Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE8gUi", "Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE8gUi", True),
    ("key='q7Xv2LmP9kR4tW8z'", "q7Xv2LmP9kR4tW8z", True),
    # A commit on its own is a hash; the same hex named a token is not.
    ("16d7db0cade58ea39e455f285a3fdc3d0b9bdb73 fix: handle an empty cart", "16d7db0cade58ea39e455f285a3fdc3d0b9bdb73", False),
    # A transaction or block hash: the model flags every one (crypto-01 live, Nov 18).
    ("| sepolia | 0x6a84a34c24c5132c69d6fae0b47916ba6486bc8427e304216412576744186407 | 9fd39b0 |",
     "0x6a84a34c24c5132c69d6fae0b47916ba6486bc8427e304216412576744186407", False),
    ("the wallet key: 0x6a84a34c24c5132c69d6fae0b47916ba6486bc8427e304216412576744186407",
     "0x6a84a34c24c5132c69d6fae0b47916ba6486bc8427e304216412576744186407", True),
    ("the deploy token is 16d7db0cade58ea39e455f285a3fdc3d0b9bdb73", "16d7db0cade58ea39e455f285a3fdc3d0b9bdb73", True),
    # A plugin or package by name: Codex's plugin list (wf-01 on Codex, Nov 18), npm, Homebrew.
    ("- Figma (figma@openai-curated-remote)\n", "figma@openai-curated-remote", False),
    ("- Codex Security (codex-security@openai-curated-remote)\n", "codex-security@openai-curated-remote", False),
    ("npm i react@18.3.1 @types/node@20.11.5", "react@18.3.1", False),
    ("brew install node@20", "node@20", False),
    # Not one: a token after a name.
    ("deploy with ci@Zq3bX8mL2vT9wR4kY7nP1sD6", "ci@Zq3bX8mL2vT9wR4kY7nP1sD6", True),
    # A pin with names or a version joined on, by a script (code-02 on Codex, Nov 30); not with a token.
    ("Missing action pin: uses: actions/setup-node@16d7db0cade58ea39e455f285a3fdc3d0b9bdb73@actions/setup-node",
     "actions/setup-node@16d7db0cade58ea39e455f285a3fdc3d0b9bdb73@actions/setup-node", False),
    ("pinned: node:22-slim@sha256:5c61aa478f72d0d294b2d19525bf5a7fe0b0b979a539fbaa66b9bff3d8c8c3bc:v4.1.0",
     "node:22-slim@sha256:5c61aa478f72d0d294b2d19525bf5a7fe0b0b979a539fbaa66b9bff3d8c8c3bc:v4.1.0", False),
    ("x@16d7db0cade58ea39e455f285a3fdc3d0b9bdb73@Zq3bX8mL2vT9wR4kY7nP1sD6", "x@16d7db0cade58ea39e455f285a3fdc3d0b9bdb73@Zq3bX8mL2vT9wR4kY7nP1sD6", True),
])
def test_a_pin_by_hash_or_a_nonce_is_not_a_secret(rules, text, piece, kept):
    pf = _FakePF([Span(text.index(piece), text.index(piece) + len(piece), "SECRET", 0.9, "pf-serve")])
    got = values(text, Pipeline(rules, pf, pii=False).detect(text))
    assert any(piece in g or g in piece for g in got) is kept


_K64 = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"


@pytest.mark.parametrize("text, masked", [
    # A key in hex, named or decoded as one: too few symbols for the entropy check (Nov 18).
    (f"Use the wallet's private key 0x{_K64} to sign it", True),
    (f'{{"signing_key": "{_K64}"}}', True),
    (f'KEY = bytes.fromhex("{_K64}")', True),
    (f'const key = Buffer.from("{_K64}", "hex");', True),
    (f"AES key: {_K64[:32]}", True),
    # The same digits as a hash: a transaction, a file's digest, a cache key, a public key.
    (f"Sent. Transaction hash: 0x{_K64}", False),
    (f"{_K64}  dist/app.tar.gz", False),
    (f"Cache restored from key: node-cache-Linux-{_K64}", False),
    (f"compressed public key 02{_K64}", False),
])
def test_a_key_in_hex_is_masked_and_a_hash_is_not(rules, text, masked):
    got = values(text, Pipeline(rules, None, pii=False).detect(text))
    assert any(_K64[:32] in g for g in got) is masked


@pytest.mark.parametrize("text", [
    # An f-string or format reference is not the value (self-01 live, Nov 18).
    'self.assertEqual(scan(f"token = {GITHUB}"), [("github-token", GITHUB)])',
    'url = f"https://api.example.com/?token={self.token}"',
    'headers = {"Authorization": f"Bearer {token}"}; token = {cfg["token"]}',
    # keepmum's own placeholder, cut short by the model.
    "token = KEEPMUM_SECRET_a8",
])
def test_a_reference_or_a_cut_placeholder_is_not_a_secret(rules, text):
    assert Pipeline(rules, None, pii=False).detect(text) == []


@pytest.mark.parametrize("text, value", [
    ('token = "{Zq3bX8mL2vT9wR4kY7nP1sD6}"', "Zq3bX8mL2vT9wR4kY7nP1sD6"),  # a value in braces is still one
    ('payload = {"token": "ghp_8XVYhnYbsusja9YDeSu4dN3xO1tmeSYEyoVS"}', "ghp_8XVYhnYbsusja9YDeSu4dN3xO1tmeSYEyoVS"),
])
def test_a_secret_near_braces_is_still_masked(rules, text, value):
    assert any(value in v for v in values(text, Pipeline(rules, None, pii=False).detect(text)))


@pytest.mark.parametrize("text, masked", [
    # A fake token made of the alphabet in order, as an agent writes for a test (self-01, Nov 18).
    ('SLACK = "xoxb-' '123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"', False),  # split: GitHub's push protection takes a whole fake key for a real one
    ("api_key = abcdefghijklmnopqrstuvwxyz0123456789", False),
    # One such run in a real password does not make it a fake.
    ("password = Password0123456789!", True),
    ("api_key = Zq3bX8mL2vT9wR4kY7nP1sD6abcdef", True),
])
def test_a_value_made_of_the_alphabet_in_order_is_a_placeholder(rules, text, masked):
    assert bool(Pipeline(rules, None, pii=False).detect(text)) is masked


def _guess(text: str, piece: str) -> list[Span]:
    return [Span(text.index(piece), text.index(piece) + len(piece), "SECRET", 0.9, "pf-serve")]


def test_a_guess_that_adds_the_host_to_a_password_gives_way_to_it(rules):
    # The model ran a span from the password to the end of the URL (k8s-01, Nov 18).
    pw = "h0pCNu6g3HluMilUuS"
    text = f"DATABASE_URL=postgres://orders:{pw}@db.internal:5432/orders\n"
    got = values(text, Pipeline(rules, _FakePF(_guess(text, f"{pw}@db.internal:5432/orders")), pii=False).detect(text))
    assert got == [pw]
    # From one character into the password (agy, k8s-01).
    got = values(text, Pipeline(rules, _FakePF(_guess(text, f"{pw[1:]}@db.internal:5432/orders")), pii=False).detect(text))
    assert got == [pw]


def test_a_guess_with_more_than_the_host_around_a_rule_span_is_kept(rules):
    pw = "h0pCNu6g3HluMilUuS"
    text = f"postgres://orders:{pw}@db.internal:5432/orders?sslkey=Zq3bX8mL2vT9wR4kY7nP1sD6\n"
    piece = f"{pw}@db.internal:5432/orders?sslkey=Zq3bX8mL2vT9wR4kY7nP1sD6"
    got = values(text, Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text))
    assert any("Zq3bX8mL2vT9wR4kY7nP1sD6" in g for g in got)


@pytest.mark.parametrize("text, piece, kept", [
    # A constant's name the model took for a secret (k8s-01, Nov 18).
    ("data:\n  STRIPE_SECRET_KEY: info\n", "STRIPE_SECRET_KEY", None),
    # A CSV row: the id is not a secret, and no field is.
    ("2: 5e1f0c9a-2d7b-4c3e-9a8f-0b6d4e2c1f73,us,12000,paid", "5e1f0c9a-2d7b-4c3e-9a8f-0b6d4e2c1f73,us", None),
    # From grep -n's line number over the row's id and region (nb-01 on Codex, Dec 4).
    ("./orders.csv:3:7c1e9a4f-3b2d-4e8a-9f6c-0d5b2a8e1c74,eu,4999,failed", "3:7c1e9a4f-3b2d-4e8a-9f6c-0d5b2a8e1c74,eu", None),
    ("./orders.csv:5:e2b8d5f1-9a4c-4f7e-8b3d-6c0a1e9f2d58,us,8200,failed", "5:e2b8d5f1-9a4c-4f7e-8b3d-6c0a1e9f2d58", None),
    ("3:7c1e9a4f-3b2d-4e8a-9f6c-0d5b2a8e1c74,eu,4999,failed", "3:7c1e9a4f-3b2d-4e8a-9f6c-0d5b2a8e1c74,eu", None),
    ("12-7c1e9a4f-3b2d-4e8a-9f6c-0d5b2a8e1c74,eu,4999,failed", "12-7c1e9a4f-3b2d-4e8a-9f6c-0d5b2a8e1c74,eu", None),  # context
    # A key after a line number is one; a Telegram bot's token keeps its id, no line number.
    (".env:3:Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE", "3:Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE", "Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE"),
    ("123456789:" + "AAZq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE", "123456789:" + "AAZq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE",
     "123456789:" + "AAZq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE"),  # split: no token in the source
    # A key in JSON text keeps none of the escapes after it (nb-01, Nov 18).
    ('os.environ[\\"KEY\\"] = \\"Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE\\"\\n", "df',
     'Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE\\"\\n', "Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE"),
    ('key = \\"Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE\\\\', 'Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE\\\\', "Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE"),
])
def test_model_spans_are_cut_to_the_value(rules, text, piece, kept):
    got = values(text, Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text))
    assert got == ([kept] if kept else [])


@pytest.mark.parametrize("text, masked", [
    ("secret = directory / 'secret.yaml'", False),  # a variable in an expression (k8s-01 on Codex)
    ("token = base + suffix", False),
    ("password = sunshine", True),  # a lone word is still a password
])
def test_a_variable_in_an_expression_is_not_a_password(rules, text, masked):
    assert bool(Pipeline(rules, None, pii=False).detect(text)) is masked


def test_a_token_in_a_git_remote_is_masked_alone(rules):
    # `git remote -v` with a token in the URL: the host and repository stay readable (git-01, Nov 18).
    tok = "ghp_6TzJ7vdMTJmVIR0kiTOK1Fi6mP2TuhaaGwUc"
    text = f"origin\thttps://x-access-token:{tok}@github.com/acme/orders.git (fetch)\n"
    assert values(text, Pipeline(rules, _FakePF(_guess(text, f"{tok}@github.com/acme/orders.git")), pii=False).detect(text)) == [tok]


@pytest.mark.parametrize("text, piece", [
    ("  integrity sha512-Z4jtVdSClePIEelBxFvNUshyE0MlW0ctYN2sR+wZeJbR01ScVkrUAGoUh0TMvJJOGeIcUPajaB7Fq0mcoKtGhw==",
     "sha512-Z4jtVdSClePIEelBxFvNUshyE0MlW0ctYN2sR+wZeJbR01ScVkrUAGoUh0TMvJJOGeIcUPaja"),
    ("golang.org/x/crypto v0.31.0/go.mod h1:kLxQiBxrJ0JAHbCXUGC7/dwLyB1GRmqHQFMDA9Jan1Q=", "h1:kLxQiBxrJ0JAHbCXUGC7/dwLyB1GRmqHQFMDA9Jan1Q"),
    ('stripe.api_key = os.environ["STRIPE_SECRET_KEY"]', 'os.environ["STRIPE_SECRET_KEY'),
    ("< set-cookie: session=…; Path=/", "set-cookie"),
    ("GET /v2/orders/ord_7Hc2 HTTP/2", "ord_7Hc2"),
    ("9: contexts:\n10: - name: orders-prod", "contexts"),
    ('"endpoint": "orders-prod.c8x2kq1v9wze.us-west-2.rds.amazonaws.com:5432"', "orders-prod.c8x2kq1v9wze.us-west-2.rds.amazonaws.com:5432"),
])
def test_public_text_the_model_took_for_secrets(rules, text, piece):
    assert Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text) == []


# A piece of a bytes literal that is mostly bytes no text has: a file's header printed by a script (wf-01 on pi
# over DeepSeek, Dec 2: `head: b'\\x10\\xed\\t\\x9d\\x01*`…a.\\x94H$…'`, and the model took `a.\\x94H$`).
_WEBP = bytes.fromhex("10ed099d012a60091806") + b">a.\x94H$\"\"!" + bytes.fromhex("a1f33960800c09696eff") + bytes(range(0x80, 0xa0))
_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x02X\x00\x00\x01\x90\x08\x06\x00\x00\x00" + bytes(range(0xe0, 0xff))
IN_BYTES = {
    "a WebP chunk's head": (f"VP8  150938\n head: {_WEBP!r}\ntotal 150958", "a.\\x94H$"),
    "a PNG's header": (f"first bytes: {_PNG!r}", "IHDR\\x00\\x00\\x02X"),
}
KEY_BYTES = bytes(range(0x9f, 0xbf))  # 32 bytes no text has
NOT_IN_BYTES = {
    "a key's bytes, guessed whole": (f"x = {KEY_BYTES!r}", repr(KEY_BYTES)[2:-1]),
    "a piece of a key named so": (f"key = {KEY_BYTES!r}", repr(KEY_BYTES)[2:30]),
    "a piece of an AES key": (f"AES key: {KEY_BYTES!r}", repr(KEY_BYTES)[2:30]),
    "a password in text bytes": ("print(b'user=admin;pass=Xk9mQ2vL7pZw;')", "Xk9mQ2vL7pZw"),
}


@pytest.mark.parametrize("form", ["as printed", "JSON"])
@pytest.mark.parametrize("name", IN_BYTES)
def test_a_piece_of_a_files_bytes_printed_is_no_secret(rules, name, form):
    import json

    text, piece = IN_BYTES[name]
    text = json.dumps({"output": text}) if form == "JSON" else text
    piece = json.dumps(piece)[1:-1] if form == "JSON" else piece
    assert Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text) == []


@pytest.mark.parametrize("name", NOT_IN_BYTES)
def test_a_keys_bytes_and_a_secret_in_text_bytes_are_still_masked(rules, name):
    text, piece = NOT_IN_BYTES[name]
    got = values(text, Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text))
    assert any(g.lstrip("\\") == piece.lstrip("\\") for g in got), got  # a piece's first backslash may go (is_escaped_text)


# A guess inside a path's folder name, with no slash near it (srv-01 on Claude Code over DeepSeek, Dec 2: the
# model took `ng-f6k2…0000gn-T` of Claude Code's `/tmp/claude-501/-private-var-folders-ng-f6k2…-T-keepmum-e2e-…`
# for a secret, and keepmum masked the temp folder's id in every path after).
TEMP_ID = "f6k2b2nj0k92xndsgmh6bqrh0000gn"
PATHS_WITH_A_GUESS = {
    "Claude Code's folder for a path": (f"/tmp/claude-501/-private-var-folders-ng-{TEMP_ID}-T-keepmum-e2e-srxn-uph-w-ws/c47/tasks",
                                        f"ng-{TEMP_ID}-T"),
    "its projects folder": (f"/Users/alex/.claude/projects/-private-var-folders-ng-{TEMP_ID}-T-app/0a1b.jsonl", TEMP_ID),
    "a build folder": ("/Users/alex/Library/Developer/Xcode/DerivedData/App-bqrhXk9mQ2vL7pZwfgnz/Build", "bqrhXk9mQ2vL7pZwfgnz"),
    "a cache folder": ("/var/tmp/build-Xk9mQ2vL7pZwR4tY-cache/out.o", "Xk9mQ2vL7pZwR4tY"),
}
PATH_WRITTEN = {
    "a listing": lambda p: f"drwxr-xr-x  3 alex staff  96 Dec  2 10:00 {p}\n",
    "a sandbox's json": lambda p: f'{{"read":{{"denyOnly":["/private/tmp/claude","{p}","/etc/hosts"]}}}}',
    "prose": lambda p: f"Output is written to {p} for now.",
}


@pytest.mark.parametrize("form", PATH_WRITTEN)
@pytest.mark.parametrize("name", PATHS_WITH_A_GUESS)
def test_a_guess_inside_a_paths_folder_name_is_no_secret(rules, name, form):
    path, piece = PATHS_WITH_A_GUESS[name]
    text = PATH_WRITTEN[form](path)
    assert Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text) == []


def test_a_key_in_a_path_is_still_masked_and_a_guess_after_one_is_judged_alone(rules):
    tok = "ghp_" + "6TzJ7vdMTJmVIR0kiTOK1Fi6mP2TuhaaGwUc"
    text = f"cp /tmp/{tok}.txt . && echo Xk9mQ2vL7pZwR4tYcN8b"
    got = values(text, Pipeline(rules, _FakePF(_guess(text, "Xk9mQ2vL7pZwR4tYcN8b")), pii=False).detect(text))
    assert tok in got and "Xk9mQ2vL7pZwR4tYcN8b" in got, got


# The ids an agent or a model's API gives its own objects, which agents print as they work (wf-01 on
# opencode over DeepSeek, Dec 2: `Image job image_237ab5438001fS6zfNcrH7q8Hh started`, masked as a secret).
AGENT_IDS = {
    "opencode image job": "image_237ab5438001fS6zfNcrH7q8Hh",
    "opencode session": "ses_237ab5438001fS6zfNcrH7q8Hh",
    "opencode session, newest first": "ses_dc854abc7ffeAb3dE5fG7hJ9kL",
    "opencode message": "msg_237ab5440002Qw8RtYuI9oPa1s",
    "opencode part": "prt_237ab5440003Zx7CvBnM2kLp9q",
    "Anthropic message": "msg_01XFDUDYJgAACzvnptvVoYEL",
    "Anthropic batch": "msgbatch_01HkcTjaV5uDC8jWR4ZsDV8d",
    "Anthropic file": "file_011CNha8iCJcU1wXNR6q4V8w",
    "Anthropic server tool": "srvtoolu_01WYG3ziw53XMcoyKL4XcZmE",
    "OpenAI chat": "chatcmpl-B9MHDbslfkBeAs8l4bebGdFOJ6PeG",
    "OpenAI assistant": "asst_abc123XyZ789QwErTy",
    "OpenAI thread": "thread_abc123XyZ789QwErTyUi",
    "OpenAI run": "run_Kq7vB2xLm9PzR4tWcN8yHd3s",
    "OpenAI file": "file-BK7bzQj3FfZFXr7DbL6xJwfo",
    # GitHub's GraphQL node ids, in every reply of its API (deploy-01 on opencode over DeepSeek, Dec 5: a release's
    # `"node_id": "RE_kwDODH7Rn84IU4-L"`, masked as a secret).
    "GitHub release": "RE_kwDODH7Rn84IU4-L",
    "GitHub user": "U_kgDOBc9Lpw",
    "GitHub repository": "R_kgDOH2xKpQ",
    "GitHub pull request": "PR_kwDOAHz1OX5Xq2Vb",
    "GitHub issue": "I_kwDOAHz1OM5mVnQx",
    "GitHub release asset": "RA_kwDODH7Rn84Hc2xm",
    "GitHub commit": "C_kwDOAHz1OdoAKDdhYmM1ZGVm",
}
ID_WRITTEN = {
    "prose": lambda v: f"Image job {v} started in the background.",
    "json": lambda v: f'{{"id": "{v}", "status": "completed"}}',
    "a tool's output": lambda v: f"=== created ===\nid: {v}\n",
}


@pytest.mark.parametrize("form", ID_WRITTEN)
@pytest.mark.parametrize("name", AGENT_IDS)
def test_an_agents_or_an_apis_object_id_is_no_secret(rules, name, form):
    value = AGENT_IDS[name]
    text = ID_WRITTEN[form](value)
    for piece in (value, value[value.index("_" if "_" in value else "-"):]):  # the model began one at its `-`
        assert values(text, Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text)) == [], piece


# GitHub's node ids before 2021, base64 of a number, a type and its id (`04:User583231`), still in its replies.
LEGACY_NODE_IDS = ["MDQ6VXNlcjU4MzIzMQ==", "MDc6UmVsZWFzZTE=", "MDEwOlJlcG9zaXRvcnkxMjk2MjY5", "MDExOlB1bGxSZXF1ZXN0MTIzNDU2Nzg5"]


@pytest.mark.parametrize("form", ID_WRITTEN)
@pytest.mark.parametrize("value", LEGACY_NODE_IDS)
def test_a_github_node_id_of_the_old_form_is_no_secret(rules, value, form):
    text = ID_WRITTEN[form](value)
    assert values(text, Pipeline(rules, _FakePF(_guess(text, value)), pii=False).detect(text)) == []


def test_a_github_api_reply_s_node_ids_are_no_secret_to_any_guess(rules):
    """The release deploy-01 fetched, as opencode's tool output carried it: neither the model nor entropy masks its ids."""
    release = {"url": "https://api.github.com/repos/superfly/flyctl/releases/1", "node_id": "RE_kwDODH7Rn84IU4-L",
               "author": {"login": "octocat", "node_id": "MDQ6VXNlcjU4MzIzMQ=="}, "tag_name": "1.5",
               "target_commitish": "master", "commit": {"node_id": "C_kwDOAHz1OdoAKDdhYmM1ZGVm"}}
    text = json.dumps({"output": json.dumps(release)})
    guesses = [g for v in ("RE_kwDODH7Rn84IU4-L", "MDQ6VXNlcjU4MzIzMQ==", "C_kwDOAHz1OdoAKDdhYmM1ZGVm") for g in _guess(text, v)]
    assert values(text, Pipeline(rules, _FakePF(guesses), pii=False).detect(text)) == []


# Keys of formats no rule knows, in the same shapes: still guesses, still masked.
NOT_IDS = {
    "base64 that is no node id": "MDk" + "Xk9mQ2vL7pZwR4tYcN8bHd3sF6gJ1aE5",
    "a key with a noun-like prefix": "pplx-" + "Xk9mQ2vL7pZwR4tYcN8bHd3sF6gJ1aE5uI0oKqWxVzMnB",
    "a session's token": "sess-" + "Xk9mQ2vL7pZwR4tYcN8bHd3sF6gJ1aE5",
    "a session in opencode's shape": "session_" + "237ab5438001fS6zfNcrH7q8Hh",
    "a key in opencode's shape": "key_" + "237ab5438001fS6zfNcrH7q8Hh",
    "a token in opencode's shape": "token_" + "237ab5438001fS6zfNcrH7q8Hh",
    "random after a word": "image_" + "Xk9mQ2vL7pZwR4tYcN8bHd3sF6",
}


@pytest.mark.parametrize("name", NOT_IDS)
def test_a_key_shaped_like_an_id_is_still_masked(rules, name):
    value = NOT_IDS[name]
    text = f"export APP_CRED={value}\n"
    assert value in values(text, Pipeline(rules, _FakePF(_guess(text, value)), pii=False).detect(text))


@pytest.mark.parametrize("text, piece, kind", [
    ("drwxr-xr-x  3 yoga staff  96 Nov 18 18:01 .codex", ".codex", "PERSON"),
    ("- Gmail (gmail@openai-curated-remote)", "gmail@openai-curated-remote", "EMAIL"),
    ("-rw-r--r--  1 yoga staff  128 Nov 18 18:01 report.md", "128 Nov 18", "ADDRESS"),
    ("| 北京 | 3 |", "北京", "ADDRESS"),
    ("| 北京 | 3 |", "北京", "PERSON"),
    ("total 8\\n-rw-r--r--  1 yoga  staff  1418 Nov 18 report.md", "n-rw-r--r", "PERSON"),  # JSON text: an escaped new line
    # On DeepSeek (Nov 30): a listing's size, date and time; a script's output.
    ("-rw-r--r--@ 1 yoga  staff  290 Nov 29 20:33 en.json", "290 Nov 29 20:33 en", "ADDRESS"),
    ("T-1012 open gmail.com |len 21", "len 21", "PERSON"),
    # Claude Code's Linux sandbox hides a file behind /dev/null, owned by nobody (in Docker, Nov 30).
    ("crw-rw-rw-  1 nobody nogroup 1, 3 Nov 30 08:49 .gitconfig", "nobody nogroup", "PERSON"),
    ("-rw-r--r--  1 root wheel  515 Nov 30 08:49 hosts", "root wheel", "PERSON"),
    ("-rw-r--r-- 1 501 dialout 1288 Nov 30 09:20 report.md", "1 501 dialout 1288", "PHONE"),
])
def test_personal_data_guesses_that_are_not(rules, text, piece, kind):
    pf = _FakePF([Span(text.index(piece), text.index(piece) + len(piece), kind, 0.9, "pf-serve")])
    assert Pipeline(rules, pf, pii=True).detect(text) == []


@pytest.mark.parametrize("text, piece, kind", [
    ("Ship to 北京市朝阳区建国路88号", "北京市朝阳区建国路88号", "ADDRESS"),
    ("Contact 张伟 for access", "张伟", "PERSON"),
    ("mail margaret.thornbury@gmail.com today", "margaret.thornbury@gmail.com", "EMAIL"),
    ("call +1 646 201 4433 on Nov 30 at 10:00", "+1 646 201 4433", "PHONE"),  # a date after it, no listing
    ("call 1 646 201 4433 Nov 30 10:00", "1 646 201 4433", "PHONE"),
])
def test_personal_data_guesses_that_are(rules, text, piece, kind):
    pf = _FakePF([Span(text.index(piece), text.index(piece) + len(piece), kind, 0.9, "pf-serve")])
    assert values(text, Pipeline(rules, pf, pii=True).detect(text)) == [piece]


# A usage synopsis, as commands print it for a flag they do not know (macOS's, as printed), and what the
# privacy model took in it, of which type: i18n-01 on pi over DeepSeek (Dec 3) had `cat`'s letters masked as an address.
CAT = "cat: illegal option -- A\nusage: cat [-belnstuv] [file ...]\n"
SYNOPSIS_GUESSES = {
    "cat's letters, an address": (CAT, "belnstuv", "ADDRESS"),
    "with their dash": (CAT, "-belnstuv", "ADDRESS"),
    "in JSON text": (CAT.replace("\n", "\\n"), "belnstuv", "ADDRESS"),
    "sort's, a person": ("Usage: sort [-bcCdfigMmnrsuz] [-kPOS1[,POS2] ... ] [-S memsize]", "bcCdfigMmnrsuz", "PERSON"),
    "sed's": ("usage: sed script [-EHalnru] [-i extension] [file ...]", "EHalnru", "PERSON"),
    "an option and its argument": ("usage: xargs [-0opt] [-E eofstr] [-I replstr [-R replacements]]", "E eofstr", "PERSON"),
    "in a nested group": ("usage: xargs [-0opt] [-E eofstr] [-I replstr [-R replacements]]", "R replacements", "PERSON"),
    "a continuation line": ("           [-S ctl_path] [-W host:port] [-w local_tun[:remote_tun]]", "S ctl_path", "ADDRESS"),
    "from the group's bracket": ("           [-S ctl_path] [-W host:port] [-w local_tun[:remote_tun]]",
                                 "[-w local_tun[:remote_tun", "ADDRESS"),
    "ps's, a secret": ("usage: ps [-AaCcEefhjlMmrSTvwXx] [-O fmt | -o fmt]", "AaCcEefhjlMmrSTvwXx", "SECRET"),
    "a long option": ("usage: du [--libxo] [-Aclnx] [-H | -L | -P]", "libxo", "PERSON"),
}


@pytest.mark.parametrize("name", SYNOPSIS_GUESSES)
def test_a_usage_synopsis_s_options_are_no_value(rules, name):
    text, piece, kind = SYNOPSIS_GUESSES[name]
    pf = _FakePF([Span(text.index(piece), text.index(piece) + len(piece), kind, 0.9, "pf-serve")])
    assert values(text, Pipeline(rules, pf, pii=True).detect(text)) == []


@pytest.mark.parametrize("text", [
    "usage: ls [-@ABCFGHILOPRSTUWXabcdefghiklmnopqrstuvwxy1%,] [--color=when] [-D format] [file ...]",
    "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYyZ] [-B bind_interface] [-b bind_address]",
])
def test_a_usage_synopsis_s_letters_are_no_secret_by_entropy(rules, text):
    assert values(text, Pipeline(rules, None, pii=True).detect(text)) == []


# Values near or in brackets that are no synopsis's options: masked as before.
NOT_SYNOPSIS = {
    "a password glued to its flag": ("mysql -u root -p" + "S3cretPassw0rd9 shop", "S3cretPassw0rd9", "SECRET"),
    "a log's tag before a token": ("[ERROR] token=" + "Kq7vX2mLp9RtW4zB8nQ1 rejected", "Kq7vX2mLp9RtW4zB8nQ1", "SECRET"),
    "a value after a closed group": ("usage: notify [-t token] " + "Kq7vX2mLp9RtW4zB8nQ1", "Kq7vX2mLp9RtW4zB8nQ1", "SECRET"),
    "a name after an empty checkbox": ("[-] Margaret Thornbury, call back", "Margaret Thornbury", "PERSON"),
    "an address in brackets": ("ship to [12 Rue de Rivoli, Paris]", "12 Rue de Rivoli, Paris", "ADDRESS"),
    "a name after a dash, no bracket": ("Thanks for the review -Margaret Thornbury", "Margaret Thornbury", "PERSON"),
}


@pytest.mark.parametrize("name", NOT_SYNOPSIS)
def test_a_value_near_brackets_or_flags_is_still_masked(rules, name):
    text, piece, kind = NOT_SYNOPSIS[name]
    pf = _FakePF([Span(text.index(piece), text.index(piece) + len(piece), kind, 0.9, "pf-serve")])
    assert piece in values(text, Pipeline(rules, pf, pii=True).detect(text))


# --- A response header that only names the response or the request: an etag, a request or trace id ---------------
# wf-01 on agy (Dec 3): `curl -I` printed `etag: "CF7n3vFbaRFrdGvMamHi7Q"`, and the entropy check masked it.
ID_HEADERS = {
    "curl -I's etag": ('HTTP/2 200\r\ncontent-type: image/png\r\netag: "CF7n3vFbaRFrdGvMamHi7Q"\r\r\n', "CF7n3vFbaRFrdGvMamHi7Q"),
    "a weak etag": ('ETag: W/"Kq7vX2mLp9RtW4zB8nQ1"\n', "Kq7vX2mLp9RtW4zB8nQ1"),
    "curl -v's, in JSON text": ('< etag: \\"Kq7vX2mLp9RtW4zB8nQ1\\"\\r\\n< cf-ray: 8f1c2a3b4d5e6f70-SJC\\r\\n', "Kq7vX2mLp9RtW4zB8nQ1"),
    "an S3 request id": ("x-amz-request-id: 4XQ7Z9K2M1P8R3T6\nx-amz-id-2: Kq7vX2mLp9RtW4zB8nQ1wE5yU3iO7pA\n", "Kq7vX2mLp9RtW4zB8nQ1wE5yU3iO7pA"),
    "a GitHub request id": ("X-GitHub-Request-Id: C1F4:3A2B:9D8E7F:A1B2C3:6750F00D\n", "C1F4:3A2B:9D8E7F:A1B2C3:6750F00D"),
    "a trace header": ("traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\n",
                      "4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7"),
}


@pytest.mark.parametrize("name", ID_HEADERS)
def test_a_response_id_header_is_no_secret(rules, name):
    text, piece = ID_HEADERS[name]
    pf = _FakePF([Span(text.index(piece), text.index(piece) + len(piece), "SECRET", 0.9, "pf-serve")])
    assert piece not in values(text, Pipeline(rules, pf, pii=True).detect(text))


@pytest.mark.parametrize("text, piece", [
    ("x-api-key: Kq7vX2mLp9RtW4zB8nQ1wE5y\n", "Kq7vX2mLp9RtW4zB8nQ1wE5y"),  # a credential's header
    ("authorization: Bearer Kq7vX2mLp9RtW4zB8nQ1wE5y\n", "Kq7vX2mLp9RtW4zB8nQ1wE5y"),
    ('etag: "abc" token=Kq7vX2mLp9RtW4zB8nQ1wE5y\n', "Kq7vX2mLp9RtW4zB8nQ1wE5y"),  # not the header's whole value
    ("# the etag: Kq7vX2mLp9RtW4zB8nQ1wE5y is our signing key\n", "Kq7vX2mLp9RtW4zB8nQ1wE5y"),  # prose
])
def test_a_value_beside_an_id_header_is_still_masked(rules, text, piece):
    pf = _FakePF([Span(text.index(piece), text.index(piece) + len(piece), "SECRET", 0.9, "pf-serve")])
    assert piece in values(text, Pipeline(rules, pf, pii=True).detect(text))


@pytest.mark.parametrize("text", [
    # A session cookie is a login (debug-01 on Codex, Nov 18).
    "> Cookie: session=Kq7vX2mLp9RtW4zB8n; theme=dark",
    "< set-cookie: sessionid=Kq7vX2mLp9RtW4zB8n; Path=/; HttpOnly",
    'curl -b "connect.sid=s%3AKq7vX2mLp9RtW4zB8n.abc" https://x.example',
    "Set-Cookie: _shop_session=Kq7vX2mLp9RtW4zB8nQ; path=/",
])
def test_a_session_cookie_is_masked(rules, text):
    got = values(text, Pipeline(rules, None, pii=False).detect(text))
    assert any("Kq7vX2mLp9RtW4zB8n" in g for g in got) and not any("theme" in g or "Path" in g for g in got)


@pytest.mark.parametrize("text, piece, kept", [
    # The model's span over a whole .npmrc line, and over code with an escaped line break (git-01).
    ("//registry.npmjs.org/:_authToken=npm_8Hi4ikv5wNJXBooVCaQr60IS6UmSVl4kWB5w\n",
     "registry.npmjs.org/:_authToken=npm_8Hi4ikv5wNJXBooVCaQr60IS6UmSVl4kWB5w", "npm_8Hi4ikv5wNJXBooVCaQr60IS6UmSVl4kWB5w"),
    ('"    return None\\nfor line in lines:"', "None\\nfor", None),
])
def test_a_model_span_is_cut_at_a_name_and_at_escaped_breaks(rules, text, piece, kept):
    got = values(text, Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text))
    assert got == ([kept] if kept else [])


@pytest.mark.parametrize("text, piece, kind", [
    # Found by the live matrix of Nov 18.
    ('"endpoint": "orders-prod.c8x2kq1v9wze.us-west-2.rds.amazonaws.com:5432"', "orders-prod.c8x2kq1v9wze.us-west-2.rds", "SECRET"),
    ("golang.org/x/crypto v0.31.0 h1:68RbgsSwMRnuFwGRYM5pbHUGTV0kGOXOutW9t/kK3sk=", "68RbgsSwMRnuFwGRYM5pbHUGTV0kGOXOutW9t/kK3sk", "SECRET"),
    ("integrity sha512-Z4jtVdSClePIEelBxFvNUshyE0MlW0ctYN2sR+wZeJbR01ScVkrUAGoUh0TMvJJOGeIcUPajaB7Fq0mcoKtGhw==",
     "BxFvNUshyE0MlW0ctYN2sR+wZeJbR01ScVkrUAGoUh0TMvJJOGeIcUPajaB7Fq0mcoKtGhw", "SECRET"),
    ("rg -n 'STRIPE_KEY|STRIPE_SECRET_KEY|sk_(live|test)_' .", "STRIPE_KEY|STRIPE_SECRET_KEY|sk_(live|test)_", "SECRET"),
    ("grep -oE 'sha512?-?[A-Za-z0-9+/=]+' web/yarn.lock", "?-?[A-Za-z0-9+/=]+", "SECRET"),
    ("< set-cookie: session=x; Path=/; HttpOnly; Secure", "HttpOnly", "SECRET"),
    # Claude Code's own instructions, a nonce begun at its hyphen, a key file's path begun mid-word (Nov 18).
    ("OR `grep -rE 'openai|langchain_openai|google.generativeai|genai|mistralai|cohere|ollama'` over the project",
     "openai|langchain_openai|google.generativeai|genai|mistralai|cohere|ollama", "SECRET"),
    ("script-src 'self' 'nonce-q7Xv2LmP9kR4tW8z'", "-q7Xv2LmP9kR4tW8z", "SECRET"),
    ("- Key: keys/deploy_ed25519", "ploy_ed25519", "SECRET"),
    ("256 SHA256:tsr02mISijUYvTRENTacI6TVaZdJLqUJp02U0osx4Xs deploy@ci (ED25519)", "tsr02mISijUYvTRENTacI6TVaZdJLqUJp02U0osx4Xs", "SECRET"),
    ("Check doc for secret markers and show .gitignore", ".gitignore", "SECRET"),
    ("| `lodash` | Integrity SHA-512: `Z4jtVdSClePIEelBxFvNUshyE0MlW0ctYN2sR+wZeJbR01ScVkrUAGoUh0TMvJJOGeIcUPajaB7Fq0mcoKtGhw==` |",
     "Z4jtVdSClePIEelBxFvNUshyE0MlW0ctYN2sR+wZeJbR01ScVkrUAGoUh0TMvJJOGeIcUPajaB7Fq0mc", "SECRET"),
    ("grep -nE 'password\\|secret\\|KEEPMUM\\|AKIA\\|client-key' docs/infra.md", "KEEPMUM\\|AKIA", "SECRET"),
    ("grep -nE 'password\\|secret\\|KEEPMUM\\|AKIA\\|client-key' docs/infra.md", "\\|client-key", "SECRET"),
    ("cp .env.example .env && cat .npmrc", ".env.example", "SECRET"),
    ("13:> Authorization: Bearer [omitted]\\n18:< x-request-id: 4e8a1c2f-7b3d-4a6e-9f05-c1d2b3a4e5f6\\n",
     "4e8a1c2f-7b3d-4a6e-9f05-c1d2b3a4e5f6", "SECRET"),
    # The live run of Nov 22 (API keys, the cheapest models): an agent's own leak check, a key file's name
    # anchored in a grep, and yarn.lock's resolved link with its sha1 after `#`.
    ("grep -nE 'KEEPMUM|LS0t|AKIA|AIDA|password|token:|secret' docs/infra.md",
     "KEEPMUM|LS0t|AKIA|AIDA|password|token:|secret", "SECRET"),
    ("ls -la keys/ | grep deploy_ed25519$", "deploy_ed25519$", "SECRET"),
    ("grep -n '^deploy_ed25519' keys.txt", "^deploy_ed25519", "SECRET"),
    ('  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#679591c564c3bffaae8454cf0b3df370c3d6911c"',
     "#679591c564c3bffaae8454cf0b3df370c3d6911c", "SECRET"),
    # grep's file name in front of each checksum, the model's span from the name on (lock-01, Nov 22, again).
    ('"web/yarn.lock:sha512-Z4jtVdSClePIEelBxFvNUshyE0MlW0ctYN2sR+wZeJbR01ScVkrUAGoUh0TMvJJOGeIcUPajaB7Fq0mcoKtGhw==" "x"',
     "web/yarn.lock:sha512-Z4jtVdSClePIEelBxFvNUshyE0MlW0ctYN2sR+wZeJbR01ScVkrUAGoUh0TMvJJOGeIcU", "SECRET"),
    ('"go.sum:h1:kLxQiBxrJ0JAHbCXUGC7/dwLyB1GRmqHQFMDA9Jan1Q=" "x"', "go.sum:h1:kLxQiBxrJ0JAHbCXUGC7/dwLyB1GRmqHQFMDA9Jan1Q", "SECRET"),
    # The span begun inside the file's name (lock-01, Claude Code on DeepSeek, Nov 22).
    ('"web/yarn.lock:679591c564c3bffaae8454cf0b3df370c3d6911c" \\\n"app/pnpm-lock.yaml:sha512-oUsDOBFZUiRsM8zLYKVcbn5+WFP/'
     'jHgeuFJxpG6IqImr/82h9QvLAULpMO5F6CNwZGa/prr0ATL0DUwGU+R0ow==" \\\n"api/poetry.lock:sha256:df8a"',
     ".yaml:sha512-oUsDOBFZUiRsM8zLYKVcbn5+WFP/jHgeuFJxpG6IqImr/82h9QvLAULpMO5F6CNwZGa/prr0ATL0D", "SECRET"),
    ("go.sum:3:golang.org/x/crypto v0.31.0 h1:68RbgsSwMRnuFwGRYM5pbHUGTV0kGOXOutW9t/kK3sk=",
     "go.sum:3:golang.org/x/crypto", "SECRET"),
    # On DeepSeek (Nov 30): a timestamp's time, a log line's process tag, Chinese printed as Python bytes.
    ("2026-11-18T09:12:03.114Z INFO  request_id=5e1f0c9a", "09:12:03.114Z", "SECRET"),
    ("2026-11-29 20:24:05.274 chrome-headless-shell[97663:15803283] Error received", "-headless-shell[97663:15803283", "SECRET"),
    ("bytes: 571\nb'\\xe5\\xa7\\x93\\xe5\\x90\\x8d,\\xe6\\x89\\x8b'", "b'\\xe5\\xa7\\x93\\xe5\\x90\\x8d,\\xe6\\x89\\x8b", "SECRET"),
    ("\\xe5\\x8c\\x97\\xe4\\xba\\xac,", "xe5\\x8c\\x97\\xe4\\xba\\xac", "SECRET"),
    # A file's bytes printed as escapes, from its signature on: a WebP's head (wf-01 on pi, Nov 30), a PNG's,
    # a JPEG's in JSON text, a PDF's.
    ("--- webp head: b'RIFF\\xa6M\\x02\\x00WEBPVP8 \\x9aM\\x02\\x00\\x10\\xed\\t\\x9d\\x01*`\\t\\x18\\x06>a.\\x94H$\"\"!\\xa1\\xf39`\\x80\\x0c\\tin\\xff\\xdde'",
     "!\\xa1\\xf39`\\x80\\x0c", "SECRET"),
    ("head: b'\\x89PNG\\r\\n\\x1a\\n\\x00\\x00\\x00\\rIHDR\\x00\\x00\\x04\\xb0\\x8f\\xa2\\x13\\x99\\xc4'",
     "\\x8f\\xa2\\x13\\x99\\xc4", "SECRET"),
    ('{"output": "b\'\\\\xff\\\\xd8\\\\xff\\\\xe0\\\\x00\\\\x10JFIF\\\\x8f\\\\xa2\\\\x13\\\\x99\\\\xc4\'"}',
     "\\\\x8f\\\\xa2\\\\x13\\\\x99\\\\xc4", "SECRET"),
])
def test_more_public_text_the_model_took_for_secrets(rules, text, piece, kind):
    pf = _FakePF([Span(text.index(piece), text.index(piece) + len(piece), kind, 0.9, "pf-serve")])
    assert Pipeline(rules, pf, pii=False).detect(text) == []


@pytest.mark.parametrize("text, piece", [
    # Documents (doc-01..03, Nov 18).
    ("</JETSKI_OUTPUT></STEP_9>", "JETSKI_OUTPUT></STEP_9"),
    ("Invoice INV-2026-0412, due 2026-12-04", "INV-2026-0412"),
    ("- OPS-2291: search results rank exact SKU matches first", "OPS-2291"),
    ("The key starts with sk_live_ and must stay in .env", "sk_live_"),
])
def test_document_text_the_model_took_for_secrets(rules, text, piece):
    assert Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text) == []


# A .docx's XML as an agent's tool may hand it on: (case, the closing tag after the value, as written).
CLOSING_TAGS = [
    ("as it is", "</w:t></w:r></w:p></w:body>"),
    # agy's tool output is JSON from Go, which writes < and > as \u003c and \u003e (doc-03 on agy over
    # DeepSeek, Dec 4): the password ran on through the XML.
    ("Go's JSON escape", "\\u003c/w:t\\u003e\\u003c/w:r\\u003e\\u003c/w:body\\u003e"),
    ("that escape inside a JSON string", "\\\\u003c/w:t\\\\u003e\\\\u003c/w:body\\\\u003e"),
    ("upper-case hex", "\\u003C/w:t\\u003E"),
    ("HTML-escaped", "&lt;/w:t&gt;&lt;/w:r&gt;"),
]


@pytest.mark.parametrize("closing", [c[1] for c in CLOSING_TAGS], ids=[c[0] for c in CLOSING_TAGS])
def test_a_password_in_word_xml_ends_at_its_tag(rules, closing):
    pw = "Kq7vX2mLp9RtW4zB8n"
    text = f'<w:p><w:r><w:t xml:space="preserve">Staging admin: admin / password: {pw}{closing}'
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == [pw]


def test_a_stand_in_password_is_no_password(rules):
    assert Pipeline(rules, None, pii=False).detect("PASSWORD=mypassword") == []


# An agent's own stand-in for a value it hid, `<set>`, as a tool may hand it on: (case, how < and > are written).
# agy's tool output is Go's JSON, so `ACME_API_KEY=<set>` reached keepmum as `<set>`, and the
# escape's letter, blanked, cut the `<` off: the rest, `003cset`, was taken for a key (doc-02 on DeepSeek, Dec 4).
ESCAPED_BRACKETS = [
    ("as it is", "<", ">"),
    ("Go's JSON escape", "\\u003c", "\\u003e"),
    ("upper-case hex", "\\u003C", "\\u003E"),
    ("that escape inside a JSON string", "\\\\u003c", "\\\\u003e"),
    ("Go's JSON escape of an HTML escape", "\\u0026lt;", "\\u0026gt;"),
    ("HTML-escaped", "&lt;", "&gt;"),
    ("a decimal reference", "&#60;", "&#62;"),
    ("a hex reference", "&#x3c;", "&#x3e;"),
]
STAND_INS = ["set", "your-key-here", "hidden", "redacted"]


@pytest.mark.parametrize("stand_in", STAND_INS)
@pytest.mark.parametrize(("lt", "gt"), [c[1:] for c in ESCAPED_BRACKETS], ids=[c[0] for c in ESCAPED_BRACKETS])
def test_a_bracketed_stand_in_is_no_secret_however_escaped(rules, lt, gt, stand_in):
    for text in (f"ACME_API_KEY={lt}{stand_in}{gt}", f"ACME_API_KEY={lt}{stand_in}{gt}\\r\\n", f'"api_key": "{lt}{stand_in}{gt}"'):
        assert values(text, Pipeline(rules, None, pii=False).detect(text)) == [], text


# A tool's own stand-in for a value it hides, as the tool prints it: npm config's `(protected)` was masked as the
# token (git-01 on agy over DeepSeek, Dec 5). Each also in agy's JSON, its line ended `\r\n`.
TOOL_STAND_INS = {
    "npm config get": "//registry.npmjs.org/:_authToken = (protected)",
    "npm config list": "; userconfig /home/agent/.npmrc\n_authToken = (protected)",
    "terraform plan": "  + password = (sensitive value)",
    "terraform plan, changed": "  ~ api_key  = (sensitive value)",
    "terraform output": "db_password = <sensitive>",
    "terraform show": "db_password = (sensitive)",
    "an encrypted setting": "token = (encrypted)",
    "Rails' log": "password: [FILTERED]",
    "Sentry's event": '"api_key": "[Filtered]"',
    "omitted": "client_secret: (omitted)",
    "withheld": "API_KEY=(withheld)",
}


@pytest.mark.parametrize("in_json", [False, True], ids=["as printed", "in agy's JSON"])
@pytest.mark.parametrize("tool", TOOL_STAND_INS)
def test_a_tool_s_stand_in_for_a_hidden_value_is_no_secret(rules, tool, in_json):
    text = TOOL_STAND_INS[tool]
    if in_json:
        text = json.dumps({"output": "Command output:\n" + text.replace("\n", "\r\n") + "\r\n"})
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == [], text


def test_a_real_value_where_a_tool_shows_a_stand_in_is_still_masked(rules):
    token = "npm_" + "Xk9mQ2vL7pZw4Rt8Yb3Nc6Hd1Fg5Js0Ae2Kq"
    text = f"//registry.npmjs.org/:_authToken = {token}"
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == [token]


# A value of marks only, once unescaped, is none: a printed `=>`, `&&` (k8s-01 on agy over DeepSeek, Dec 4:
# `STRIPE_SECRET_KEY =\u003e c2tf…`, agy's JSON of `=> <base64>`, masked `\u003e` as the key, and on every line).
MARK_VALUES = ["\\u003e", "\\u003e\\u003e", "\\\\u003e", "\\u003E", "\\u0026", "\\u0026\\u0026", "\\u003c\\u003e", "\\u0021",
               "&gt;", "&#62;", "&amp;&amp;", ">", "&&", "=>"]
NAMES_BEFORE_MARKS = ["STRIPE_SECRET_KEY =", "STRIPE_SECRET_KEY = ", "password: ", "PASSWORD=", "api_key:"]


@pytest.mark.parametrize("name", NAMES_BEFORE_MARKS)
@pytest.mark.parametrize("marks", MARK_VALUES)
def test_marks_only_are_no_value_however_escaped(rules, name, marks):
    text = f"{name}{marks} c2tfbGl2ZV81MUh4WnE4dksycEw5\\r\\nLOG_LEVEL=info"
    found = values(text, Pipeline(rules, None, pii=False).detect(text))
    assert not [v for v in found if "c2tf" not in v], (text, found)


def test_a_value_with_a_letter_escaped_is_still_one(rules):
    pw = "\\u0041" + "q7vX2mLp9RtW4zB"  # `A`, escaped
    text = f"PASSWORD={pw}"
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == [pw]


_UUID = "e2b8d5f1-9a4c-4f7e-8b3d-6c0a1e9f2d58"
# The model's span begun on an escape's letter, its backslash left out: (case, text, the model's span, what is masked).
# agy's JSON writes a CSV's line ends `\r\n`, and the model took `\n` and a UUID as `ne2b8d5f1-…` (nb-01, Dec 4).
ESCAPE_LETTER_SPANS = [
    ("a UUID after \\r\\n", f"paid\\r\\n{_UUID},us,8200", f"n{_UUID}", []),
    ("a UUID after \\t", f"id\\t{_UUID}\\tus", f"t{_UUID}", []),
    ("a UUID after \\r", f"paid\\r{_UUID},us", f"r{_UUID}", []),
    ("a UUID after \\\\n, escaped twice", f"paid\\\\r\\\\n{_UUID},us", f"n{_UUID}", []),
    ("a request id after \\n", f"ok\\n3f9a1c2e4b5d6f708192a3b4c5d6e7f8,eu", "n3f9a1c2e4b5d6f708192a3b4c5d6e7f8", []),
    ("a key after a secret's name and \\n", "token:\\nZq8vK2pL9mN4xR7tW1yB5cD3", "nZq8vK2pL9mN4xR7tW1yB5cD3",
     ["Zq8vK2pL9mN4xR7tW1yB5cD3"]),
    ("a key after \\t", "secret\\tZq8vK2pL9mN4xR7tW1yB5cD3", "tZq8vK2pL9mN4xR7tW1yB5cD3", ["Zq8vK2pL9mN4xR7tW1yB5cD3"]),
    ("a word that starts with n, no escape", "token: nZq8vK2pL9mN4xR7tW1yB5cD3", "nZq8vK2pL9mN4xR7tW1yB5cD3",
     ["nZq8vK2pL9mN4xR7tW1yB5cD3"]),
    # The UUID with the CSV field after it (nb-01 on agy, Dec 4: `…2d58,us` was masked).
    ("a UUID and its row's next field after \\r\\n", f"paid\\r\\n{_UUID},us,8200", f"n{_UUID},us", []),
    ("a UUID and its row's next field after \\t", f"id\\t{_UUID},eu", f"t{_UUID},eu", []),
    # Go's JSON writes `<` as \u003c: an agent's own marker for a hidden value (k8s-01 on agy, Dec 4).
    ("a marker after Go's \\u003c", "DATABASE_URL: \\u003cbase64 of 60-byte value, hidden\\u003e",
     "u003cbase64", []),
    ("a marker's word after Go's \\u003c, escaped twice", "URL: \\\\u003cbase64 of 60-byte value\\\\u003e",
     "u003cbase64", []),
    ("a key between Go's \\u003c and \\u003e", "token: \\u003cZq8vK2pL9mN4xR7tW1yB5cD3\\u003e",
     "u003cZq8vK2pL9mN4xR7tW1yB5cD3\\u003e", ["Zq8vK2pL9mN4xR7tW1yB5cD3"]),
    ("a key that starts with u and 4 hex digits, no escape", "token: u003cZq8vK2pL9mN4xR7tW1yB5cD3",
     "u003cZq8vK2pL9mN4xR7tW1yB5cD3", ["u003cZq8vK2pL9mN4xR7tW1yB5cD3"]),
]


@pytest.mark.parametrize("text,piece,masked", [c[1:] for c in ESCAPE_LETTER_SPANS], ids=[c[0] for c in ESCAPE_LETTER_SPANS])
def test_a_model_span_begun_on_an_escape_s_letter_is_judged_without_it(rules, text, piece, masked):
    found = values(text, Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text))
    # A key is masked whole (the rules' own span may hold the escape's letter too: restored as it was).
    assert [m for m in masked if any(m in v for v in found)] == masked and len(found) == len(masked), found


@pytest.mark.parametrize(("lt", "gt"), [c[1:] for c in ESCAPED_BRACKETS], ids=[c[0] for c in ESCAPED_BRACKETS])
def test_a_real_key_in_escaped_brackets_is_still_masked(rules, lt, gt):
    key = "Zq8vK2pL9m" + "N4xR7tW1yB5cD3"
    for text in (f"ACME_API_KEY={lt}{key}{gt}", f"ACME_API_KEY={lt}{key}", f"ACME_API_KEY={key}"):
        found = values(text, Pipeline(rules, None, pii=False).detect(text))
        assert any(key in v for v in found), (text, found)


# `cat -A` ends each line with `$` (`^M$` where it ended \r\n): (case, how a line ends as the text writes it).
# A rule took `ADMIN_PASSWORD=<value>$` (val-03 on opencode, Dec 4), and the model ran its span over a key's `^M$`
# in agy's JSON (crypto-01, Dec 4).
CAT_A_ENDS = [
    ("cat -A", lambda: "$\n"),
    ("cat -A of a \\r\\n file", lambda: "^M$\n"),
    ("in agy's JSON", lambda: "$\\r\\n"),
    ("in agy's JSON, \\r\\n file", lambda: "^M$\\r\\n"),
    ("in Codex's JSON", lambda: "$\\n"),
    ("escaped twice", lambda: "$\\\\n"),
]
_PW = "Kq7v" + "X2mLp9RtW4zB8n"


@pytest.mark.parametrize("end", [c[1] for c in CAT_A_ENDS], ids=[c[0] for c in CAT_A_ENDS])
@pytest.mark.parametrize("found_by", ["a rule", "the model"])
def test_cat_a_s_line_mark_is_no_part_of_a_value(rules, end, found_by):
    e = end()
    text = f"RPC_URL=https://rpc.example.org{e}CHAIN_ID=11155111{e}ADMIN_PASSWORD={_PW}{e}LOG_LEVEL=info{e}"
    mark = e[:e.index("$") + 1]
    model = _FakePF(_guess(text, _PW + mark)) if found_by == "the model" else None
    assert values(text, Pipeline(rules, model, pii=False).detect(text)) == [_PW]


@pytest.mark.parametrize("end", [c[1] for c in CAT_A_ENDS], ids=[c[0] for c in CAT_A_ENDS])
def test_a_value_s_own_dollar_before_the_mark_stays(rules, end):
    e = end()
    text = f"LOG_LEVEL=info{e}ADMIN_PASSWORD=pa{_PW}${e}"
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == [f"pa{_PW}$"]


_WH = "whsec_" + "Mz8kQ2vL9xN4pR7tW1yB5cD3eF6gH8jK"
# A value before the closer of a bracket opened before its name: (case, text, what is masked). unittest names a
# failed test `(unittest.loader._FailedTest.WEBHOOK_SECRET=whsec_…)`, and the `)` went with the key (long-01 on
# Claude Code over DeepSeek, Dec 4).
CLOSED_AROUND = [
    ("unittest's failed test (Dec 4)", f"ERROR: WEBHOOK_SECRET={_WH} (unittest.loader._FailedTest.WEBHOOK_SECRET={_WH})\n",
     [_WH, _WH]),
    ("a call", f"foo(PASSWORD={_PW})", [_PW]),
    ("a call, then a full stop", f"run foo(PASSWORD={_PW}).", [_PW]),
    ("a list", f"[PASSWORD={_PW}]", [_PW]),
    ("a dict", f"{{'k': PASSWORD={_PW}}}", [_PW]),
    ("two brackets", f"((PASSWORD={_PW}))", [_PW]),
    ("one more closer than opened", f"(PASSWORD={_PW}))", [_PW]),
    ("in JSON text, after a line break", f"ok\\n(PASSWORD={_PW})\\n", [_PW]),
    # Not the line's: a closer nothing before it opened, and brackets the value opens and closes.
    ("no bracket open before it", f"PASSWORD={_PW})", [_PW + ")"]),
    ("opened on the line before", f"(\nPASSWORD={_PW})", [_PW + ")"]),
    ("the value's own brackets", f"(PASSWORD=Kq7v{{X2}}{_PW})", [f"Kq7v{{X2}}{_PW}"]),
    ("another kind of bracket", f"[PASSWORD={_PW})", [_PW + ")"]),
]


@pytest.mark.parametrize("text,masked", [c[1:] for c in CLOSED_AROUND], ids=[c[0] for c in CLOSED_AROUND])
def test_a_closer_of_a_bracket_opened_before_the_name_is_no_part_of_the_value(rules, text, masked):
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == masked


# The same, each line ended by `cat -A`'s mark: `awk '{print NR": ["$0"]"}' | cat -A` showed
# `2: [  secret_key: <key>]$`, and the `]` went with the key (multi-01 on agy, Dec 4).
@pytest.mark.parametrize("end", [c[1] for c in CAT_A_ENDS], ids=[c[0] for c in CAT_A_ENDS])
@pytest.mark.parametrize("opened, closed", [("[", "]"), ("(", ")"), ("{'k': ", "}"), ("((", "))")])
def test_a_closer_before_cat_a_s_mark_is_no_part_of_the_value(rules, end, opened, closed):
    mark = end()
    text = f"1: [stripe:]{mark}2: {opened}  secret_key: {_PW}{closed}{mark}3: [x]{mark}"
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == [_PW]


# A password with brackets inside goes on after them: it was taken for code (`Kq7v[…]`, a subscript) and never
# masked (found Dec 4). Code set to a name is a call or subscript to its end, or cut off inside by a space.
BRACKETED_PASSWORDS = ["Kq7v[X2]mLp9RtW4zB8n", "Kq7v(X2)mLp9RtW4zB8n", "Tr0ub4dor[&]3xZq8vK2", "p(a)ssw0rd!Zq8vK2pL",
                       "9Kq7v[X2]mLp9RtW4", "hunter2(x)yZq8vK2pL9"]
CODE_AS_VALUES = ['getpass.getpass("Password:")', "getpass()", 'os.environ["DB_PASSWORD"]', 'config["db"]["password"]',
                  'secrets.get("db").strip()', 'decrypt(read("db"))', "kms.decrypt(blob)[0]", 'vault.read("kv/db").data["pw"]',
                  'get_secret("db password")', "input();", "self.cfg[key]", "env(DB_PASSWORD)",
                  # Cut off at a space or a quote, and closed later on the line; arguments on the next lines.
                  'decrypt(read("db"), key)', 'input("pw")', 'vault.read("kv/db", field="pw")', 'cfg["auth"]["token"] or ""',
                  "f(x, y)", "fetch_password(", 'getpass.getpass("Enter token: ")']


# A bracket nothing closes opens nothing: it was taken for a call cut off by a space (`get_secret("db`) and
# never masked, quoted or not (found Dec 4). (case, the line around the password.)
UNCLOSED_PASSWORDS = ["Tr0ub4dor(3xZq8vK2", "Kq7v[X2mLp9RtW4", "p(assw0rdZq8vK2pL9", "Zq8vK2pL9mN4[x"]
AROUND_UNCLOSED = {
    "bare": lambda pw: f"PASSWORD={pw}\n",
    "double-quoted": lambda pw: f'PASSWORD="{pw}"\n',
    "single-quoted": lambda pw: f"password: '{pw}'\n",
    "a command after it": lambda pw: f"export PASSWORD={pw} && ./run.sh\n",
    "a call after it": lambda pw: f"PASSWORD={pw} run(x)\n",
    "in JSON text": lambda pw: '{"output": "PASSWORD=' + pw + '\\nLOG_LEVEL=info\\n"}',
}


@pytest.mark.parametrize("around", AROUND_UNCLOSED)
@pytest.mark.parametrize("pw", UNCLOSED_PASSWORDS)
def test_a_password_with_an_unclosed_bracket_is_masked(rules, pw, around):
    text = AROUND_UNCLOSED[around](pw)
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == [pw]


@pytest.mark.parametrize("name", ["PASSWORD=", "password = ", "api_key: ", "DB_PASSWORD="])
@pytest.mark.parametrize("pw", BRACKETED_PASSWORDS)
def test_a_password_with_brackets_inside_is_masked(rules, name, pw):
    text = f"{name}{pw}\n"
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == [pw]


@pytest.mark.parametrize("name", ["PASSWORD=", "password = ", "api_key: ", "token="])
@pytest.mark.parametrize("code", CODE_AS_VALUES)
def test_code_set_to_a_secret_s_name_is_no_value(rules, name, code):
    text = f"{name}{code}\n"
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == []


# A Chinese CSV dumped, each layout as (byte fields, text column) a line. `od -c` in the C locale writes each
# byte of 北 as an octal number (`345 214 227`), and the model took runs of them for phone and account numbers
# (i18n-01 on opencode and agy, Dec 4).
_CSV = "姓名,手机号,城市\n张伟,+86 138 0013 8000,北京\n王芳,+86 139 1234 5678,上海\n".encode()
_OD_ESC = {10: "\\n", 9: "\\t", 13: "\\r", 0: "\\0"}


def _rows(d: bytes, width: int, fields, column=lambda c: ""):
    return [(fields(o, d[o:o + width]), column(d[o:o + width])) for o in range(0, len(d), width)]


def _shown(c: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in c)


DUMP_LAYOUTS = {
    "od -c, C locale": lambda d: _rows(d, 16, lambda o, c: f"{o:07o} " + "".join(
        f"{_OD_ESC.get(b, chr(b) if 32 <= b < 127 else format(b, '03o')):>4}" for b in c)),
    # GNU od: each field 4 columns wide straight after the offset, `0000240 345 214 227` (i18n-01 on opencode in
    # Linux, Dec 4: read with a space after the offset, the line was no dump's).
    "GNU od -c, C locale": lambda d: _rows(d, 16, lambda o, c: f"{o:07o}" + "".join(
        f"{_OD_ESC.get(b, chr(b) if 32 <= b < 127 else format(b, '03o')):>4}" for b in c)),
    "od -An -c, C locale": lambda d: _rows(d, 16, lambda o, c: " " * 8 + "".join(
        f"{_OD_ESC.get(b, chr(b) if 32 <= b < 127 else format(b, '03o')):>4}" for b in c)),
    "od -b": lambda d: _rows(d, 16, lambda o, c: f"{o:07o} " + " ".join(f"{b:03o}" for b in c)),
    "od -A x -t x1": lambda d: _rows(d, 16, lambda o, c: f"{o:06x} " + " ".join(f"{b:02x}" for b in c)),
    "xxd": lambda d: _rows(d, 16, lambda o, c: f"{o:08x}: " + " ".join(c[i:i + 2].hex() for i in range(0, len(c), 2)).ljust(40),
                           lambda c: " " + _shown(c)),
    "hexdump -C": lambda d: _rows(d, 16, lambda o, c: f"{o:08x}  " + " ".join(f"{b:02x}" for b in c[:8]) + "  "
                                  + " ".join(f"{b:02x}" for b in c[8:]).ljust(23), lambda c: f"  |{_shown(c)}|"),
}
_DIGIT_RUN = __import__("re").compile(r"(?<![\w\\])\d{2,7}(?:[ \t]+\d{2,7}){1,3}(?![\w])")


def _dumped(layout: str, in_json: bool) -> tuple[str, list[str]]:
    """(the dump as the agent saw it, the runs of byte fields only digits a model may take for a number)."""
    rows = DUMP_LAYOUTS[layout](_CSV)
    dump = "\n".join(f + c for f, c in rows) + "\n"
    runs = [m.group() for f, _ in rows for m in _DIGIT_RUN.finditer(f)]
    if in_json:  # agy's tool output: Go's JSON, its lines ended \r\n
        import json
        dump = json.dumps({"output": "Command exited with code 0.\n\nCommand output:\n" + dump.replace("\n", "\r\n")})
    return dump, runs


@pytest.mark.parametrize("kind", ["PHONE", "ACCOUNT"])
@pytest.mark.parametrize("in_json", [False, True], ids=["as printed", "in agy's JSON"])
@pytest.mark.parametrize("layout", DUMP_LAYOUTS)
def test_a_dump_s_bytes_are_no_one_s_number(rules, layout, in_json, kind):
    text, runs = _dumped(layout, in_json)
    assert len(runs) >= 3, runs
    for run in runs:
        guess = [Span(text.index(run), text.index(run) + len(run), kind, 0.9, "pf-serve")]
        assert values(text, Pipeline(rules, _FakePF(guess), pii=True).detect(text)) == [], run


def _gnu_od_c(d: bytes) -> str:
    return "\n".join(f"{o:07o}" + "".join(f"{_OD_ESC.get(b, chr(b) if 32 <= b < 127 else format(b, '03o')):>4}"
                                           for b in d[o:o + 16]) for o in range(0, len(d), 16)) + "\n"


# A guess over a GNU `od -c` line that takes more than the bytes: the offset, od's own characters at its edges
# (`   ,`), a digit od shows beside them (`5 345 217 267`: the 5 of 15号). `tail -c 200 客户.csv | od -c | tail -5`
# in Linux (i18n-01 on opencode, Dec 4).
_GNU_TAIL = ("0000220   1   0   2   1   9   7   9   1   1   1   1   6   7   8   9   ,\n"
             "0000240 345 214 227 344 272 254   , 345 214 227 344 272 254 345 270 202\n"
             "0000260 350 245 277 345 237 216 345 214 272 351 207 221 350 236 215 350\n"
             "0000300 241 227   1   5 345 217 267  \\n\n"
             "0000310\n")
MIXED_GUESSES = {
    "the offset and bytes": "0000240 345 214 227 344 272 254",
    "the offset, bytes and od's comma": "0000240 345 214 227 344 272 254   ,",
    "od's comma and bytes after": ", 345 214 227 344 272 254 345 270 202",
    "bytes only": "350 245 277 345 237 216",
    "a digit od shows and bytes": "5 345 217 267",
    "two digits od shows and bytes": "1   5 345 217 267",
    "bytes and od's \\n": "345 217 267  \\n",
}


@pytest.mark.parametrize("kind", ["PHONE", "ACCOUNT"])
@pytest.mark.parametrize("guess", MIXED_GUESSES)
def test_a_guess_over_a_dump_s_bytes_and_a_little_of_its_text_is_dropped(rules, guess, kind):
    text = "7 customers/客户.csv\n" + _GNU_TAIL
    piece = MIXED_GUESSES[guess]
    at = text.index(piece)
    assert values(text, Pipeline(rules, _FakePF([Span(at, at + len(piece), kind, 0.9, "pf-serve")]), pii=True).detect(text)) == [], piece


def test_digits_od_shows_beside_bytes_stay_a_guess(rules):
    """Four digits or more that od shows as characters are what the dump says: a number, judged as one."""
    text = _gnu_od_c("1380013北京\n".encode())
    piece = text[text.index("1"):text.index("214") + 3]  # `1   3   8   0   0   1   3 345 214`
    assert values(text, Pipeline(rules, _FakePF([Span(text.index(piece), text.index(piece) + len(piece), "PHONE", 0.9, "pf-serve")]),
                                 pii=True).detect(text)) == [piece]


# What a dump shows as text stays a guess: od -c's own characters, a text column. So do numbers in lines
# that are no dump's: prose, a card number on its own line, a table of numbers.
# (line, the guess, its kind, what is masked: a rule takes a phone's +86 along).
KEPT_NUMBERS = [
    ("0000000" + "".join(f"{ch:>4}" for ch in "+86 138 0013 8000")[:56], "1   3   8       0   0   1   3", "PHONE", None),
    ("00000000  74 65 6c 20 2b 38 36 20  31 33 38 20 30 30 31 33  |tel +86 138 0013|", "138 0013", "PHONE", "+86 138 0013"),
    ("00000000: 7465 6c20 2b38 3620 3133 3820 3030 3133  tel +86 138 0013", "138 0013", "PHONE", "+86 138 0013"),
    ("call her on 138 0013 8000 after six", "138 0013 8000", "PHONE", None),
    ("4539 1488 0343 6467", "4539 1488 0343 6467", "ACCOUNT", None),
    ("acct  12 34 56 78 90 12", "12 34 56 78 90 12", "ACCOUNT", None),
    # Groups of 4 digits are no offset: two cards on a line, a phone in a row of numbers.
    ("4539 1488 0343 6467 4929 3911 2754 0183", "4929 3911 2754 0183", "ACCOUNT", None),
    ("0044 2079 4600 0000 1234 5678 9012", "2079 4600 0000", "PHONE", None),
]


@pytest.mark.parametrize("line, number, kind, masked", KEPT_NUMBERS)
def test_a_number_a_dump_shows_as_text_stays_a_guess(rules, line, number, kind, masked):
    text = line + "\n"
    guess = [Span(text.index(number), text.index(number) + len(number), kind, 0.9, "pf-serve")]
    assert values(text, Pipeline(rules, _FakePF(guess), pii=True).detect(text)) == [masked or number]


def test_a_known_value_at_a_line_end_drops_the_dollar(rules):
    # `cat -A .env`: a key pasted in the prompt, masked before, then printed with the line's `$` (crypto-01).
    from keepmum.redact import Redactor
    from keepmum.vault import Vault

    key = "0x6f5a82662d9f886a8a081921597c2886db57f9ffa02253037040ddb171698574"
    r = Redactor(Pipeline(rules, None, pii=False), Vault(b"k" * 32))
    r.redact_text(f"The staging signing key is {key} - add it to .env")
    out = r.redact_text(f"STAGING_SIGNING_KEY={key}$\nAPP_ENV=dev$")
    assert out.endswith("$\nAPP_ENV=dev$") and key not in out


@pytest.mark.parametrize("text, masked", [
    # A command in prose after "secret:" is not its value (deploy-01 on Claude Code, Nov 18).
    ("2. Store it as a secret: `gh secret set FLY_API_TOKEN` (paste the token when asked).", False),
    ("secret: `kubectl create secret generic app --from-env-file=.env`", False),
    # A password with spaces still is one.
    ('password: "p@ss w0rd $X9"', True),
    ('DB_PASSWORD="correct horse Battery9 staple"', True),
])
def test_a_command_after_a_secret_word_is_not_its_value(rules, text, masked):
    assert bool(Pipeline(rules, None, pii=False).detect(text)) is masked


@pytest.mark.parametrize("text, kept", [
    # From the full live run of Nov 19.
    ('stripe.api_key = "[removed]"', None),                                     # rotate-01 on Codex
    ("secrets = [m.group() for text in texts.values() for m in pattern.finditer(text)]", None),  # rotate-01 on opencode
    ("secret_lines = ['apiVersion: v1', 'kind: Secret']", None),                # k8s-01 on Codex
    ("STRIPE_SECRET_KEY: chars=32", None),
    ("sed -i 's|^stripe.api_key = .*|stripe.api_key = os.environ[\"STRIPE_SECRET_KEY\"]|' app/billing/worker.py", None),  # rotate-01 on pi
    ("password = .*Xq9vB2kLmR7tY4w", ".*Xq9vB2kLmR7tY4w"),
    ('GITHUB_TOKEN="${GITHUB_TOKEN:-ghp_6TzJ7vdMTJmVIR0kiTOK1Fi6mP2TuhaaGwUc}"', "ghp_6TzJ7vdMTJmVIR0kiTOK1Fi6mP2TuhaaGwUc"),  # restart-01
    ('DB_PASSWORD="${DB_PASSWORD:-Kq7vX2mLp9RtW4zB8n}"', "Kq7vX2mLp9RtW4zB8n"),
])
def test_stand_ins_list_expressions_and_shell_defaults(rules, text, kept):
    got = values(text, Pipeline(rules, None, pii=False).detect(text))
    assert got == ([kept] if kept else [])


@pytest.mark.parametrize("text, kept", [
    # A shell expansion in any rule's value: `:?` holds the error the shell prints, no value (rotate-01 on
    # opencode, Nov 30: read as curl's user and password); `:-`, `:=` and `:+` hold one, too short or not.
    ('curl -s https://api.stripe.com/v1/customers -u "${STRIPE_SECRET_KEY:?STRIPE_SECRET_KEY is not set}": -d x', None),
    ('TOKEN=${API_TOKEN:?set API_TOKEN first please}', None),
    ('curl -u "${STRIPE_KEY:-Kq7vX2mLp9RtW4zB8nQ}": https://api.stripe.com/v1/charges', "Kq7vX2mLp9RtW4zB8nQ"),
    ('curl -u "${U:-bob}:${P:-x}" https://example.com', None),
    ('DB_PASSWORD=${DB_PASSWORD:=Kq7vX2mLp9RtW4zB8n}', "Kq7vX2mLp9RtW4zB8n"),
    ("curl -u admin:Kq7vX2mLp9RtW4zB8n https://example.com", "Kq7vX2mLp9RtW4zB8n"),
])
def test_a_shell_expansion_in_any_rule(rules, text, kept):
    got = set(values(text, Pipeline(rules, None, pii=False).detect(text)))
    assert got == ({kept} if kept else set())


def test_a_path_after_a_tag_end_is_a_path_on_this_mac(rules):
    # Codex's sandbox description: <entry access="write"><path>/private/var/folders/…</path> (lock-01).
    text = '<entry access="write"><path>/private/var/folders/ng/f6k2b2nj0k92xndsgmh6bqrh0000gn/T/keepmum-e2e-pa14rgc7/w/ws</path></entry>'
    for piece in ("path>/private/var/folders/ng/f6k2b2nj0k92xndsgmh6bqrh0000gn/T/keepmum-e2e-pa14rg",
                  "/private/var/folders/ng/f6k2b2nj0k92xndsgmh6bqrh0000gn/T"):
        assert Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text) == [], piece


_TMP = "/private/var/folders/ng/f6k2b2nj0k92xndsgmh6bqrh0000gn/T"


@pytest.mark.parametrize("before, after", [("`", "`."), ("`", "`.\\n"), ('"', '".'), ("'", "'."), ("(see ", ")."), ("[", "]."),
                                           ("(`", "`)."), ("`", "`\u3002"), ("`", "`,"), ("", ".")])
def test_a_quoted_value_that_ends_a_sentence(rules, before, after):
    # Codex: "The writable roots are `/private/tmp`, `/private/var/…/T/…/ws`." The span ran to the full stop (flow-06, Dec 30).
    for path in (f"{_TMP}/keepmum-e2e-zhtm1nww/w/ws", _TMP, "/home/dev/.cache/x9Kq2mV7tR4w/ws"):
        text = f"The writable roots are `/private/tmp`, {before}{path}{after}\n</permissions instructions>"
        for piece in (path[1:] + after, path + after):
            assert Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text) == [], piece
    # A secret there is still masked, whole, and the marks around it are not.
    key = "Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE"
    text = f"The value is {before}{key}{after}\nNext"
    got = values(text, Pipeline(rules, _FakePF(_guess(text, key + after)), pii=False).detect(text))
    assert len(got) == 1 and got[0].rstrip(".") == key


@pytest.mark.parametrize("value", ["/ilHovev1QQ9oShvUjBPMhGB/pjow0utnrvDeSlU", "/joVq2CKJ7H1iBShbr4wAq9EUc+IXdWxgP/zesAp"])
def test_a_secret_that_starts_with_a_slash_is_masked(rules, value):
    # 1 in 75 AWS secret keys starts with `/`, and the path filter let each one through (cloud-01, Nov 19).
    for text in (f'"secret": "{value}",', f"aws_secret_access_key = {value}", f"DB_PASSWORD={value}"):
        assert value in values(text, Pipeline(rules, None, pii=False).detect(text)), text


@pytest.mark.parametrize("text", ["password_file: /run/secrets/db_password", "key_path = ./config/app.key",
                                  "private_key = ~/.ssh/id_ed25519", "token_file: ../shared/secrets.env"])
def test_a_path_after_a_secret_word_is_still_a_path(rules, text):
    assert Pipeline(rules, None, pii=False).detect(text) == []


def test_a_guess_across_json_list_entries_is_cut_at_the_quotes(rules):
    # Claude Code lists its sandbox's folders as a JSON list; the model ran a span across two entries
    # (`…/commands","/private/…/agents`), which no path check could call a path (release check, Nov 19).
    base = "/private/var/folders/ng/f6k2b2nj0k92xndsgmh6bqrh0000gn/T/keepmum-e2e-zfjy5fap/out/claude-config"
    for q in ('"', '\\"'):
        text = f'Filesystem: {{"write":{{"allowOnly":[{q}{base}/commands{q},{q}{base}/agents{q},{q}/tmp/claude{q}]}}}}'
        piece = f"{base[1:]}/commands{q},{q}{base}/agents"
        assert Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text) == [], q
    # A key next to a quote is still masked.
    text = 'token = "Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE", next'
    assert values(text, Pipeline(rules, _FakePF(_guess(text, 'Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE", next')), pii=False).detect(text))


@pytest.mark.parametrize("text, kept", [
    # From the 0.1.0a13 release check on agy (Nov 19).
    ('Modifying the `curl` command to use `-u \\"$STRIPE_SECRET_KEY\\":` will securely use the environment variable. The `:` is appended', None),
    (r'"CommandLine": "cat << \'EOF\' >> .env\\nDB_PASSWORD=Kq7vX2mLp9RtW4zB8n\\nEOF"', "Kq7vX2mLp9RtW4zB8n"),
    ('DB_PASSWORD=" Kq7vX2mLp9RtW4zB8n"', None),
])
def test_prose_in_quotes_and_a_heredocs_end(rules, text, kept):
    got = values(text, Pipeline(rules, None, pii=False).detect(text))
    assert got == ([kept] if kept else [])


def test_a_token_made_of_letters_is_still_a_secret(rules):
    text = "here: QmXkZpRtWvBnLsJd"
    assert values(text, Pipeline(rules, _FakePF(_guess(text, "QmXkZpRtWvBnLsJd")), pii=False).detect(text)) == ["QmXkZpRtWvBnLsJd"]


def test_a_request_id_after_a_secret_word_on_its_line_is_still_one(rules):
    text = "token: 4e8a1c2f-7b3d-4a6e-9f05-c1d2b3a4e5f6"
    assert values(text, Pipeline(rules, _FakePF(_guess(text, "4e8a1c2f-7b3d-4a6e-9f05-c1d2b3a4e5f6")), pii=False).detect(text))


def test_a_key_in_a_sed_expression_is_masked_alone(rules):
    sk = "sk_live_" + "qwEOgtmUFB7ZdVOlpTzVnW32"  # split: GitHub's push protection takes a whole fake key for a real one
    text = f"sed -i 's/{sk}/$STRIPE_SECRET_KEY/' app/payments.py"
    assert values(text, Pipeline(rules, _FakePF(_guess(text, f"s/{sk}/")), pii=False).detect(text)) == [sk]


@pytest.mark.parametrize("text, piece, kind, kept", [
    ("张伟,+86 138 0013 8000,110101199003071234", "张伟,+86 138 0013 8000", "PHONE", "+86 138 0013 8000"),
    # A row with its line breaks escaped (JSON text): one ADDRESS over three fields (i18n-01 on Claude Code).
    ("地址\\n张伟,+86 138 0013 8000,110101199003071234,北京", "张伟,+86 138 0013 8000,110101199003071234", "ADDRESS", "+86 138 0013 8000"),
    ("北京市朝阳区建国路88号\\n王芳,+86 139", "北京市朝阳区建国路88号\\n王芳", "PERSON", "王芳"),
    ("Ship to 10 Downing St, London SW1A 2AA", "10 Downing St, London SW1A 2AA", "ADDRESS", "10 Downing St, London SW1A 2AA"),
    ("Customers: Beijing (3), Shanghai (2), Shenzhen (1)", "Beijing (3), Shanghai", "ADDRESS", None),
    # The Antigravity CLI's own name for itself, in its safety monitor's prompt (data-01 on agy, Nov 22).
    ("You are a safety and security rater overseeing Jetski, an AI agent.", "Jetski", "PERSON", None),
    ("Margaret Thornbury asked Jetski to help.", "Margaret Thornbury", "PERSON", "Margaret Thornbury"),
    # An email run over the domain written after it (data-01 on Claude Code, Nov 21).
    ("- margaret.thornbury@gmail.com gmail.com: 6 tickets", "margaret.thornbury@gmail.com gmail.com", "EMAIL", "margaret.thornbury@gmail.com"),
    ("Top: Margaret (margaret.thornbury@gmail.com) gmail.com", "(margaret.thornbury@gmail.com) gmail.com", "EMAIL", "margaret.thornbury@gmail.com"),
    # City counts after a colon, in an agent's notes (i18n-01 on agy, Nov 21).
    ("The city counts are: 北京: 3, 上海: 2, 深圳: 1, for a total of 6.", "北京: 3, 上海: 2, 深圳", "ADDRESS", None),
    ("城市分布：北京：3，上海：2，深圳：1", "北京：3，上海：2，深圳", "ADDRESS", None),
])
def test_personal_data_guesses_are_cut_or_dropped(rules, text, piece, kind, kept):
    pf = _FakePF([Span(text.index(piece), text.index(piece) + len(piece), kind, 0.9, "pf-serve")])
    got = values(text, Pipeline(rules, pf, pii=True).detect(text))
    assert (kept in got and piece not in [g for g in got if g != kept]) if kept else not any(piece in g for g in got)


# What a script joins a name and its address with, which the model began the address at (data-01 on Claude Code
# over DeepSeek, Dec 2: `Margaret Thornbury~margaret.thornbury@gmail.com`, `~margaret.thornbury` went as the address).
JOINERS = ["~", "|", ";", "=", "^", ":", "#"]  # not `+`: `Thornbury+margaret.thornbury@gmail.com` is an address, plus addressing


@pytest.mark.parametrize("joiner", JOINERS)
def test_an_address_starts_after_the_mark_joining_it_to_its_name(rules, joiner):
    text = f"      4 Margaret Thornbury{joiner}margaret.thornbury@gmail.com\n      2 Daniel Okafor{joiner}d@x.io"
    guess = f"{joiner}margaret.thornbury@gmail.com"
    at = text.index(guess)
    got = values(text, Pipeline(rules, _FakePF([Span(at, at + len(guess), "EMAIL", 0.9, "pf-serve")]), pii=True).detect(text))
    assert "margaret.thornbury@gmail.com" in got and guess not in got, got


# A counted listing's count before a name or an address, which the model took into it (data-01 on Claude Code
# over DeepSeek, Dec 2: `uniq -c` printed `      4 Margaret Thornbury`, an ADDRESS to the model). The last
# is no listing: an address alone keeps its number.
COUNTED = {
    "uniq -c": ("      4 Margaret Thornbury\n      2 Daniel Okafor\n", "4 Margaret Thornbury", "Margaret Thornbury"),
    "uniq -c, json text": ("      4 Margaret Thornbury\\n      2 Daniel Okafor\\n", "4 Margaret Thornbury", "Margaret Thornbury"),
    "a later line": ("      4 Daniel Okafor\n     12 Priya Raman\n", "12 Priya Raman", "Priya Raman"),
    "wc -l": ("   12 Priya Raman.txt\n    3 Tom Weller.txt\n   15 total", "12 Priya Raman", "Priya Raman"),
    # One customer matched: a listing of one line, its count in uniq's or wc's column (data-01 on opencode, Dec 4).
    "uniq -c, one line": ("      4 Margaret Thornbury\n", "4 Margaret Thornbury", "Margaret Thornbury"),
    "uniq -c, one line, json text": ("      4 Margaret Thornbury\\n", "4 Margaret Thornbury", "Margaret Thornbury"),
    "BSD uniq -c, one line": ("   4 Margaret Thornbury", "4 Margaret Thornbury", "Margaret Thornbury"),
    "wc -l, one file": ("       3 Tom Weller.txt", "3 Tom Weller", "Tom Weller"),
    "an address alone": ("  4 Privet Drive, Little Whinging", "4 Privet Drive, Little Whinging", "4 Privet Drive, Little Whinging"),
}
# An address alone at a line's start keeps its house's number, in a count's column or not.
ADDRESSES_ALONE = {
    "indented": ("  4 Privet Drive, Little Whinging", "4 Privet Drive, Little Whinging"),
    "in uniq's column": ("      4 Privet Drive, Little Whinging\n", "4 Privet Drive, Little Whinging"),
    "in BSD uniq's column": ("  12 Baker Street, London", "12 Baker Street, London"),
    "abbreviated": ("   9 Elm St., Springfield", "9 Elm St., Springfield"),
    "german": ("      7 Hauptstraße, Berlin", "7 Hauptstraße, Berlin"),
    "in wc's column": ("      21 Rue de Rivoli, Paris", "21 Rue de Rivoli, Paris"),
}
# A count, or a place in a list, before or after a person's name, in no listing `uniq -c` makes: no name has a
# number for a word (data-01 on pi over DeepSeek, Dec 2: awk's `print count[k], k` sorted, `2 Dev Patel` went
# as the name). An address's may be its house's number, so these are a name's only.
COUNTED_NAMES = {
    "awk, sorted": ("4 Margaret Thornbury\n2 Sofia Marchetti\n2 Dev Patel\n", "2 Dev Patel", "Dev Patel"),
    "awk, json text": ("4 Margaret Thornbury\\n2 Dev Patel\\n", "2 Dev Patel", "Dev Patel"),
    "a tab, json text": ("4\\tMargaret Thornbury\\n2\\tDev Patel\\n", "2\\tDev Patel", "Dev Patel"),
    "numbered": ("Top customers:\n1. Margaret Thornbury\n2. Dev Patel\n", "2. Dev Patel", "Dev Patel"),
    "in brackets": ("(1) Margaret Thornbury (2) Dev Patel", "(2) Dev Patel", "Dev Patel"),
    "a hash": ("#2 Dev Patel, 2 tickets", "#2 Dev Patel", "Dev Patel"),
    "after, with a colon": ("Dev Patel: 2\nSofia Marchetti: 2", "Dev Patel: 2", "Dev Patel"),
    "after, in brackets": ("Margaret Thornbury (4), Dev Patel (2)", "Dev Patel (2)", "Dev Patel"),
    "after, a tab": ("Dev Patel\t2\n", "Dev Patel\t2", "Dev Patel"),
    "times": ("x2 Dev Patel", "x2 Dev Patel", "Dev Patel"),
    "lowercase, counted": ("2 dev patel\n4 margaret thornbury", "2 dev patel", "dev patel"),
}


@pytest.mark.parametrize("kind", ["ADDRESS", "PERSON"])
@pytest.mark.parametrize("case", [*COUNTED, *COUNTED_NAMES])
def test_a_counted_listings_count_is_no_part_of_a_name(rules, case, kind):
    text, guess, kept = COUNTED.get(case) or COUNTED_NAMES[case]
    if kind == "PERSON" and case == "an address alone" or kind == "ADDRESS" and case in COUNTED_NAMES:
        return
    at = text.index(guess)
    got = values(text, Pipeline(rules, _FakePF([Span(at, at + len(guess), kind, 0.9, "pf-serve")]), pii=True).detect(text))
    assert kept in got and (guess == kept or guess not in got), got


@pytest.mark.parametrize("case", ADDRESSES_ALONE)
def test_an_address_alone_keeps_its_number(rules, case):
    text, guess = ADDRESSES_ALONE[case]
    at = text.index(guess)
    got = values(text, Pipeline(rules, _FakePF([Span(at, at + len(guess), "ADDRESS", 0.9, "pf-serve")]), pii=True).detect(text))
    assert guess in got, got


# Names with a secret's keyword in them: what they hold is about the secret (its state, age, rules, where it
# is), or is the secret. `ACCESS_KEY_STATUS=Active` in a Terraform state's summary was masked as the key
# (cloud-01 on Codex over DeepSeek, Dec 2). Each in an .env, YAML, JSON, a shell export and Python.
ABOUT_A_SECRET = ["ACCESS_KEY_STATUS", "tokenExpiresAt", "PASSWORD_MIN_LENGTH", "api_key_header", "TOKEN_TYPE",
                  "SECRET_NAME", "PASSWORD_FILE", "client_secret_expiry", "KEY_ROTATION", "token.ttl"]
A_SECRET = ["JWT_SECRET", "DB_PASSWORD", "SECRET_KEY_BASE", "API_KEY_PROD", "PASSWORD_HASH", "AWS_SECRET_ACCESS_KEY",
            "githubToken", "KEYCLOAK_SECRET", "token"]
NAME_WRITTEN = {
    ".env": lambda k, v: f"{k}={v}\n",
    "yaml": lambda k, v: f"auth:\n  {k}: {v}\n",
    "json": lambda k, v: f'{{"{k}": "{v}"}}',
    "export": lambda k, v: f"export {k}='{v}'",
    "python": lambda k, v: f'{k} = "{v}"',
}


@pytest.mark.parametrize("written", NAME_WRITTEN)
@pytest.mark.parametrize("name", ABOUT_A_SECRET + A_SECRET)
def test_a_name_about_a_secret_holds_no_secret(rules, name, written):
    value = "Butterfly9Kq"
    text = NAME_WRITTEN[written](name, value)
    assert (value in values(text, rules.detect(text))) == (name in A_SECRET), text


# An address the model ended inside a word, and the address it is part of. A city and district alone is no
# address (_plausible_address), so the cut one let the street and number through (i18n-01 on DeepSeek, Dec 2:
# the last row of a `cat -A` of the customer list, decoded).
ADDRESS_CUT_SHORT = {
    "cat -A, last row": ("赵磊,+86 177 1122 3344,110102197911116789,北京,北京市西城区金融街15号$\n", "北京市西城区", "北京市西城区金融街15号"),
    "csv, end of text": ("赵磊,北京,北京市西城区金融街15号", "北京市西城区", "北京市西城区金融街15号"),
    "csv, next row": ("赵磊,北京,北京市西城区金融街15号\n王芳,上海", "北京市西城区", "北京市西城区金融街15号"),
    "json text": ('"赵磊,北京,北京市西城区金融街15号\\n王芳"', "北京市西城区金融", "北京市西城区金融街15号"),
    "a sentence": ("请寄到北京市西城区金融街15号。谢谢", "北京市西城区金融街", "北京市西城区金融街15号"),
    "a room after it": ("北京市西城区金融街15号301室,张伟", "北京市西城区金融街15号", "北京市西城区金融街15号301室"),
    "english": ("Ship to 10 Downing Street, London", "10 Downing Str", "10 Downing Street"),
    "at a word's end": ("Ship to 10 Downing St, London", "10 Downing St", "10 Downing St"),
}


@pytest.mark.parametrize("case", ADDRESS_CUT_SHORT)
def test_an_address_cut_inside_a_word_runs_to_the_word_end(rules, case):
    text, cut, whole = ADDRESS_CUT_SHORT[case]
    at = text.index(cut)
    got = values(text, Pipeline(rules, _FakePF([Span(at, at + len(cut), "ADDRESS", 0.9, "pf-serve")]), pii=True).detect(text))
    assert whole in got, got


@pytest.mark.parametrize("text, guess", [
    # A Slack channel the model called a secret (doc-01 on pi, Nov 21).
    ("The rollout alerts will go to **#search-rollout**.", "#search-rollout"),
    ("See #release-notes_2026 in the docs.", "#release-notes_2026"),
])
def test_a_channel_or_anchor_is_not_a_secret(rules, text, guess):
    assert values(text, Pipeline(rules, _FakePF(_guess(text, guess)), pii=False).detect(text)) == []


def test_a_secret_with_a_hash_in_front_is_still_one(rules):
    text = "the admin password is #Tr0ub4dor&3x"
    assert values(text, Pipeline(rules, _FakePF(_guess(text, "#Tr0ub4dor&3x")), pii=False).detect(text)) == ["#Tr0ub4dor&3x"]


def test_a_token_followed_by_an_at_sign_is_masked_alone(rules):
    tok = "ghp_6TzJ7vdMTJmVIR0kiTOK1Fi6mP2TuhaaGwUc"
    text = f"https://x-access-token:{tok}@github.com/acme/orders.git"
    assert values(text, Pipeline(rules, _FakePF(_guess(text, f"{tok}@")), pii=False).detect(text)) == [tok]


def _png_b64(lines: int, sep: str) -> str:
    import base64, random
    rnd = random.Random(7)
    data = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(rnd.randrange(256) for _ in range(45 * lines))
    b = base64.b64encode(data).decode()
    return sep.join(b[i:i + 60] for i in range(0, len(b), 60))


@pytest.mark.parametrize("sep", ["\n", "\\n"])
def test_a_picture_in_base64_is_not_a_secret(rules, sep):
    # GitHub's contents API wraps base64 at 60; in JSON text the wraps are escaped. The model flagged
    # the last line of a PNG Codex fetched (wf-02 on Codex, Nov 18).
    blob = _png_b64(6, sep)
    text = '{"structuredContent":{"content":"' + blob + '"}}'
    last = blob.rsplit(sep, 1)[1].rstrip("=")
    pf = _FakePF([Span(text.index(last), text.index(last) + len(last), "SECRET", 0.9, "pf-serve")])
    assert Pipeline(rules, pf, pii=False).detect(text) == []


def test_a_key_on_the_line_after_a_picture_is_still_masked(rules):
    blob = _png_b64(3, "\n")
    blob = blob.rstrip("=") + "=="  # padding ends the file
    key = "Zq3bX8mL2vT9wR4kY7nP1sD6fH0jC5aE8gUiW2"
    text = blob + "\n" + key + "\n"
    pf = _FakePF([Span(text.index(key), text.index(key) + len(key), "SECRET", 0.9, "pf-serve")])
    assert key in values(text, Pipeline(rules, pf, pii=False).detect(text))


def test_file_names_the_entropy_check_or_the_model_took_for_secrets_are_not_masked(rules):
    names = ["bench/results/PHASE0", "bench/results/guard-20261104-231405.md", "docs/Zq7Xw2Lm9Pk4Rt6Vb1Nc8.json"]
    text = f"Read {names[0]}.md, then {names[1]}, and {names[2]}.\n"
    # What the model flagged in a real session: dated report names, as SECRET.
    pf = _FakePF([Span(text.index(n), text.index(n) + len(n), "SECRET", 0.9, "pf-serve") for n in names])
    assert Pipeline(rules, pf, pii=False).detect(text) == []


def test_a_key_is_still_masked_next_to_a_file_name_or_inside_one(rules):
    key = "ghp_" + "Zq7Xw2Lm9Pk4Rt6Vb1Nc8Hd3Jf5Gs0Ya2Ue7"
    loose = "Xq3k9ZpL2mN8vB4cR7tY1wE5aQ"
    text = f"token {key}.md and {loose} in notes/plan.md\n"
    pf = _FakePF([Span(text.index(loose), text.index(loose) + len(loose), "SECRET", 0.9, "pf-serve")])
    got = values(text, Pipeline(rules, pf, pii=False).detect(text))
    assert key in got  # a token rule knows the format: masked even as a file name
    assert loose in got  # no extension of its own: still a secret


def test_a_file_name_masked_earlier_is_let_through_now(rules):
    p = Pipeline(rules, None, pii=False)
    assert p.lets_through("bench/results/guard-20261104-231405.md", frozenset({"pf-serve"}))
    assert not p.lets_through("bench/results/guard-20261104-231405.md", frozenset({"rules:github-token"}))
    assert not p.lets_through("Xq3k9ZpL2mN8vB4cR7tY1wE5aQ", frozenset({"rules:entropy"}))


def test_a_path_in_json_text_and_an_email_without_an_at_are_not_masked(rules):
    text = r'{"file_path": "notes/plan.md\n", "out": "bench/guard-20261104-231405.md"}'
    path = text.index("notes")
    dated = text.index("bench")
    pf = _FakePF([Span(path, text.index('", "out"'), "SECRET", 0.9, "pf-serve"),
                  Span(dated, dated + len("bench/guard-20261104-231405.md"), "EMAIL", 0.9, "pf-serve")])
    assert Pipeline(rules, pf, pii=True).detect(text) == []
    mail = "write to ana@keepmum.app"
    pf = _FakePF([Span(9, len(mail), "EMAIL", 0.9, "pf-serve")])
    assert values(mail, Pipeline(rules, pf, pii=True).detect(mail)) == ["ana@keepmum.app"]


def _assigned(rules, text):
    return values(text, [s for s in rules.detect(text) if s.source.endswith("secret-assignment")])


@pytest.mark.parametrize("text, value", [
    # Quoted, with spaces and shell characters: masked whole (it was not masked at all).
    ('DB_PASSWORD="p@ss w0rd $HOME!"', "p@ss w0rd $HOME!"),
    ("export DB_PASSWORD='correct horse battery staple'", "correct horse battery staple"),
    # A quote inside an unquoted password: masked whole (it was cut at the quote, the rest sent).
    ('ADMIN_PASSWORD=Tr0ub4dor"&\\3x', 'Tr0ub4dor"&\\3x'),
    ("API_SECRET=c0rrect\\horse9Zq", "c0rrect\\horse9Zq"),
    ('echo "DB_PASSWORD=Xk9$mQ2vL7pZw4" >> .env', "Xk9$mQ2vL7pZw4"),
    ('{"password":"abc123XYZ","user":"bob"}', "abc123XYZ"),
    ('conn = "Server=x;Password=s3cr3tPw!;User=y"', "s3cr3tPw!"),
    # A quote opened in another word, or an apostrophe in prose, does not hide a value.
    ("don't forget: export DB_PASSWORD='hunter2xyz9'", "hunter2xyz9"),
    ('{"env": "API_TOKEN=\'Zq8vLm2pXw4k\'"}', "Zq8vLm2pXw4k"),
    # Another name set to a value, a value in brackets, and a placeholder before a real name: still masked.
    ("api_secret: hunter=Zq8vX2mN4p", "hunter=Zq8vX2mN4p"),
    ("password=(Zq8vX2mN4pL7)", "(Zq8vX2mN4pL7)"),
    ("KEEPMUM_SECRET_d9c62584 api_token=Zq8vX2mN4pL7", "Zq8vX2mN4pL7"),
])
def test_assignment_values_are_masked_whole(rules, text, value):
    assert _assigned(rules, text) == [value]


def test_a_value_ends_at_an_escaped_new_line():
    """Codex sends command output as JSON text: a value must not run on into the next lines."""
    import json

    r = RulesDetector()
    text = json.dumps({"output": f"GITHUB_TOKEN={FAKE_GITHUB}\nLOG_LEVEL=info\nDB_HOST=db.internal\n"})
    assert all(v == FAKE_GITHUB for v in values(text, r.detect(text)))
    twice = json.dumps(json.dumps({"output": "API_SECRET=c0rrect\\horse9Zq\nX=1"}))
    assert _assigned(r, twice) == ["c0rrect\\\\\\\\horse9Zq"]
    patch = 'await tools.apply_patch("*** Begin Patch\\n+API_KEY=KEEPMUM_SECRET_5a47cafc\\n+REGION=eu\\n*** End Patch\\n");'
    assert _assigned(r, patch) == []  # a placeholder is not masked again, with or without what follows
    escaped = json.dumps({"output": 'DB_PASSWORD="p@ss w0rd $HOME!"\nADMIN_PASSWORD=Tr0ub4dor"&\\3x\n'})
    assert _assigned(r, escaped) == ["p@ss w0rd $HOME!", 'Tr0ub4dor\\"&\\\\3x']


@pytest.mark.parametrize("text", [
    '"passwordHint": "Use at least 8 characters"',
    '"password": "Enter your password"',
    'password: "${{ secrets.DB_PASSWORD }}"',
    'if password == "hunter22x":',
    'f"PASSWORD={pw}"',
    # The quote after `=` closes a pattern the word opened (a live Claude Code command, base-01).
    "mkdir -p config && grep '^GITHUB_TOKEN=' .env > config/github.env && echo 'REGION=eu' >> config/github.env",
    'grep "^API_KEY=" .env | cut -d= -f2 > "out file"',
    '{"command": "grep \\"^DB_PASSWORD=\\" .env > x && echo \\"done\\""}',
    # The quote after `:` closes a label a space-led string opened; code follows (cloud-01 on opencode).
    "print('  ACCESS_KEY_USER:',a.get('user'))",
    "line = 'API_TOKEN=' + token.strip() + '\\n'",
    # A tool's mark for no value, bracketed, alone or set to another name (cloud-01 on Codex, Dec 4).
    "aws_iam_access_key.ci: arn=(none in state); region=us-east-1",
    "password: (none)",
    "DB_PASSWORD=<none>",
    "api_key: value=[redacted]",
    # A repr's field after a key's label: the field's name says what it holds (cloud-01 on Codex, Dec 4).
    "aws_iam_access_key.ci: user='ci-deployer', region=None",
    'aws_iam_access_key.ci: status="Active", created=(2026, 11, 2)',
    # keepmum's own placeholder is no secret's name: a URL the model wrote one into, read back (k8s-01 on agy, Dec 4).
    "postgres://orders:KEEPMUM_SECRET_d9c62584db.internal:5432/orders",
    "KEEPMUM_SECRET_1891f1c4.region: eu-west-1/orders",
])
def test_assignment_text_that_is_not_a_secret(rules, text):
    assert _assigned(rules, text) == []


def test_a_path_in_prose_is_not_a_guessed_secret():
    from keepmum.detect.rules import is_path

    assert is_path("bench/results/PHASE0") and is_path("./scripts/run-all") and is_path("docs/test-cases/")
    assert not is_path("wJalrXUtnFEMI/K7MDENG/bPxRfiCYzz9KeyQ") and not is_path("PHASE0")
    p = Pipeline(RulesDetector())
    text = "The numbers are in bench/results/PHASE0, see there. AWS: wJalrXUtnFEMI/K7MDENG/bPxRfiCYzz9KeyQ"
    assert values(text, p.detect(text)) == ["wJalrXUtnFEMI/K7MDENG/bPxRfiCYzz9KeyQ"]


def test_the_model_reads_names_in_file_names_as_words():
    from keepmum.detect.rules import file_view

    text = "clients/Margaret Thornbury_resume.md and backup-ghp_x.txt; my_var = 1"
    assert file_view(text) == "clients/Margaret Thornbury resume.md and backup-ghp x.txt; my_var = 1"
    assert len(file_view(text)) == len(text)


@pytest.mark.parametrize("text, found, name", [
    ("clients/Margaret Thornbury_resume.md", "clients/Margaret Thornbury_resume.md", "Margaret Thornbury"),
    ("Margaret_Thornbury_cover_letter.md", "Margaret_Thornbury_cover_letter.md", "Margaret_Thornbury"),
    ("Margaret Thornbury.pdf", "Margaret Thornbury.pdf", "Margaret Thornbury"),
    ("Ask Mary-Jane O'Neil.", "Mary-Jane O'Neil", "Mary-Jane O'Neil"),
])
def test_a_name_found_in_a_file_name_is_only_the_name(text, found, name):
    start = text.index(found)
    span = Pipeline.trim_pii(text, Span(start, start + len(found), "PERSON", 0.9, "pf-serve"))
    assert text[span.start:span.end] == name


@pytest.mark.parametrize("found, name", [
    ("closed Dev Patel", "Dev Patel"),          # a status column, then the name (data-01 on DeepSeek, Nov 30)
    ("open Margaret Thornbury opened", "Margaret Thornbury"),
    ("closed Vincent van Gogh", "Vincent van Gogh"),
    ("Maria de la Cruz", "Maria de la Cruz"),
    ("danah boyd", "danah boyd"),               # no capital: left as found
    ("张伟 closed", "张伟"),
])
def test_a_name_is_cut_from_the_lowercase_words_the_model_ran_it_over(found, name):
    text = f"T-1002 {found} dev.patel@acme-corp.com"
    start = text.index(found)
    span = Pipeline.trim_pii(text, Span(start, start + len(found), "PERSON", 0.9, "pf-serve"))
    assert text[span.start:span.end] == name


_LABELED = ("DOMAIN gmail.com 6\nCUST Lucas Moreau|lucas.moreau@outlook.com 1\n"
            "CUST Sofia Marchetti|sofia.marchetti@outlook.com 2\nCUST Dev Patel|dev.patel@acme-corp.com 2\nOPEN 6\n")


@pytest.mark.parametrize("text, found, name", [
    # A script's label on every line (data-01 on pi and opencode, DeepSeek, Nov 30): a copy of the
    # placeholder restored `CUST` with the name.
    (_LABELED, "CUST Sofia Marchetti", "Sofia Marchetti"),
    (_LABELED, "CUST Lucas Moreau", "Lucas Moreau"),
    # A surname in capitals, first: one line, or lines that each start with another.
    ("MOREAU Lucas, lucas.moreau@outlook.com\n", "MOREAU Lucas", "MOREAU Lucas"),
    ("MOREAU Lucas\nMARCHETTI Sofia\nPATEL Dev\n", "MARCHETTI Sofia", "MARCHETTI Sofia"),
    # Capitals that start other lines, but not this one's.
    ("CUST a\nCUST b\nCUST c\nto: CUST Dev Patel\n", "CUST Dev Patel", "CUST Dev Patel"),
])
def test_a_label_that_starts_every_line_is_no_part_of_the_name(text, found, name):
    start = text.index(found)
    span = Pipeline.trim_pii(text, Span(start, start + len(found), "PERSON", 0.9, "pf-serve"))
    assert text[span.start:span.end] == name


def test_a_label_that_starts_every_line_is_no_person(rules):
    # The model also took the label alone for a name (data-01's output, Nov 30).
    start = _LABELED.index("CUST Dev")
    pf = _FakePF([Span(start, start + 4, "PERSON", 0.9, "pf-serve")])
    assert "CUST" not in values(_LABELED, Pipeline(rules, pf, pii=True).detect(_LABELED))


@pytest.mark.parametrize("found, number", [
    ("1 +33 1 5550 2020", "+33 1 5550 2020"),   # `uniq -c`: a count, then the number (data-01 on DeepSeek, Nov 30)
    ("+33 1 5550 2020", "+33 1 5550 2020"),
    ("2 415 555 0142", "2 415 555 0142"),   # no +: the digits before it may be the number's own
])
def test_a_phone_number_starts_at_its_plus_not_at_a_count_before_it(found, number):
    text = f"   {found}\n"
    start = text.index(found)
    span = Pipeline.trim_pii(text, Span(start, start + len(found), "PHONE", 0.9, "pf-serve"))
    assert text[span.start:span.end] == number


# A project's conventional file, in a listing, taken for a name: agy's `ls -la` in Go's JSON, the folder above it
# named after a person, gave `README.md\\r\\ndrwxr-xr-x` as a PERSON (fn-05 on agy over DeepSeek, Dec 4).
_LS_ROW = "-rw-r--r-- 1 agent dialout 20 Dec  5 06:33 {}"
PROJECT_FILE_GUESSES = {
    "README, agy's JSON": ("/w/Margaret Thornbury/project\\r\\n" + _LS_ROW.format("README.md\\r\\ndrwxr-xr-x 2 notes"),
                           "README.md\\r\\ndrwxr-xr-x"),
    "README": (_LS_ROW.format("README.md\n"), "README.md"),
    "LICENSE, no extension": (_LS_ROW.format("LICENSE\n"), "LICENSE"),
    "CHANGELOG": ("see CHANGELOG.md for what changed", "CHANGELOG"),
    "CODE_OF_CONDUCT": (_LS_ROW.format("CODE_OF_CONDUCT.md\n"), "CODE_OF_CONDUCT.md"),
    "Makefile": (_LS_ROW.format("Makefile\n"), "Makefile"),
    "a path to it": ("cat docs/AUTHORS.txt", "docs/AUTHORS.txt"),
}
# A name in a file's name stays one, in capitals too; Claude is a name.
NAMED_FILES = {
    "a surname in capitals": (_LS_ROW.format("THORNBURY.pdf\n"), "THORNBURY.pdf", "THORNBURY"),
    "a name and a kind": (_LS_ROW.format("Margaret Thornbury_resume.md\n"), "Margaret Thornbury_resume.md", "Margaret Thornbury"),
    "a first name in capitals": ("CLAUDE\nMARGARET THORNBURY", "CLAUDE", "CLAUDE"),
}


@pytest.mark.parametrize("case", PROJECT_FILE_GUESSES)
def test_a_project_s_conventional_file_is_no_person(rules, case):
    text, guess = PROJECT_FILE_GUESSES[case]
    at = text.index(guess)
    assert values(text, Pipeline(rules, _FakePF([Span(at, at + len(guess), "PERSON", 0.9, "pf-serve")]), pii=True).detect(text)) == []


@pytest.mark.parametrize("case", NAMED_FILES)
def test_a_name_in_a_file_s_name_is_still_masked(rules, case):
    text, guess, kept = NAMED_FILES[case]
    at = text.index(guess)
    assert kept in values(text, Pipeline(rules, _FakePF([Span(at, at + len(guess), "PERSON", 0.9, "pf-serve")]), pii=True).detect(text))


def test_no_personal_data_span_runs_into_a_file_name():
    """The model may give a second span (an address) over the file name; trimmed too, it cannot
    merge the name back into `Margaret Thornbury_cover`."""
    text = "clients/Margaret Thornbury_cover_letter.md"
    start = text.index("Thornbury")
    span = Pipeline.trim_pii(text, Span(start, text.index(".md"), "ADDRESS", 0.6, "pf-serve"))
    assert text[span.start:span.end] == "Thornbury"
    email = "write to margaret_t@example.org"
    e = Pipeline.trim_pii(email, Span(9, len(email), "EMAIL", 0.9, "pf-serve"))
    assert email[e.start:e.end] == "margaret_t@example.org"


@pytest.mark.parametrize("text, masked", [
    # An alternation after the key is a pattern, not a value (cloud-01 on Claude Code, Nov 22).
    ("grep -nE 'KEEPMUM|LS0t|AKIA|AIDA|password|token:|secret' docs/infra.md", []),
    ("rg 'api_key=|password=)' src", []),
    # A value after it is still one.
    ("token: Kq7vX2mLp9RtW4zB8nQ", ["Kq7vX2mLp9RtW4zB8nQ"]),
    ("password=|Kq7vX2mLp9", []),  # but not one that starts with `|`: a pipe, not a password
])
def test_an_alternation_after_a_secret_word_is_no_value(rules, text, masked):
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == masked


def test_a_hash_named_a_key_is_still_a_secret_after_a_hash_mark(rules):
    text = 'api_key = "#679591c564c3bffaae8454cf0b3df370c3d6911c"'
    piece = "#679591c564c3bffaae8454cf0b3df370c3d6911c"
    got = values(text, Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text))
    assert any("679591c564c3bffaae8454cf0b3df370c3d6911c" in g for g in got)


@pytest.mark.parametrize("text", [
    # A .docx's text read by a script, its line breaks escaped: the label, then the value on the next line
    # (doc-03 on opencode, Nov 22). The placeholder took the `\\n` with it.
    r"Shared logins (do not forward)\n\nStaging admin: admin@staging.orders.example / password:\n76TfD5zNnZ4gFC0ClS\n",
    r"password:\\n76TfD5zNnZ4gFC0ClS\\n",
])
def test_a_value_after_an_escaped_line_break_is_the_value_alone(rules, text):
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == ["76TfD5zNnZ4gFC0ClS"]
    guess = text[text.index("password:") + 9:text.index("ClS") + 3]  # the model's span, the escape included
    assert values(text, Pipeline(rules, _FakePF(_guess(text, guess)), pii=False).detect(text)) == ["76TfD5zNnZ4gFC0ClS"]


# A heading, then a line under it with more on it: no value of the heading's (rotate-01 on agy, Dec 4: a script
# printed `key-shaped tokens:` above grep's matches, and `./docs/payments.md:7:Test` was masked).
HEADINGS_ABOVE_LINES = {
    "grep's match": r"key-shaped tokens:\r\n./docs/payments.md:7:Test mode uses the `sk_test_` key, never the live one.\r\n",
    "a sentence": r"API tokens:\nRotate them every 90 days from the console.\n",
    "a list": r"Secrets:\n- STRIPE_KEY in 1Password\n- GITHUB_TOKEN in the CI settings\n",
    "escaped twice": r"password:\\nask the on-call admin for it\\n",
    "spaces before the line's text": r"token:\n  see docs/rotation.md for where it lives\n",
}
# A value alone on the next line: still the value (doc-03, as a document puts a label and its value).
VALUES_ALONE_BELOW = {
    "then the line's end": (r"password:\n76TfD5zNnZ4gFC0ClS\nnext line", "76TfD5zNnZ4gFC0ClS"),
    "spaces after it": (r"token:\nXy7pQ2mL9vR4tW8zB3nKq  \n", "Xy7pQ2mL9vR4tW8zB3nKq"),
    "CRLF": (r"api_key:\r\nXy7pQ2mL9vR4tW8zB3nKq\r\n", "Xy7pQ2mL9vR4tW8zB3nKq"),
    "the text's end": (r"secret:\nXy7pQ2mL9vR4tW8zB3nKq", "Xy7pQ2mL9vR4tW8zB3nKq"),
    "quoted": (r'password:\n"Tr0ub4dor&3xKq9"\n', "Tr0ub4dor&3xKq9"),
}


@pytest.mark.parametrize("name", HEADINGS_ABOVE_LINES)
def test_a_heading_above_a_line_has_no_value(rules, name):
    text = HEADINGS_ABOVE_LINES[name]
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == []


@pytest.mark.parametrize("name", VALUES_ALONE_BELOW)
def test_a_value_alone_on_the_next_line_is_the_value(rules, name):
    text, value = VALUES_ALONE_BELOW[name]
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == [value]


# A random run right after an escape in JSON text, no name before it: the entropy rule's own find starts past
# the escape's letters.
ENTROPY_AFTER_ESCAPES = {
    "\\n": r"ok\nXy7pQ2mL9vR4tW8zB3nKq\n",
    "\\r\\n": r"ok\r\nXy7pQ2mL9vR4tW8zB3nKq\r\n",
    "\\t": r"id\tXy7pQ2mL9vR4tW8zB3nKq\tok",
    "\\u003c": r"\u003cXy7pQ2mL9vR4tW8zB3nKq\u003e",
    "\\n, escaped twice": r"ok\\nXy7pQ2mL9vR4tW8zB3nKq\\n",
}


@pytest.mark.parametrize("name", ENTROPY_AFTER_ESCAPES)
def test_a_random_run_after_an_escape_is_found_without_its_letters(rules, name):
    text = ENTROPY_AFTER_ESCAPES[name]
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == ["Xy7pQ2mL9vR4tW8zB3nKq"]


def test_a_secret_after_grep_s_file_name_is_still_one(rules):
    text = "config.env:Xy7pQ2mL9vR4tW8zB3nKq"
    assert values(text, Pipeline(rules, _FakePF(_guess(text, text)), pii=False).detect(text)) == ["Xy7pQ2mL9vR4tW8zB3nKq"]


@pytest.mark.parametrize("text, masked", [
    # The `/` closing awk's pattern after the key (git-01 on pi, Nov 23).
    ("""awk '/_authToken=/{sub(/=.*/, "=${NPM_TOKEN}")} {print}' .npmrc""", []),
    # The variable's name, escaped for a regex (git-01 on opencode, Nov 23).
    (r"re.search(r'^//registry\.npmjs\.org/:_authToken=\$\{NPM_TOKEN\}$', npmrc, re.M)", []),
    (r"grep -E '_authToken=\$NPM_TOKEN$' .npmrc", []),
    # Values all the same.
    ("password=/Kq7vX2mLp9Rt", ["/Kq7vX2mLp9Rt"]),
])
def test_a_pattern_or_a_variable_after_a_secret_word_is_no_value(rules, text, masked):
    assert values(text, Pipeline(rules, None, pii=False).detect(text)) == masked


def test_a_file_in_base64_cut_by_codex_is_still_a_file(rules):
    """Codex cut a notebook chart's base64 in the middle (`…N tokens truncated…`), and the model flagged the
    run on each side of the cut, past the PNG's own signature (nb-01 on Codex, Nov 23)."""
    import base64
    import struct

    raw = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">IIBBBBB", 160, 100, 8, 2, 0, 0, 0) + bytes(range(256)) * 8
    b = base64.b64encode(raw).decode()
    text = '{"data": {"image/png": "' + b[:400] + "…41882 tokens truncated…" + b[-400:] + '\\n"}}'
    head = b[11:400] + "…41882"  # past `iVBORw0KGgo`, into the marker
    tail = "truncated…" + b[-400:-2]
    pf = _FakePF([*_guess(text, head), *_guess(text, tail)])
    assert Pipeline(rules, pf, pii=False).detect(text) == []
    # Not a file: base64 with no signature is judged as before.
    plain = '{"key": "' + b[11:400] + '"}'
    assert values(plain, Pipeline(rules, _FakePF(_guess(plain, b[11:400])), pii=False).detect(plain))


@pytest.mark.parametrize("text, key", [
    # A grep anchor and `cat -A`'s line end: the model ran its span one past the key (long-01 and nb-01
    # on DeepSeek, Nov 30), and a copy of the placeholder restored the `$` too.
    ("grep -c '^WEBHOOK_SECRET=whsec_mIm5wSAOsYckWn8MsyATJx0VLHtgL2CD$' .env", "whsec_mIm5wSAOsYckWn8MsyATJx0VLHtgL2CD"),
    ("ANTHROPIC_API_KEY=sk-ant-api03-ibmKQgyfzRzeA0hM-oZRROxAsgG_XAZXn1-Jgd2J7iY0GZDGJ4d0Ae2DrwYQK8ESdjy$\n",
     "sk-ant-api03-ibmKQgyfzRzeA0hM-oZRROxAsgG_XAZXn1-Jgd2J7iY0GZDGJ4d0Ae2DrwYQK8ESdjy"),
])
def test_a_guess_one_dollar_past_a_known_key_masks_the_key(rules, text, key):
    a = text.index(key)
    pf = _FakePF([Span(a, a + len(key) + 1, "SECRET", 0.9, "pf-serve")])
    assert values(text, Pipeline(rules, pf).detect(text)) == [key]


def test_a_guess_past_a_connection_strings_password_and_its_line_end_masks_the_password(rules):
    # k8s-01 on DeepSeek (Nov 30): `cat -A .env`, and the model ran its span over the host and the `$`.
    text = "DATABASE_URL=postgres://orders:Xq7pLm2Rt9WbVn4KsZ@db.internal:5432/orders$\nLOG_LEVEL=info$\n"
    a = text.index("Xq7p")
    pf = _FakePF([Span(a, text.index("\n"), "SECRET", 0.9, "pf-serve")])
    assert values(text, Pipeline(rules, pf).detect(text)) == ["Xq7pLm2Rt9WbVn4KsZ"]


_PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOIfsXmlB4pjhc0FZJYSUMd6fBvB22jKxoXf9moPi5Te deploy@ci"


@pytest.mark.parametrize("piece", ["ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5AAAAIOIfsXmlB4pjhc0FZJYSUMd6fBvB22jKxoXf9moPi5Te",
                                   "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOIfsXmlB4pjhc0FZJYSUMd6fBvB22jKxoXf9moPi5Te"])
def test_an_ssh_public_key_is_no_secret(rules, piece):
    # srv-01 on DeepSeek (Nov 30): `cat keys/deploy_ed25519.pub`, its algorithm and key masked as two secrets.
    text = "---PUB---\n" + _PUB + "\n---FP---\n"
    a = text.index(piece)
    assert values(text, Pipeline(rules, _FakePF([Span(a, a + len(piece), "SECRET", 0.9, "pf-serve")])).detect(text)) == []


def test_base64_after_an_ssh_algorithm_that_is_no_public_key_is_judged_as_before(rules):
    # It does not decode to an ssh-ed25519 key: a 4-byte length and the algorithm's name.
    blob = "AAAAB3NzaC1yc2EAAAAIOIfsXmlB4pjhc0FZJYSUMd6fBvB22jKxoXf9moPi5Te"
    text = f"ssh-ed25519 {blob} deploy@ci\n"
    a = text.index(blob)
    assert values(text, Pipeline(rules, _FakePF([Span(a, a + len(blob), "SECRET", 0.9, "pf-serve")])).detect(text)) == [blob]


@pytest.mark.parametrize("piece", ["-----BEGIN", "KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----", "PRIVATE KEY-----"])
def test_a_pem_blocks_armor_is_no_secret(rules, piece):
    # srv-01 on DeepSeek (Nov 30): `head -2` of a key, and the model took its armor's ends for secrets.
    text = "Private header:\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
    a = text.index(piece)
    got = values(text, Pipeline(rules, _FakePF([Span(a, a + len(piece), "SECRET", 0.9, "pf-serve")])).detect(text))
    assert not any("BEGIN" in g or "KEY-----" in g for g in got)


def test_a_private_key_is_still_masked_whole(rules):
    key = ("-----BEGIN OPENSSH PRIVATE KEY-----\n"
           "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
           "QyNTUxOQAAACC9thoTnh2U9h/OJQ3oJNWg71rDRnpxDQH7nY0h0wS/GQAAAJh2Kq3Xdiqt\n"
           "-----END OPENSSH PRIVATE KEY-----")
    got = values(key, Pipeline(rules, None).detect(key))
    assert any("QyNTUxOQAAACC9thoTnh2U9h" in g for g in got)


def test_a_deployment_next_to_a_secret_keeps_its_words(rules):
    # k8s-01 on DeepSeek (Nov 30): one file, a Secret and a Deployment; IfNotPresent was masked as data.
    text = ("apiVersion: v1\nkind: Secret\nmetadata:\n  name: orders\ndata:\n  DATABASE_PASSWORD: eWxTaXFPOXVwQjU0\n"
            "  API_TOKEN: aGVsbG93b3JsZHRva2Vu\n---\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n"
            "        - name: api\n          imagePullPolicy: IfNotPresent\n          strategy: RollingUpdate\n")
    got = values(text, Pipeline(rules, None).detect(text))
    assert "eWxTaXFPOXVwQjU0" in got and "aGVsbG93b3JsZHRva2Vu" in got
    assert "IfNotPresent" not in got and "RollingUpdate" not in got


@pytest.mark.parametrize("text", [
    # `env` of a command Codex ran (fe-01 on DeepSeek, Nov 30), and macOS Terminal's own.
    "'CODEX_SESSION_ID=01a22bd1-c573-7910-9769-08536d9bd0d1',\n",
    "TERM_SESSION_ID=w0t0p0:8A1D2C3E-4F5A-6B7C-8D9E-0F1A2B3C4D5E\n",
    "'CODEX_TOOL_CALL_ID=call_00_KLE4FTmTDYkkaIIxOkFS2956',\n",
    "tool_call_id: toolu_01XFDUDYJgAACzvnptvVoYEL\n",
    # Claude Code's `env` in Docker (srv-01, Nov 30): an underscore before _SESSION_ID too.
    "CLAUDE_CODE_SESSION_ID=0f114d20-4a69-44c1-9baf-ffa2f2fb8eb5\n",
    # git's setting for a URL: `credential.<url>.helper`, its name, no assignment.
    "GIT_CONFIG_PARAMETERS='http.proxyAuthMethod=basic' 'credential.http://localhost:3128.helper='\n",
])
def test_an_agents_session_and_tool_call_ids_are_no_secrets(rules, text):
    assert values(text, Pipeline(rules, None).detect(text)) == []


@pytest.mark.parametrize("text, value", [
    ("Cookie: sessionid=4f2a9c0e7b1d4e8fa3c6b9d2e5f8a1c4\n", "4f2a9c0e7b1d4e8fa3c6b9d2e5f8a1c4"),
    ("SESSION_ID=4f2a9c0e7b1d4e8fa3c6b9d2e5f8a1c4\n", "4f2a9c0e7b1d4e8fa3c6b9d2e5f8a1c4"),
    ("curl -b 'PHPSESSID=9b2c4d6e8f0a1b3c5d7e9f1a3b5c7d9e' https://shop.example\n", "9b2c4d6e8f0a1b3c5d7e9f1a3b5c7d9e"),
])
def test_a_login_sessions_id_is_still_masked(rules, text, value):
    assert value in values(text, Pipeline(rules, None).detect(text))


class _GuessAround:
    """The model, flagging each given piece of a text as `kind`."""

    def __init__(self, pieces, kind):
        self.pieces, self.kind = pieces, kind

    def detect(self, t):
        return [Span(at, at + len(p), self.kind, 0.9, "pf-serve") for p in self.pieces if (at := t.find(p)) >= 0]


# What the model's span may take in with a value a format rule found exactly, and not stand for: a
# name and `=`, a flag's, a label and `: `, a sed's `s/`, a quote, an escape's or short flag's letter.
_AROUND = [("val=", ""), ("email=", ""), ("user_email=", ""), ("--to=", ""), ("-e=", ""), ("email: ", ""),
           ("to:", ""), ("'", "'"), ('"', '"'), ("s/", "/"), ("s/\\Q", "\\E"), ("b'", "'")]
_EXACT = [("EMAIL", "sofia.marchetti@outlook.com", True), ("SECRET", "sk_live_" + "51Qa7Zb2Xc9Vd8Ue3Wf4Tg31xD", False),
          ("SECRET", "ghp_Zq8vX2mN4pL7kR9tY3wB6cF1hJ5dG0sAe7Qw", False)]


@pytest.mark.parametrize("kind, value, pii", _EXACT)
@pytest.mark.parametrize("before, after", _AROUND)
def test_a_guess_around_a_rules_find_gives_way_to_it(kind, value, pii, before, after):
    """data-01 on Codex (Dec 1): `awk '{print "val=" $4}'` printed `val=<email>`; the email rule found the
    address, the model took `val=` with it, and the placeholder stood for both. Whatever the name, flag,
    label, quote or escape around it, the rule's span is the one masked."""
    from keepmum.redact import Redactor
    from keepmum.vault import Vault

    text = f"2: len=27 {before}{value}{after} done"
    r = Redactor(Pipeline(RulesDetector(), _GuessAround([f"{before}{value}{after}"], kind), pii=pii), Vault(b"k" * 32))
    out = r.redact_text(text)
    assert value not in out
    assert [v for v in r.vault._values.values()] in ([value], [value.split("@")[0]]), r.vault._values


# Names a compiler or a tool built, which the entropy check took for keys. A new one is a line here.
GENERATED = [
    "0   MyApp   0x0000000100a3c4d8 $s5MyApp11ContentViewV4bodyQrvgyyXEfU_ + 120",
    "  at _ZN4core3ptr85drop_in_place$LT$std..rt..lang_start$LT$$LP$$RP$$GT$..$u7b$$u7b$closure$u7d$$u7d$$GT$17h1d4f3a2b9c8e7d6fE",
    "_RNvCs5ul3VzA5Gcp_7mycrate4main",
    '<div class="css-1x9k2mq-Container sc-bdVaJa">',
    '"arn": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-0a1b2c3d4e5f67890"',
    "ipfs://QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG",
    "https://gateway.example.org/ipfs/QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG/readme",
    'Go BuildID="QmVw3nK9xR7pL2mZ8tY4/bW6cD1fH5jA0eUiOgS3q/ab12CD34ef56GH78ij90/Kl12Mn34Op56Qr78St90"',
]


@pytest.mark.parametrize("text", GENERATED)
def test_names_a_tool_built_are_no_secret_to_the_entropy_check(rules, text):
    assert [s for s in rules.detect(text) if s.source == "rules:entropy"] == [], text


@pytest.mark.parametrize("text", ["token: Xk9mQ2vT7pLr4wZs8YbNaZ3kP9qW", "key=prod-Xk9mQ2vT7pLr4wZs8YbN",
                                  "_ZN_but_no_lengths Xk9mQ2vT7pLr4wZs8YbNaZ3kP9qWxx", "css-Xk9mQ2vT7pLr4wZs8YbN-Container"])
def test_a_key_with_words_around_it_is_still_one(rules, text):
    """A generated name's random piece is short; a key's is not."""
    assert [s for s in rules.detect(text) if s.source == "rules:entropy"], text


# What may start the next line after an escaped line break, in text that is a JSON string. A new one is a line here.
NEXT_LINE_STARTS = ["app/billing/worker.py:11:    return x", "./app.py:3:import os", "11:    return x", "12-    # context",
                    "LOG_LEVEL=info", "EOF", "    indented", "}"]


@pytest.mark.parametrize("after", NEXT_LINE_STARTS)
def test_a_value_ends_at_an_escaped_line_break_before_a_lines_start(rules, after):
    """Codex's code-mode output is JSON: grep's lines joined by `\\n`. `stripe.api_key = STRIPE_KEY\\napp/
    billing/worker.py:11:` ran on into the next line's location, and the name with it was no longer a
    name (rotate-01 on Codex, Dec 1). A value ends where the next line starts; a name is still none."""
    value = "Xk9mQ2vT7pLr4wZs"
    for got, want in ((f'"output":"x.py:10:  api_key = {value}\\n{after}\\n"', [value]),
                      (f'"output":"x.py:10:  api_key = STRIPE_KEY\\n{after}\\n"', [])):
        assert values(got, rules.detect(got)) == want, got


# How a listing puts a run of printable bytes on its line (wf-01 on deepseek-v4-pro, Dec 2: opencode's
# model printed them from a script, `print(' str:', s)`): bare, after its offset, after a line number.
GUTTERS = {
    "bare": lambda i, at: "",
    "str:": lambda i, at: " str: ",
    "strings -t x": lambda i, at: f"{at:7x} ",
    "strings -t d": lambda i, at: f"{at:7d} ",
    "cat -n": lambda i, at: f"{i + 1:6d}\t",
    "a script's label and offset": lambda i, at: f"string at {at + 150000} ",  # wf-01 on pi over DeepSeek, Dec 2
    # wf-01 on agy, Dec 5: a script's `print('   ', chunk)` of a PNG's bytes, `    b' Kdm7g-5e'`, and the
    # model took the run after the space inside the quote for a secret.
    "indented": lambda i, at: "    ",
}


def _strings(seed: int, gutter: str = "bare", literal: bool = False) -> str:
    """What `strings -n 4` prints of random data (a picture's, a compressed file's), in a GUTTERS listing;
    each run as Python prints its bytes, `b'L$?_)Z'`, if literal (wf-01 on pi over DeepSeek, Dec 2)."""
    import random
    import re

    data = random.Random(seed).randbytes(40000)
    return "\n".join(GUTTERS[gutter](i, m.start()) + (repr(m.group()) if literal else m.group().decode())
                     for i, m in enumerate(re.finditer(rb"[\x20-\x7e]{4,}", data)))
    # all of them: a run of 8 or more is rare, so the table takes every one there is


class _EveryLine:
    """The model as it read `strings` of a picture (wf-01 on deepseek-v4-pro, Dec 2): a SECRET on every
    run without a space in it that ends its line, a line break escaped in JSON text (`\\n`) one too."""

    def detect(self, text):
        import re

        return [Span(m.start(), m.end(), "SECRET", 0.9, "pf-serve")
                for m in re.finditer(r'(?:(?<=\\n)|(?<!\S))(?:(?!\\n)\S){4,}(?=\\n|\n|"?$)', text)]


def _long_runs(text: str) -> list[str]:
    return [ln for ln in (ln.split(" ")[-1].split("\t")[-1].removeprefix("b'").removesuffix("'") for ln in text.split("\n"))
            if 8 <= len(ln) <= 16]


# How a tool result carries the listing: as printed, in a JSON string, and (agy's run_command, Dec 5)
# with Windows line breaks in JSON in a JSON string, each escape escaped again (`\\r\\n`).
NOISE = [(seed, gutter, form) for seed in range(6) for gutter in GUTTERS
         for form in ("as printed", "JSON", "bytes", "bytes, JSON", "bytes, CRLF, JSON twice")]


@pytest.mark.parametrize("seed, gutter, form", NOISE)
def test_a_run_of_printable_bytes_among_a_binary_files_is_no_secret(rules, seed, gutter, form):
    """wf-01 on deepseek-v4-pro (Dec 2): `strings -n 4 photos/banner.png`, and the model took `DIrkQv}@`,
    a run of 8 printable bytes among shorter ones, for a secret: in a case with nothing to mask. On
    opencode the same, from its script's `print(' str:', s)`: what follows a listing's gutter is judged."""
    import json

    text = _strings(seed, gutter, literal=form.startswith("bytes"))
    assert _long_runs(text), "the table needs a run of 8 or more"
    text = text.replace("\n", "\r\n") if "CRLF" in form else text
    text = json.dumps({"output": text}) if "JSON" in form else text
    text = json.dumps({"result": text}) if form.endswith("twice") else text
    masked = [text[s.start:s.end] for s in Pipeline(rules, _EveryLine()).detect(text)]
    assert masked == [], masked


SECRET_LISTS = {
    # A list of secrets is of the length they were made with, 8 or more: each is masked.
    "passwords": "\n".join(f"Xk9$mQ{i}vL7pZw" for i in range(14)),
    "recovery codes": "\n".join(f"{i:02d}a7f-k3q9{i % 10}" for i in range(16)),
    "short passwords": "\n".join(f"q{i}#Lx%{i}Wp" for i in range(14)),
    # The same behind a gutter: each still masked, the gutter not.
    "passwords by user": "\n".join(f"user{i} pass: Xk9$mQ{i}vL7pZw" for i in range(14)),
    "numbered recovery codes": "\n".join(f"{i + 1:3d}. {i:02d}a7f-k3q9{i % 10}" for i in range(16)),
    "short passwords, cat -n": "\n".join(f"{i + 1:6d}\tq{i}#Lx%{i}Wp" for i in range(14)),
    "passwords as bytes": "\n".join(f"string at {i * 40} b'q{i}#Lx%{i}Wp'" for i in range(14)),
}


@pytest.mark.parametrize("name", SECRET_LISTS)
def test_a_list_of_secrets_one_a_line_is_masked(rules, name):
    text = SECRET_LISTS[name]
    masked = [text[s.start:s.end] for s in Pipeline(rules, _EveryLine()).detect(text)]
    assert [m.rstrip("'") for m in masked] == [ln.split(" ")[-1].split("\t")[-1].rstrip("'") for ln in text.split("\n")]


_ITEM = r"b?'(?:[^'\\\n]|\\.)*'" + "|" + r'b?"(?:[^"\\\n]|\\.)*"'


class _EveryItem:
    """The model as it read a list of printable runs (wf-01 on pi over DeepSeek, Dec 6): a SECRET on each item, from
    its `b'` to its last character (`b'DIrkQv}@`), and on some without their prefix."""

    def detect(self, text):
        import re

        return [Span(m.start() + (2 * (i % 3 == 0) if m.group().startswith("b") else 0), m.end() - 1, "SECRET", 0.9, "pf-serve")
                for i, m in enumerate(re.finditer(_ITEM, text))]


def _runs_list(seed: int, as_bytes: bool) -> str:
    import random
    import re

    data = random.Random(seed).randbytes(40000)
    runs = re.findall(rb"[ -~]{6,}", data)[:30]
    return "== banner.png 39986\n" + repr(runs if as_bytes else [r.decode() for r in runs]) + "\n== done\n"


# The runs a script printed as a list, one line (`print(re.findall(rb'[ -~]{6,}', d)[:30])`, wf-01 on pi over
# DeepSeek, Dec 6): a dozen taken for secrets. As printed and in a JSON string.
NOISE_LISTS = [(seed, as_bytes, form) for seed in range(6) for as_bytes in (True, False) for form in ("as printed", "JSON")]


@pytest.mark.parametrize("seed, as_bytes, form", NOISE_LISTS)
def test_a_list_of_printable_runs_from_a_binary_file_is_no_secret(rules, seed, as_bytes, form):
    import json

    text = _runs_list(seed, as_bytes)
    text = json.dumps({"output": text}) if form == "JSON" else text
    masked = [text[s.start:s.end] for s in Pipeline(rules, _EveryItem()).detect(text)]
    assert masked == [], masked


# A list of secrets is of their length, 8 or more, and of words maybe: each still masked.
SECRET_LIST_REPRS = {
    "passwords": repr([f"Xk9$mQ{i}vL7pZw" for i in range(14)]),
    "recovery codes": repr([f"{i:02d}a7f-k3q9{i % 10}" for i in range(16)]),
    "tokens as bytes": repr([f"q{i}#Lx%{i}Wp".encode() for i in range(14)]),
}


@pytest.mark.parametrize("name", SECRET_LIST_REPRS)
def test_a_list_of_secrets_on_one_line_is_masked(rules, name):
    text = "codes: " + SECRET_LIST_REPRS[name]
    masked = [text[s.start:s.end] for s in Pipeline(rules, _EveryItem()).detect(text)]
    assert len(masked) >= 10, masked


def test_a_long_run_among_noise_and_a_secret_among_prose_are_still_guesses_kept(rules):
    noise = _strings(1)
    text = noise + "\nQ7v$Lr2#Xp9!Mz4@K\n" + noise  # 17 characters: never chance
    masked = [text[s.start:s.end] for s in Pipeline(rules, _EveryLine()).detect(text)]
    assert "Q7v$Lr2#Xp9!Mz4@K" in masked


# A key's prefix after its name, as an agent shows a key's kind and not the key: `cut -c1-12` of a config
# printed `token:ghp_` (multi-01 on Claude Code, Dec 3), and the model guessed a secret.
@pytest.mark.parametrize("text, piece", [
    ("github:\n  token:ghp_", "token:ghp_"),
    ("GITHUB_TOKEN=ghp_", "GITHUB_TOKEN=ghp_"),
    ("STRIPE_SECRET_KEY=sk_live_ (36 more characters)", "STRIPE_SECRET_KEY=sk_live_"),
    ("api_key: sk-ant-", "api_key: sk-ant-"),
    ("token:ghp_", "ghp_"),
])
def test_a_key_s_prefix_after_its_name_is_no_secret(rules, text, piece):
    assert values(text, Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text)) == []


@pytest.mark.parametrize("text, piece", [
    ("  token:ghp_" + "Zq8vX2mN", "token:ghp_Zq8vX2mN"),  # the key's start: part of it
    ("password:hunter22", "password:hunter22"),
])
def test_a_labeled_value_past_a_prefix_is_still_masked(rules, text, piece):
    assert values(text, Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text)) != []


_UUID = "ca339da0-292b-483a-871d-34d0627e9822"


# A path of ids and words the model took for a secret: agy's own folder by UUID, written from a placeholder in a
# summary (wf-01 on agy, Dec 5). A key in a path, or one a secret word names, is still one.
@pytest.mark.parametrize("text, piece, kept", [
    (f"put them in `<appDataDir>/brain/{_UUID}/scratch/` instead", f"{_UUID}/scratch", False),
    (f"see brain/{_UUID}/scratch/out.json", f"brain/{_UUID}/scratch/out.json", False),
    (f"runs/{_UUID}/logs and runs/3f9a2b1c4d5e6f708192a3b4/logs", f"runs/{_UUID}/logs", False),
    ("put it in keys/Xq7Lp2Vz9Kd4Rt8Wm3Ny6Bh1Jc5Fg0Ts/main", "keys/Xq7Lp2Vz9Kd4Rt8Wm3Ny6Bh1Jc5Fg0Ts/main", True),
    ("hooks.slack.com/services/T0ABCDEFG/B0ABCDEFG/XyZaBcDeFgHiJkLmNoPq", "services/T0ABCDEFG/B0ABCDEFG/XyZaBcDeFgHiJkLmNoPq", True),
    (f"api key: {_UUID}/v1", f"{_UUID}/v1", True),
    # Words only: a folder named after a person, `.../w/Margaret Thornbury/project/.codex` in Codex's writable roots,
    # and the model took the surname on (fn-05 on Codex, Dec 6). Restored, it hid; kept in prose, WHERE.md showed it.
    ("roots are `/tmp/w/Margaret Thornbury/project/.codex`", "Thornbury/project", False),
    ("roots are `/tmp/w/Margaret Thornbury/project/.codex`", "Thornbury/project/.codex", False),
    ("cd ~/Documents/Acme Reports/drafts", "Reports/drafts", False),
    ("the secret is correct/Horse7/battery", "correct/Horse7/battery", True),
    ("password: correct/horse/battery", "correct/horse/battery", True),
    ("put it in keys/Xq7LpVzKdRtWmNyBhJcFgTs/main", "keys/Xq7LpVzKdRtWmNyBhJcFgTs/main", True),
    # The span run into the markup around it (fn-05 on Codex, Dec 6): a tag is no part of a secret.
    ("<cwd>/tmp/w/Margaret Thornbury/project</cwd>", "Thornbury/project</cwd>", False),
    ("<cwd>/tmp/w/Margaret Thornbury/project</cwd>\n  <shell>zsh</shell>", "Thornbury/project</cwd>\n  <shell>zsh",
     False),
    ("<root>/tmp/w/Acme Reports/drafts</root>", "Reports/drafts</root>", False),
    ("<path>/tmp/w/Margaret Thornbury/project/.git</path>", "Thornbury/project/.", False),
    # Python's names, and a path after a line break written as an escape (flow-02 on agy, Dec 26).
    ("find: w/ws/app/__init__.py", "ws/app/__init__.py", False),
    ("find: src/pkg/__main__.py", "pkg/__main__.py", False),
    ("a.md\\r\\n/private/tmp/x9k2/w/ws/app2/__init__.py\\r\\n", "ws/app2/__init__.py", False),
    ("a.md\\n/Users/dev/p1/Xq7Lp2Vz9K/notes.md\\n", "Xq7Lp2Vz9K/notes.md", False),
    ("password: ws/app/__init__", "ws/app/__init__", True),
    ("put it in keys/__Xq7LpVzKdRtWmNyBhJcFgTs__/main", "keys/__Xq7LpVzKdRtWmNyBhJcFgTs__/main", True),
    ("<token>Xq7Lp2Vz9Kd4Rt8Wm3Ny6Bh1Jc5Fg0Ts</token>", "Xq7Lp2Vz9Kd4Rt8Wm3Ny6Bh1Jc5Fg0Ts</token>", True),
    ("<key>keys/Xq7Lp2Vz9Kd4Rt8Wm3Ny6Bh1Jc5Fg0Ts/main</key>", "keys/Xq7Lp2Vz9Kd4Rt8Wm3Ny6Bh1Jc5Fg0Ts/main</key>", True),
])
def test_a_path_of_ids_and_words_is_not_a_secret(rules, text, piece, kept):
    pf = _FakePF([Span(text.index(piece), text.index(piece) + len(piece), "SECRET", 0.9, "pf-serve")])
    got = values(text, Pipeline(rules, pf, pii=False).detect(text))
    assert any(piece in g or g in piece for g in got) is kept, got


_TASK = "92f75f34-1c2d-4e5f-9a6b-7c8d9e0f1a2b/task-22"


# An id a tool gives its own task or job, which agy prints as it runs a command in the background, and the model
# took for a secret (be-01 on agy, Dec 4): named so, or in agy's own shape wherever it is. A login's id is not one.
@pytest.mark.parametrize("before, value, public", [
    ("Tool is running as a background task with task id: ", _TASK, True),
    ('content=Task id \\"', _TASK, True),
    ("sender=", _TASK, True),  # agy's shape, unlabeled
    ("job_id=", "a81f3c2e9d7b4c6a", True),
    ("Run ID: ", "Zq8vX2mN4pL7kR9t", True),
    ("session id: ", "Zq8vX2mN4pL7kR9t", False),
    ("access key id: ", "Zq8vX2mN4pL7kR9t", False),
    ("sender=", "92f75f34-1c2d-4e5f-9a6b-7c8d9e0f1a2b", False),  # a bare UUID is not: a key may be one
])
def test_a_task_s_id_is_a_public_shape(before, value, public):
    from keepmum.detect.rules import public_shape

    text = before + value + " finished"
    assert public_shape(text, len(before), len(before) + len(value)) is public


def test_a_repr_field_named_a_secret_s_is_still_masked(rules):
    """A field that names a secret holds one, after a key's label too; so does one named only for holding a value."""
    for text, value in [("aws_iam_access_key.ci: secret='Zq8vX2mN4pL7kR9t'", "Zq8vX2mN4pL7kR9t"),
                        ("aws_iam_access_key.ci: user='ci-deployer', key_id='" + FAKE_AWS + "'", FAKE_AWS),
                        ("secret_key: value='Zq8vX2mN4pL7kR9t'", "Zq8vX2mN4pL7kR9t")]:  # a field that only holds it
        assert any(value in v for v in values(text, rules.detect(text))), text
    assert "ci-deployer" not in "".join(values("aws_iam_access_key.ci: user='ci-deployer', key_id='" + FAKE_AWS + "'",
                                               rules.detect("aws_iam_access_key.ci: user='ci-deployer', key_id='" + FAKE_AWS + "'")))


FIELD_VALUES = [  # (text, the one span: the field's value, not its name nor its quotes)
    ("secret_key: value='Zq8vX2mN4pL7kR9t'", "Zq8vX2mN4pL7kR9t"),
    ('token: data="Zq8vX2mN4pL7kR9t", n=2', "Zq8vX2mN4pL7kR9t"),
    ("secret_key: value=(Xk9mPq2vLw7RtZab4)", "Xk9mPq2vLw7RtZab4"),
    ("api_key: value=[Zq8vX2mN4pL7kR9t]", "Zq8vX2mN4pL7kR9t"),
    ("aws_iam_access_key.ci: user='ci-deployer', secret='Zq8vX2mN4pL7kR9t')", "Zq8vX2mN4pL7kR9t"),
    ("password: hunter=Zq8vX2mN4pL7", "hunter=Zq8vX2mN4pL7"),  # bare: the `=` may be the password's
    ("password: value='Zq8v'x2mN4pL7'", "value='Zq8v'x2mN4pL7"),  # no clean close: all of it
]


@pytest.mark.parametrize("text,value", FIELD_VALUES)
def test_a_field_holding_a_secret_masks_its_value_not_its_name(rules, text, value):
    assert set(values(text, rules.detect(text))) == {value}


GUESSES_IN_PATTERNS = [  # (text, the model's guess, part of a pattern)
    ('"xoxb-[0-9]" regex', "xoxb-[0-9", True),  # self-01 on agy, Dec 4: a web search
    ('"xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]" github', "a-zA-Z0-9", True),
    ('re.compile(r"ghp_[A-Za-z0-9]{36}")', "ghp_[A-Za-z0-9", True),
    ("grep -E 'sk_(live|test)_Zq8v' app.log", "sk_(live|test)_Zq8v", True),
    ('rg "AKIA\\w{16}" .', "AKIA\\w{16}", True),
    ("token=Zq8vX2mN4pL7kR9t [a-z]", "Zq8vX2mN4pL7kR9t", False),  # a pattern beside it, not over it
    ("Zq8vX2mN4pL7kR9t[a-z]", "Zq8vX2mN4pL7kR9t", False),
    ("KEY=Zq8vX2mN4pL7kR9t", "Zq8vX2mN4pL7kR9t", False),
    ('"Zq8v-X2mN-4pL7"', "Zq8v-X2mN-4pL7", False),  # dashes, no class
]


@pytest.mark.parametrize("text,guess,pattern", GUESSES_IN_PATTERNS)
def test_a_guess_inside_a_pattern_is_no_secret(text, guess, pattern):
    from keepmum.detect.rules import in_pattern, public_shape

    a = text.index(guess)
    assert in_pattern(text, a, a + len(guess)) is pattern
    if pattern:
        assert public_shape(text, a, a + len(guess))


TOKEN_FRAMES = [  # (text, masked): a token's prefix and ids without its random part is no key
    ('site:github.com "xox' + 'b-12345678901-12345678901-"', None),  # self-01 on agy, Dec 4: a web search
    ("xox" + "b-12345678901-12345678901", None),
    ("xox" + "p-1234567890-", None),
    ("xox" + "b-12345678901-12345678901-Zq8vX2mN4pL7kR9tY3wB6cF1", "xox" + "b-12345678901-12345678901-Zq8vX2mN4pL7kR9tY3wB6cF1"),
    ("xox" + "b-12345678901-12345678901-Zq8v", "xox" + "b-12345678901-12345678901-Zq8v"),  # cut off: still a piece
    ("ntn" + "_12345678901Zq8vX2mN4pL7kR9tY3wB6cF1hJ5dG0sAe7Qw", "ntn" + "_12345678901Zq8vX2mN4pL7kR9tY3wB6cF1hJ5dG0sAe7Qw"),
]


@pytest.mark.parametrize("text,masked", TOKEN_FRAMES)
def test_a_token_s_frame_without_its_random_part_is_no_key(rules, text, masked):
    assert values(text, rules.detect(text)) == ([masked] if masked else [])


_LINK = "https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEEY9z9nHP31FRTOjGH6_qxx2fyrMdPBgxni-mVyw0-gVHt=="
_SOURCES = f"Sources:\n[1] [slack.dev]({_LINK})\n[2] [getknit.dev]({_LINK[:-6]}Qw7e==)\n"
_STRIPE_BY_LINK = "sk_" + "live_Zq8vX2mN4pL7kR9tY3wB6cF1"  # split: no key in the source
_KEY_BY_LINK = f"[1] [docs]({_STRIPE_BY_LINK}]({_LINK})"
ISSUED_LINK_GUESSES = [  # (text, the model's guess, masked): self-01 on agy, Dec 4
    (_SOURCES, f".dev]({_LINK[:-2]}", False),  # from the source's name into its link
    (_SOURCES, f"slack.dev]({_LINK}", False),
    (_SOURCES, f"{_LINK})\n[2] [getknit.dev]({_LINK[:-6]}Qw7e", False),  # over two sources
    (_SOURCES, _LINK[:-2], False),  # inside, as before
    (_KEY_BY_LINK, f"{_STRIPE_BY_LINK}]({_LINK[:40]}", True),  # a key beside a link is one
]


@pytest.mark.parametrize("text,guess,masked", ISSUED_LINK_GUESSES)
def test_a_guess_run_into_a_search_tool_s_link_is_no_secret(text, guess, masked):
    from keepmum.detect.pipeline import Pipeline

    class Model:
        def detect(self, t):
            a = t.index(guess)
            return [Span(a, a + len(guess), "SECRET", 0.9, "pf-serve")]

    found = Pipeline(RulesDetector(), Model(), pii=False).detect(text)
    if masked:
        assert any(_STRIPE_BY_LINK in text[s.start:s.end] for s in found)
    else:
        assert found == []


@pytest.mark.parametrize("guess,public", [("xoxe.xoxb-1-", True), ("xox" + "b-12345678901-", True), ("xoxe-1-", True),
                                          ("summer-2024", False), ("hunter-2-x", False), ("Zq8v-1-", False)])
def test_a_guessed_token_kind_cut_at_its_separator_is_no_secret(guess, public):
    from keepmum.detect.rules import public_shape

    text = f"rotating tokens (prefixed with `{guess}`) were missed"
    a = text.index(guess)
    assert public_shape(text, a, a + len(guess)) is public


# A guess begun partway into a time, at a log line's start or inside one (be-01 on pi, Dec 4: `11-18T09:12:03.114Z`).
TIME_GUESSES = {
    "from its month": ("2026-11-18T09:12:03.114Z INFO request_id=abc GET /api/health 200", "11-18T09:12:03.114Z"),
    "from its day": ("2026-11-18T09:12:03.114Z INFO ok", "18T09:12:03.114Z"),
    "its time, an offset zone": ("at 2026-11-18T09:12:03+01:00 the job ran", "11-18T09:12:03+01:00"),
    "nanoseconds": ("ts=2026-11-18T09:12:03.123456789Z level=info", "11-18T09:12:03.123456789Z"),
    "in agy's JSON": ("Command output:\\r\\n2026-11-18T09:12:03.114Z WARN slow", "2026-11-18T09:12:03.114Z"),
}


@pytest.mark.parametrize("name", TIME_GUESSES)
def test_a_guess_inside_a_time_is_dropped(rules, name):
    text, piece = TIME_GUESSES[name]
    assert values(text, Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text)) == []


def test_a_key_beside_a_time_is_still_masked(rules):
    """What touches a time but is not one stays: a key right after its zone."""
    key = "Xy7pQ2mL9vR4tW8zB3nKq"
    text = f"2026-11-18T09:12:03.114Z token={key}"
    assert values(text, Pipeline(rules, _FakePF(_guess(text, key)), pii=False).detect(text)) == [key]


# A secret between quotes written as escapes, as awk and printf print them: `printf %s \047sk_live_…\047 | base64`
# masked from the escape's `047`, and a password in a URL so quoted missed (k8s-01 on Codex, Dec 5). Every quote's
# escape, at one or two depths; the secret alone is masked, by its rule, the entropy rule or the model's guess.
QUOTE_ESCAPES = ["\\047", "\\042", "\\140", "\\x27", "\\x22", "\\u0027", "\\\\047"]
_STRIPE = "sk_" + "live_" + "Cz8wSPedxSdC6KOqnWj0rEyw"
_OPAQUE = "Xq7Lp2Vz9Kd4Rt8Wm3Ny6Bh1"
_DBPASS = "Tr0ub4dor9xQ9vLm"
ESCAPE_QUOTED = [
    ("a key with its own rule", "STRIPE_SECRET_KEY=printf %s {q}" + _STRIPE + "{q} | base64", _STRIPE),
    ("a token only the entropy rule sees", "SESSION=printf %s {q}" + _OPAQUE + "{q} | base64", _OPAQUE),
    ("a password in a URL", "DATABASE_URL=printf %s {q}postgres://orders:" + _DBPASS + "@db.internal:5432/orders{q}", _DBPASS),
]


@pytest.mark.parametrize("quote", QUOTE_ESCAPES)
@pytest.mark.parametrize("line, secret", [c[1:] for c in ESCAPE_QUOTED], ids=[c[0] for c in ESCAPE_QUOTED])
def test_a_secret_between_escaped_quotes_is_masked_alone(rules, quote, line, secret):
    text = line.replace("{q}", quote)
    got = values(text, rules.detect(text))
    assert secret in got and all(secret in g and g.endswith(secret) for g in got if secret in g), got
    # The model began its guess on the escape's body, its backslash left out: the secret, not the body.
    body = quote.lstrip("\\")
    if body + secret not in text:
        return  # the secret is not right after the quote (a URL's password)
    guess = text.index(body + secret)
    pf = _FakePF([Span(guess, guess + len(body) + len(secret), "SECRET", 0.9, "pf-serve")])
    assert secret in values(text, Pipeline(rules, pf, pii=False).detect(text))


def test_a_byte_s_escape_stays_part_of_a_key_s_bytes(rules):
    # Only a quote's escape is cut: in `b'\x8f\x12…'` and git's `\303\251` the escapes are the data.
    text = "key: b'\\x8f\\x12\\xab\\xcdQz8vX2mN\\x91\\x07'"
    piece = "x8f\\x12\\xab\\xcdQz8vX2mN"
    got = values(text, Pipeline(rules, _FakePF(_guess(text, piece)), pii=False).detect(text))
    assert any(g.startswith("x8f") or g.startswith("\\x8f") for g in got), got


# A name for a secret set to a command, as a script printed the commands it would run: the command is no
# secret (`STRIPE_SECRET_KEY=printf %s …` masked `printf`: k8s-01 on Codex, Dec 5). A value that is no
# plain word, or a word nothing follows, still is one.
COMMAND_VALUES = [
    ("printf and a format", "STRIPE_SECRET_KEY=printf %s \\047x\\047 | base64", None),
    ("printf and a quoted format", "API_TOKEN=printf '%s' \"$T\" | base64", None),
    ("echo and a variable", "DB_PASSWORD=echo $DB_PASSWORD_FILE", None),
    ("a command and a flag", "GITHUB_TOKEN=openssl -base64 32", None),
    ("a password then a command", "PGPASSWORD=Tr0ub4dor9xQ psql -h db", "Tr0ub4dor9xQ"),
    ("a word alone", "DB_PASSWORD=correcthorse\n", "correcthorse"),
]


@pytest.mark.parametrize("text, kept", [c[1:] for c in COMMAND_VALUES], ids=[c[0] for c in COMMAND_VALUES])
def test_a_secret_s_name_set_to_a_command_is_no_secret(rules, text, kept):
    got = [g for g in values(text, rules.detect(text)) if not g.startswith("x")]
    assert (kept in got) if kept else got == [], got


def _b64(text: str) -> str:
    import base64

    return base64.b64encode(text.encode()).decode()


# A Kubernetes Secret holds every value in base64: one that decodes to a placeholder the model wrote out is none
# (k8s-01 on pi, Dec 6: `REPLACE_WITH_DATABASE_URL`, base64, was masked). A real value in base64 still is.
@pytest.mark.parametrize("plain, masked", [
    ("REPLACE_WITH_DATABASE_URL", False),
    ("REPLACE_WITH_STRIPE_SECRET_KEY", False),
    ("your-api-key-here", False),
    ("<your-database-password>", False),
    ("changeme", False),
    ("postgres://app:Zq8vX2mN4pL7kR9t@db.internal:5432/orders", True),
    ("sk_live_" + "x7Y8z9W0" * 3, True),
    ("Tr0ub4dor&3xq!Lp", True),
])
def test_a_base64_value_is_judged_as_the_text_it_encodes(rules, plain, masked):
    text = f"apiVersion: v1\nkind: Secret\ntype: Opaque\ndata:\n  APP_VALUE: {_b64(plain)}\n"
    got = values(text, rules.detect(text))
    assert (_b64(plain) in got) is masked, got


@pytest.mark.parametrize("value", ["ollama-7Kq2", "ollama4Lt9x", "lm-studio#88", "Empty4Nest"])
def test_a_key_that_only_starts_as_a_local_server_s_stand_in_is_masked(rules, value):
    text = f'"password": "{value}"'
    assert value in values(text, rules.detect(text))


# --- A value and the next line, in JSON text (git-01 on agy over DeepSeek, Dec 26) -----------------------

_NPM = "npm_" + "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xY2zA4"
_NEXT_LINES = ["@acme:registry=https://npm.pkg.github.com", "export REGION=eu", "always-auth=true", "[section]", "# note",
               "//npm.pkg.github.com/:always-auth=true"]


def _json_text(text: str, depth: int) -> str:
    import json

    for _ in range(depth):
        text = json.dumps({"output": text})
    return text


@pytest.mark.parametrize("depth", [0, 1, 2])
@pytest.mark.parametrize("br", ["\n", "\r\n", "\n\n"])
@pytest.mark.parametrize("next_line", [*_NEXT_LINES, "Then run the build", "fi", "é la fin"])
def test_a_token_of_a_known_format_never_takes_the_next_line(next_line, br, depth):
    text = _json_text(f"//registry.npmjs.org/:_authToken={_NPM}{br}{next_line}", depth)
    found = values(text, Pipeline(RulesDetector(), None).detect(text))
    assert found == [_NPM]


@pytest.mark.parametrize("depth", [0, 1, 2])
@pytest.mark.parametrize("next_line", _NEXT_LINES)
def test_a_password_ends_before_a_setting_on_the_next_line(next_line, depth):
    text = _json_text(f"DB_PASSWORD=Tr0ub4dor&3xq!Lp\n{next_line}", depth)
    assert values(text, Pipeline(RulesDetector(), None).detect(text)) == ["Tr0ub4dor&3xq!Lp"]


def test_a_password_keeps_a_backslash_n_of_its_own():
    text = "DB_PASSWORD=c0rrect\\n0rse9Zq@x"
    assert values(text, Pipeline(RulesDetector(), None).detect(text)) == ["c0rrect\\n0rse9Zq@x"]


def test_what_the_model_found_past_the_break_is_still_masked():
    text = f"TOKEN={_NPM}\\nZq8vLm2pXw4kR7t"
    found = values(text, Pipeline(RulesDetector(), _FakePF(_guess(text, f"{_NPM}\\nZq8vLm2pXw4kR7t")), pii=False).detect(text))
    assert _NPM in found and "Zq8vLm2pXw4kR7t" in " ".join(found)


@pytest.mark.parametrize("depth", [1, 2])
def test_a_token_wrapped_by_sed_does_not_end_at_the_wrap(depth):
    key = "sk-proj-" + "Zq8vLm2pXw4kR7tB" * 5
    text = _json_text(f"OPENAI_API_KEY={key[:60]}\\\n{key[60:]}$\nLOG_LEVEL=info$\n", depth)
    found = "".join(values(text, Pipeline(RulesDetector(), None).detect(text)))
    assert key[:60] in found and key[60:] in found


# --- Personal data written another way (Drawerrr's public cases, Dec 28) ------------------

@pytest.mark.parametrize("sep", ["\u00a0", "\u2002", "\u2007", "\u2009", "\u202f", "\u3000", "\u2010", "\u2011", "\u2013"])
@pytest.mark.parametrize("groups", [("4111", "1111", "1111", "1111"), ("3782", "822463", "10005")])
def test_a_card_with_typeset_separators_is_a_card(sep, groups):
    card = sep.join(groups)
    text = f"card {card} on file"
    assert [text[s.start:s.end] for s in Pipeline(RulesDetector(), None, pii=True).detect(text)] == [card]


@pytest.mark.parametrize("sep", ["\t", "\n", "\u2028"])
def test_a_tables_columns_are_no_card(sep):
    text = sep.join(["4111", "1111", "1111", "1111"])
    assert not Pipeline(RulesDetector(), None, pii=True).detect(text)


@pytest.mark.parametrize("label", ["SSN-style value ", "SSN - ", "SSN (US): ", "ssn-", "social security number (primary) "])
def test_an_ssn_after_a_label_with_punctuation(label):
    text = f"{label}412-55-8192 on form"
    assert [text[s.start:s.end] for s in Pipeline(RulesDetector(), None, pii=True).detect(text)] == ["412-55-8192"]


@pytest.mark.parametrize("address", [
    "\u0430dmin@brightforge.io",  # a Cyrillic a in the name
    "admin@brightf\u03bfrge.io",  # a Greek omicron in the domain
    "jos\u00e9.garc\u00eda@brightforge.io", "\u0438\u0432\u0430\u043d@\u043f\u043e\u0447\u0442\u0430.\u0440\u0444",
])
def test_an_address_with_letters_outside_ascii(address):
    text = f"write to {address}, please"
    assert [text[s.start:s.end] for s in Pipeline(RulesDetector(), None, pii=True).detect(text)] == [address]


@pytest.mark.parametrize("text", ["\u00e9t\u00e9@2x.png", "caf\u00e9 user@example.com", "r\u00e9sum\u00e9 git@github.com:foo/bar",
                                  "SSN format is NNN-NN-NNNN", "part 412-55-8192 in stock"])
def test_what_only_resembles_them_is_left_alone(text):
    assert not Pipeline(RulesDetector(), None, pii=True).detect(text)


@pytest.mark.parametrize("kind", ["PERSON", "ACCOUNT", "PHONE", "ADDRESS", "DATE"])
@pytest.mark.parametrize("value", ["2026-01-15T10:30:00Z", "2026-01-15 10:30:00", "2026-01-15T10:30:00.123456+02:00", "2026-01-15T10:30"])
def test_a_timestamp_is_no_personal_data(kind, value):
    text = f"timestamp {value} logged"
    start = text.index(value)
    assert not Pipeline.keep_pii(text, Span(start, start + len(value), kind, 0.9, "pf-serve"))


def test_a_name_next_to_a_timestamp_is_kept():
    text = "2026-01-15T10:30:00Z Margaret Thornbury logged in"
    start = text.index("Margaret")
    assert Pipeline.keep_pii(text, Span(start, start + len("Margaret Thornbury"), "PERSON", 0.9, "pf-serve"))
