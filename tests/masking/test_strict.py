"""What only strict mode finds (detect/strict.py): values disguised, and numbers a label names. Default mode leaves all
of it alone; benign text beside each kind stays as it is in strict mode too."""

import os
import re

import pytest

from keepmum.detect.pipeline import default_pipeline
from keepmum.detect.strict import CHECKS, PERSONAL
from keepmum.redact import Redactor
from keepmum.vault import Vault

GH = "ghp_" + "9fKq2LmX7vRt4NwZ8bYc1HdJ6sPg3TuE5aVo"
CARD = "4539148803436467"


def strict(off=(), pii=True):
    return default_pipeline(pii=pii, rules_only=True, strict=True, off_rules=off)


def found(text, **kw):
    return [text[s.start:s.end] for s in strict(**kw).detect(text)]


def hidden(text, value, **kw):
    return all(value not in piece for piece in _left(text, **kw))


def _left(text, **kw):
    at, out = 0, []
    for s in sorted(strict(**kw).detect(text), key=lambda s: s.start):
        out.append(text[at:s.start])
        at = s.end
    return [*out, text[at:]]


DISGUISED = {
    "zero-width in a card": "\u200b".join(re.findall("....", CARD)),
    "full-width card": "".join(chr(ord(c) + 0xFEE0) for c in CARD),
    "zero-width in a token": GH[:12] + "\u200b" + GH[12:],
    "address in brackets": "jane.doe [at] acme [dot] com",
    "address in parentheses": "jane.doe(at)acme(dot)com",
    "address in braces": "jane{at}acme{dot}org",
    "address in words": "jane dot doe at acme dot com",
    "address in capital words": "jane AT acme DOT com",
    "address percent-encoded": "jane.doe%40acme.com",
    "address with an entity": "jane.doe&#64;acme.com",
    "address with a full-width @": "jane.doe\uff20acme.com",
    "address in Spanish words": "jane punto doe arroba acme punto com",
    "address between dashes": "jane.doe -at- acme.com",
    "address with a quoted name": '"jane doe"@acme.com',
    "card in Arabic digits": "".join(chr(0x660 + int(c)) for c in CARD),
    "address with spaces": "jane.doe @ acme.com",
    "IP in brackets": "10[.]4[.]0[.]7",
    "IP in words": "10 dot 4 dot 0 dot 7",
    "token in quoted pieces": f"'{GH[:14]}' + '{GH[14:]}'",
    "token in hex": GH.encode().hex(),
    "key in bare pieces": "DUMMY_sk + _live + _parted_key_7",
}


@pytest.mark.parametrize("value", DISGUISED.values(), ids=DISGUISED)
def test_a_disguised_value_is_masked_whole_and_comes_back_as_written(value):
    text = f"note: {value} (end)"
    assert value in found(text)
    vault = Vault(salt=os.urandom(32))
    masked = Redactor(strict(), vault).redact_text(text)
    assert value not in masked
    token = re.search(r"KEEPMUM_[A-Z]+_[0-9a-f]+", masked).group()
    assert masked.replace(token, value) == text


LABELED = [
    ("passport no. X12345678", "X12345678"), ("Passport number: 533380006", "533380006"),
    ("social security number 401 33 2207", "401 33 2207"), ("ssn=401332207", "401332207"),
    ("employee 401-33-2207 hired", "401-33-2207"), ("NINO: AB123456C", "AB123456C"),
    ("National Insurance QQ 12 34 56 C", "QQ 12 34 56 C"), ("Aadhaar 2345 6789 0124", "2345 6789 0124"),
    ("DNI 12345678Z", "12345678Z"), ("CPF 529.982.247-25", "529.982.247-25"), ("tax id 98-7654321", "98-7654321"),
    ("codice fiscale RSSMRA85T10A562S", "RSSMRA85T10A562S"), ("driver's license D1234567", "D1234567"),
    ("account number: 9876543210", "9876543210"), ("sort code 12-34-56", "12-34-56"),
    ("IBAN: de89-3704-0044-0532-0130-00", "de89-3704-0044-0532-0130-00"),
    ("mobile 07700 900123", "07700 900123"), ("call 0044 20 7946 0991", "0044 20 7946 0991"),
    ("1-800-555-0199", "1-800-555-0199"), ("fax: 555-0142", "555-0142"),
    ("card 4539.1488.0343.6467", "4539.1488.0343.6467"), ("card " + " ".join(CARD), " ".join(CARD)),
    ("Card: 4242 4242 4242 4242", "4242 4242 4242 4242"), ("JCB 3530111333300000", "3530111333300000"),
    ("PIN: 4821", "4821"), ("verification code: 771204", "771204"),
    ("Passwort: Geheim2026!", "Geheim2026!"), ("contrase\u00f1a: Falsa1234!", "Falsa1234!"),
    ("mot de passe : Soleil2026!", "Soleil2026!"), ("temp pass -> Winter2026!", "Winter2026!"),
    ("passphrase = 'velvet river stone lamp'", "velvet river stone lamp"),
    ("login carol / Winter2026!", "Winter2026!"), ("mysql -u root -pWinter2026 db", "Winter2026"),
    ("Cookie: auth=eyJhbGciOiJIUzI1NiJ9.eyJ1IjoxfQ.abc", "eyJhbGciOiJIUzI1NiJ9"),
    ("the secret is fake_secret_value_42", "fake_secret_value_42"), ("use sk-FAKE-proj-aaaa1111", "sk-FAKE-proj-aaaa1111"),
    ("numéro de sécurité sociale : 1 85 05 78 006 064 65", "1 85 05 78 006 064 65"), ("'passportNumber': 'EU1060575'", "EU1060575"),
    ("身份证号 11010119900347513X", "11010119900347513X"), ("Kontonummer: 2162619256", "2162619256"), ("account number: 4272468315.", "4272468315"),
    ("Telefon: 030 4112292", "030 4112292"), ("https://wa.me/13792887514", "13792887514"), ("密码：Tunnel1319*m", "Tunnel1319*m"),
    ("I changed the password to Candle6705$", "Candle6705$"), ("WiFi password Copper096?mji", "Copper096?mji"),
    ("sshpass -p eVRClsd187tC ssh root@host", "eVRClsd187tC"), ("CREATE USER app IDENTIFIED BY 'Oup0DHwhw3t0'", "Oup0DHwhw3t0"),
    ("IBAN es91 2100 0418 4502 0005 1332 is what they sent", "es91 2100 0418 4502 0005 1332"), ("169.231.82.185.in-addr.arpa", "169.231.82.185"),
    ("http://177866043/", "177866043"), ("card 4636  6646  2216  2706", "4636  6646  2216  2706"),
    (f"['{GH[:14]}', '{GH[14:]}'].join('')", GH[14:]), (f"a='{GH[:14]}'; b='{GH[14:]}'; use(a+b)", GH[:14]),
    ("host ip-10-0-12-34.ec2.internal", "10-0-12-34"),
]


@pytest.mark.parametrize("text,value", LABELED, ids=[t for t, _ in LABELED])
def test_a_label_or_a_layout_says_what_a_value_is(text, value):
    assert hidden(text, value)


BENIGN = [
    "elapsed = start_1 + 42", "total = width_1 + height_2", "'hello' + '_world'", "concat('user_', 'name')",
    '"integrity": "sha512-XfQpz6vYNVytUXYpb5J+dTl466cG5B6I7azuifccZT41DQwkDBoYgZW5Z1J2qmmYsU8FZR1d7RT6EGJV+5YM8w=="',
    "private var pass: Set<String>", "pass: list}", "password = os.environ['DB_PASSWORD']", "contrase\u00f1a olvidada",
    "password: <your-password-here>", "passport renewal in 2027", "tax id field is optional", "account number is required",
    "PIN code entry screen", "error code 771204 raised", "order number 123-45-6789", "order 4111111111111112 shipped",
    "SSN format is XXX-XX-XXXX", "fake number 000-000-0000", "user%20name%3Dvalue", "meet at example dot com office",
    "look at main dot py", "hex 48656c6c6f20776f726c64 says hello", "test_token_refresh passed", "mock_api_key fixture",
    "JOB-FAKE-200 done", "the secret to good bread is patience", "version 10.2.3.4", "epoch ms 1766889600000",
    'words = ["glptt-", "gloas-", "glagent-", "glimt-"]', '"x-api-key", "anthropic-version"', '"postgres://app:", "@db.internal", "/orders"',
    "EAN 5086955984863", "a tin of 4821 beans", "card ending in 4821", "call 911 or dial 3 for maple",
    "ISBN 978-3-16-148410-0", "elapsed 0:10:42.555", "placeholder user@example.com in docs",
]


@pytest.mark.parametrize("text", BENIGN)
def test_ordinary_text_beside_them_stays(text):
    assert found(text) == []


def test_default_mode_looks_for_none_of_it():
    p = default_pipeline(pii=True, rules_only=True)
    for text in [*DISGUISED.values(), "passport no. X12345678", "PIN: 4821", "Passwort: Geheim2026!", "Card: 4242 4242 4242 4242"]:
        assert not [s for s in p.detect(text) if s.source.removeprefix("rules:") in CHECKS], text


def test_personal_data_off_leaves_the_numbers_and_keeps_the_secrets():
    assert {CHECKS[c] for c in PERSONAL} == {"ACCOUNT", "PHONE"}
    assert found("passport no. X12345678, PIN: 4821", pii=False) == ["4821"]
    assert found("write to jane.doe [at] acme [dot] com", pii=False) == []


def test_each_check_can_be_turned_off():
    assert found("passport no. X12345678", off=["labeled-id"]) == []
    assert found(DISGUISED["IP in brackets"], off=["disguised"]) == []


def test_your_own_allowed_test_card_stays_allowed():
    p = default_pipeline(pii=True, rules_only=True, strict=True, allow_strings=["4242 4242 4242 4242"])
    assert p.detect("Card: 4242 4242 4242 4242") == []


# Found by bench/leaks_big.py, in the default mode too.
DEFAULT = [("ring 249-897-4241.", "249-897-4241"), ("(352) 444-1969.", "(352) 444-1969"), ("+49 30 7781943.", "+49 30 7781943"), ("+17508673107", "+17508673107"),
           ("245-827-0505x359", "245-827-0505"), ("@@ -1 +1 @@\n-old\n+249-897-4241", "249-897-4241"), ("@@ -1 +1 @@\n-old\n+olga.berg@contoso.de", "olga.berg@contoso.de"),
           ("TEL:1\nEMAIL:maria.chen@fabrikam.co.uk", "maria.chen@fabrikam.co.uk"), ('vault_token: "hvs.' + 'YkcVkGMUmJPUUT5AxwwZzew5"', "hvs." "YkcVkGMUmJPUUT5AxwwZzew5"),
           ("4536 7505 6827 6542 5127 9476 0956 5568", "4536 7505 6827 6542"), ("4536 7505 6827 6542 5127 9476 0956 5568", "5127 9476 0956 5568")]


@pytest.mark.parametrize("text,value", DEFAULT, ids=[f"{v} in {t[:20]!r}" for t, v in DEFAULT])
def test_the_default_mode_finds_it_too(text, value):
    p = default_pipeline(pii=True, rules_only=True)
    assert any(value in text[s.start:s.end] for s in p.detect(text))


@pytest.mark.parametrize("text", ["let token: String? = session.token", "version 249.897.4241.1", "token = self.session.accessToken"])
def test_the_default_mode_leaves_it(text):
    assert default_pipeline(pii=True, rules_only=True).detect(text) == []
