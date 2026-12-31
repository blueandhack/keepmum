"""The model's guesses that are nobody's data (detect/noise.py), and beside each kind what must stay a guess."""

import pytest

from keepmum.detect import Span
from keepmum.detect.noise import is_noise
from keepmum.detect.pipeline import Pipeline, default_pipeline

NOISE = [
    ("order number 112-92-15127", "112-92-15127", "ACCOUNT"), ("batch 4114596566392285", "4114596566392285", "ACCOUNT"), ("chapter 57-4104883", "57-4104883", "PHONE"),
    ("SKU 892-9495-341", "892-9495-341", "PHONE"), ("EAN 5076836406927", "5076836406927", "PHONE"), ("row_id=4829301157", "4829301157", "ACCOUNT"),
    ("+loss 0.187027612515", "0.187027612515", "PHONE"), ("lat -69.54767", "69.54767", "PHONE"), ("at 1778845481", "1778845481", "PHONE"),
    ("since 1697583847685", "1697583847685", "ACCOUNT"), ("saw 4940 5824 6973 there", "4940 5824 6973", "PHONE"), ("ports 7867:3743", "7867:3743", "PHONE"),
    ("sheet 4618", "4618", "PHONE"), ("+pid 42881 exited", "+pid 42881", "PHONE"),
    ("pkg@27.26.39", "pkg@27.26.39", "EMAIL"), ("@ginger/ui@2.6.1", "ui@2.6.1", "EMAIL"), ("uses actions/copy@v4", "copy@v4", "EMAIL"),
    ("pkg@6.23.20", "pkg@6.23.20", "ADDRESS"), ("moved to page 803", "page 803", "ADDRESS"), ("'meadow-' + 'stone'", "meadow-' + 'stone", "ADDRESS"),
    ("https://docs.example.org/a?b=1", "https://docs.example.org/a?b=1", "URL"), ("http://localhost:3000/x", "http://localhost:3000/x", "URL"),
    ("x h1:NciHzYeJA6kRsAnWMedZ7NDluhBCIJ7JOtphWaCxyN4=", "NciHzYeJA6kRsAnWMedZ7NDluhBCIJ7JOtphWaCxyN4", "PERSON"),
    ("pod/checkout-7d9f8b6c5d-x2k4p ready", "checkout-7d9f8b6c5d-x2k4p", "SECRET"),
]
STAYS = [
    ("her number is 4155552671", "4155552671", "PHONE"), ("order by phone 415-555-2671", "415-555-2671", "PHONE"), ("direct line 4155552671", "4155552671", "PHONE"),
    ("call about order 5512: 4155552671", "4155552671", "PHONE"), ("555.0142", "555.0142", "PHONE"), ("01632.960123", "01632.960123", "PHONE"),
    ("0044 2079 4600 0000", "2079 4600 0000", "PHONE"), ("415-555-2671 ext 42", "415-555-2671 ext 42", "PHONE"),
    ("account 1778845481", "1778845481", "ACCOUNT"), ("ID number: 4829301157", "4829301157", "ACCOUNT"), ("Aadhaar 2345 6789 0124", "2345 6789 0124", "ACCOUNT"),
    ("order paid by card 4114596566392285", "4114596566392285", "ACCOUNT"),
    ("ivan@xn--80a.xn--p1ai", "ivan@xn--80a.xn--p1ai", "EMAIL"), ("иван@почта.рф", "иван@почта.рф", "EMAIL"),
    ("221b baker street", "221b baker street", "ADDRESS"), ("calle mayor 12", "calle mayor 12", "ADDRESS"), ("Unit 4, Fernhill", "Unit 4, Fernhill", "ADDRESS"),
    ("https://www.linkedin.com/in/nora-berg", "https://www.linkedin.com/in/nora-berg", "URL"), ("https://bestexample.com/nora", "https://bestexample.com/nora", "URL"),
    ("by Margaret Thornbury", "Margaret Thornbury", "PERSON"), ("Margaret_Thornbury_resume_final_2026.md", "Margaret_Thornbury", "PERSON"),
    ("use hunter2-correct-horse", "hunter2-correct-horse", "SECRET"),
]


def _at(text, value):
    return text.index(value), text.index(value) + len(value)


@pytest.mark.parametrize("text,value,kind", NOISE, ids=[f"{k} {t}" for t, _, k in NOISE])
def test_a_number_or_name_that_is_nobodys_is_no_guess(text, value, kind):
    assert is_noise(text, *_at(text, value), kind)


@pytest.mark.parametrize("text,value,kind", STAYS, ids=[f"{k} {t}" for t, _, k in STAYS])
def test_what_could_be_someones_stays_a_guess(text, value, kind):
    assert not is_noise(text, *_at(text, value), kind)


def test_only_the_models_guesses_are_asked():
    """A rule's find stands though the word before it names another number."""
    text = "order number 415-555-2671"
    assert [s.source for s in default_pipeline(pii=True, rules_only=True).detect(text)] == ["rules:phone-nanp"]


def test_a_git_servers_user_is_no_one():
    text = "ssh -T git@gitlab.com"
    assert not Pipeline.keep_pii(text, Span(*_at(text, "git@gitlab.com"), "EMAIL", 0.95, "rules:email"), True)
