"""What the model takes for personal data and is not: numbers another word names, measurements, times, versions,
documentation's links, pieces of checksums.

Only for the model's own guesses. The rules know a value by its shape, its checksum or its label, and are not asked.
Where a word before the value says it is a phone or an account, the guess stands.
"""

from __future__ import annotations

import re

# A word that names the number right after it, and it is nobody's phone, account or ID.
_ANOTHER_NUMBER = re.compile(
    r"(?i)(?<![a-z])(?:order|purchase[ _-]order|po|batch|lot|part|sku|ean|upc|gtin|isbn|issn|asin|serial|model|item|product|invoice|ticket|case|issue|bug|pr"
    r"|job|build|release|revision|rev|version|ver|chapter|section|figure|table|page|lines|row|col(?:umn)?|step|epoch|iteration|seed|commit|merged"
    r"|pid|ppid|tid|uid|gid|port|ports|offset|size|length|count|total|qty|quantity|index|(?<=_)id|ts|timestamp|time|mtime|ctime|loss|acc(?:uracy)?|score|lat|lon|lng"
    r"|width|height|shape|tracking|shipment|sheet)"
    r"(?:[ _-]?(?:number|num|no|nr|id|ns|ms|us))?\.?[ \t]*[\"']?[ \t]*[:=#]?[ \t]*[\"']?[ \t]*[#+-]?$")
_SOMEONES = re.compile(
    r"(?i)(?<![a-z])(?:account|acct|a/c|iban|bank|card|visa|mastercard|amex|routing|sort code|ssn|social|passport|licen[cs]e|national|insurance|tax"
    r"|phone|tel(?:ephone)?|mobile|cell|fax|call|dial|ring|reach|text|sms|whatsapp|contact|number is|his number|her number|my number)(?![a-z])")
_NEAR = 32  # characters before a value where such a word counts

_DECIMAL = re.compile(r"[+-]?(\d+)\.(\d+)")
_DECIMALS = re.compile(r"[+-]?\d{1,2}\.\d+(?:[ \t,]+[+-]?\d{1,2}\.\d+)+")  # a row of measurements
_PINNED = re.compile(r"@[\^~]?v?\d+(?:\.\d+)*")  # a package at a version
# Seconds, milliseconds, microseconds or nanoseconds since 1970, from 2001 to 2033.
_UNIX_TIME = re.compile(r"1\d{9}(?:\d{3}|\d{6}|\d{9})?")
_FOURS = re.compile(r"[1-9]\d{3}(?: \d{4}){2,}")  # a row of a table; no phone is grouped so without a 0 or a +
_DIALED = re.compile(r"(?:\+|\b0)\d{0,4}[ ]$")  # `0044 2079 4600 0000`: the prefix before it
_IN_PHONE = re.compile(r"(?i)\b(?:ext(?:ension)?|x|tel|phone|mobile|cell|fax|p|m|t|f|o|h|w)\b\.?|(?<=\d)x(?=\d)")
_SUFFIX = re.compile(r"(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]+|[^\x00-\x7f]{2,24})")
_DOCS_URL = re.compile(r"(?i)[a-z][a-z0-9+.-]*://(?:[^/\s@]*@)?(?:[\w-]+\.)*(?:example(?:\.(?:com|net|org|edu))?|test|invalid|localhost)(?::\d+)?(?:[/?#]|$)")
_CODE_JOIN = re.compile(r"['\"]\s*[+,]\s*['\"]")
_RUN = re.compile(r"[A-Za-z0-9+/=]+")  # no `_` or `-`: a file is named after a person, Margaret_Thornbury_resume_final.md
# A pod's name: its deployment, the hash of its template, five characters of Kubernetes' own alphabet.
_POD = re.compile(r"(?:[a-z0-9]+-)+[0-9a-f]{8,10}-[bcdfghjklmnpqrstvwxz2456789]{5}")
_ANY_POD = re.compile(r"(?:[a-z0-9]+-)+[0-9a-f]{8,10}-[a-z0-9]{5}")


def _number(value: str, before: str, kind: str) -> bool:
    if _ANOTHER_NUMBER.search(before):
        return True
    if (m := _DECIMAL.fullmatch(value)) and not (len(m[1]) == 3 and len(m[2]) == 4 or m[1][0] == "0" and len(m[1]) > 3):
        return True  # not 555.0142, nor 01632.960123
    if _UNIX_TIME.fullmatch(value) or _DECIMALS.match(value):
        return True
    if kind != "PHONE":
        return False
    digits = sum(c.isdigit() for c in value)
    return digits < 7 or ":" in value or bool(_FOURS.fullmatch(value)) and not _DIALED.search(before) or any(c.isalpha() for c in _IN_PHONE.sub("", value))


def is_noise(text: str, start: int, end: int, kind: str) -> bool:
    """Whether the model's guess text[start:end], of type kind, is one of these."""
    from .pipeline import _STREET

    value = text[start:end].strip()
    if kind == "SECRET":
        return bool(_POD.fullmatch(value) or _ANY_POD.fullmatch(value) and re.search(r"(?i)\bpods?[/ ]$", text[max(0, start - 6):start]))
    before = text[max(0, start - _NEAR):start]
    line = before[max(before.rfind("\n"), before.rfind("\\n")) + 1:]
    if kind in ("PHONE", "ACCOUNT"):
        near = _SOMEONES.search(line)
        # The nearer word names it: `bank order number 112-…`, but `order by phone 555 0142`.
        if near and not ((other := _ANOTHER_NUMBER.search(line)) and other.start() > near.start()):
            return False
        return _number(value, line, kind)
    if kind == "EMAIL":  # a package and its version: no domain ends in a number
        return "@" in value and not _SUFFIX.fullmatch(value.rstrip(".").rpartition(".")[2])
    if kind == "URL":
        return bool(_DOCS_URL.match(value))
    if kind == "ADDRESS":
        if _PINNED.search(value) or _CODE_JOIN.search(value):
            return True
        # `page 803`, `lat 34.2`: words in small letters and a number, no street among them.
        return value.isascii() and value[:1].isalpha() and value == value.lower() and any(c.isdigit() for c in value) and not _STREET.search(value)
    if kind == "PERSON":
        a, b = start, end
        while a and _RUN.fullmatch(text[a - 1]):
            a -= 1
        while b < len(text) and _RUN.fullmatch(text[b]):
            b += 1
        # Part of a checksum or a key's text, not a name: a long run with digits, `+` or `=` in it.
        run = text[a:b]
        return len(run) >= 24 and " " not in run and any(c.isdigit() or c in "+=" for c in run)
    return False
