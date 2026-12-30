"""What only strict mode ([detect] strict) looks for: values disguised, and numbers a label names.

Disguised text is read plain (`plain`), judged by the same rules, and the span put back where it is written:
invisible characters inside it, full-width letters and digits, `%40`, `&#64;`, `\\u005f`, an address or an IP
written so that no one links it (`jane [at] example [dot] com`, `10[.]0[.]0[.]7`), a string in pieces joined by
`+` or concat(), and text in hex.

The rest are numbers that mean nothing alone and a person's identity after a label (`passport no. …`), and cards
and IBANs in layouts people seldom use. All of it costs false alarms on ordinary text, so none of it is on by default.
"""

from __future__ import annotations

import base64
import binascii
import html
import itertools
import json
import re
import unicodedata

from . import Span

# Check name -> type: each can be turned off by name ([rules] off), as the other checks.
CHECKS = {"disguised": "SECRET", "labeled-id": "ACCOUNT", "labeled-account": "ACCOUNT", "labeled-phone": "PHONE",
          "labeled-password": "SECRET", "command-password": "SECRET", "labeled-code": "SECRET", "jwt-header": "SECRET"}
PERSONAL = frozenset(name for name, type in CHECKS.items() if type != "SECRET")

# --- Disguised text, read plain ---------------------------------------------------------------------------------

_INVISIBLE = "\u00ad\u180e\u200b-\u200f\u2060-\u2064\ufeff"
_AT_WORD = r"(?:[ \t]*[\[({<][ \t]*(?:at|@)[ \t]*[\])}>][ \t]*|[ ][-_*|]at[-_*|][ ])"
_DOT_WORD = r"(?:[ \t]*[\[({<][ \t]*(?:dot|\.)[ \t]*[\])}>][ \t]*|[ ][-_*|]dot[-_*|][ ])"
_CODED = re.compile(
    rf"(?P<drop>[{_INVISIBLE}]+)"
    r"|%(?P<url>[2-7][0-9A-Fa-f])"
    r"|(?P<entity>&(?:\#\d{2,5}|\#[xX][0-9a-fA-F]{2,4}|commat|period|lowbar);)"
    r"|\\+u(?P<unicode>00[2-7][0-9a-fA-F])"
    rf"|(?P<at>(?<=\w)(?i:{_AT_WORD})(?=\w))"
    rf"|(?P<dot>(?<=\w)(?i:{_DOT_WORD})(?=\w))"
    r"|(?P<number>(?<=\d)[ \t]+(?i:dot)[ \t]+(?=\d))"
    r"|(?P<digit>[\u0660-\u0669\u06f0-\u06f9\u0966-\u096f])"
    r"|(?P<wide>[\uff01-\uff5e\ufe50-\ufe6b])")
_TOP = r"(?:com|net|org|edu|gov|io|dev|app|ai|co|me|info|biz|uk|de|fr|es|it|nl|eu|ca|au|in|jp|test|example|invalid)"
_NAME = r"[A-Za-z0-9][\w+-]{0,40}"
# An address in words. `meet at example dot com` is a sentence, so `at` in small letters needs a name with its own
# `dot`, or a word for an address before it.
_SPOKEN = re.compile(
    rf"\b(?:(?P<loud>{_NAME}(?:[ ]DOT[ ]{_NAME})*[ ]AT[ ]{_NAME}(?:[ ]DOT[ ]{_NAME})*[ ]DOT[ ](?i:{_TOP}))"
    rf"|(?P<dotted>{_NAME}(?:[ ]dot[ ]{_NAME})+[ ]at[ ]{_NAME}(?:[ ]dot[ ]{_NAME})*[ ]dot[ ]{_TOP})"
    rf"|(?P<foreign>{_NAME}(?:[ ](?:punto|ponto|point|punkt)[ ]{_NAME})*[ ](?:arroba|arobase|chiocciola|klammeraffe)[ ]{_NAME}(?:[ ](?:punto|ponto|point|punkt)[ ]{_NAME})+)"
    rf"|(?i:e-?mail|mail|contact|address)(?:[ ]is|[ ]me)?[ ]?[:=]?[ ]+(?P<named>{_NAME}[ ]at[ ]{_NAME}(?:[ ]dot[ ]{_NAME})*[ ]dot[ ]{_TOP}))\b")
_QUOTED_LOCAL = re.compile(r"(?<![\w\"])\"[A-Za-z][\w .'+-]{0,62}\w\"@(?:[\w-]{1,63}\.)+[A-Za-z]{2,24}\b", re.ASCII)
_SPACED_AT = re.compile(rf"(?<![\w.+-])[\w.+-]{{0,63}}\w[ ]@[ ](?:[\w-]+\.)+{_TOP}\b", re.ASCII)


def plain(text: str) -> tuple[str, list[int], list[int]] | None:
    """text with its disguises read, and for each character of it where it starts and ends in text; None without any."""
    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    at = 0
    for m in _CODED.finditer(text):
        for i in range(at, m.start()):
            out.append(text[i])
            starts.append(i)
            ends.append(i + 1)
        at = m.end()
        kind = m.lastgroup
        said = m.group(kind)
        if kind == "drop":
            continue
        if kind in ("url", "unicode"):
            said = chr(int(said, 16))
        elif kind == "entity":
            said = html.unescape(said)
        elif kind == "at":
            said = "@"
        elif kind in ("dot", "number"):
            said = "."
        elif kind == "digit":
            said = str(unicodedata.digit(said))
        elif kind == "wide":
            said = unicodedata.normalize("NFKC", said)
        if len(said) != 1:
            said = m.group()[:1]
        out.append(said)
        starts.append(m.start())
        ends.append(m.end())
    if not at:
        return None
    for i in range(at, len(text)):
        out.append(text[i])
        starts.append(i)
        ends.append(i + 1)
    return "".join(out), starts, ends


# --- A string in pieces -----------------------------------------------------------------------------------------

_STRINGS = tuple(rf"{q}[^{q}\\\n]{{1,200}}{q}" for q in ("'", '"'))
_QUOTED = "(?:" + "|".join(_STRINGS) + ")"
_WORD = r"[A-Za-z0-9_][\w-]*"
_SUMS = tuple(re.compile(rf"(?<!\w){q}(?:\s{{0,20}}(?:\+|\.\.)\s{{0,20}}{q})+(?!\w)") for q in _STRINGS)
# Strings side by side, in a list or put in variables one after another: `'ghp_…' '…'`, `['…', '…'].join('')`,
# `a='…'; b='…'`. Lists of words are everywhere, so only a token whose own rule knows it, across two of them, counts.
_BESIDE = tuple(re.compile(rf"(?<!\w){q}(?:\s{{0,20}}(?:[.,]\s{{0,20}}|[;,\n]\s{{0,20}}(?:(?:const|let|var)[ ])?[\w$]{{1,40}}[ ]?:?=[ ]?)?{q})+(?!\w)") for q in _STRINGS)
# Unquoted, only what is plainly the rest of a word: `sk + _live + _4f9a`. Not arithmetic (`since1970 + 42`), nor
# the `+` in base64 (package-lock.json's checksums).
_BARE_SUM = re.compile(r"(?<![\w+/.-])[A-Za-z0-9][\w-]{0,200}(?:[ ]\+[ ][_-][\w-]{1,200})+(?![\w+/])")
_CONCAT = re.compile(rf"(?i)\b(?:concat|join|strcat)\(\s*({_QUOTED}(?:\s*,\s*{_QUOTED})+)\s*\)")
_PIECE = re.compile(rf"{_QUOTED}|{_WORD}")


def joined(text: str) -> list[tuple[int, int, str]]:
    """Where text writes one string in pieces, and the string."""
    out = []
    for rx, group in (*((rx, 0) for rx in _SUMS), (_BARE_SUM, 0), (_CONCAT, 1)):
        for m in rx.finditer(text):
            pieces = [p.strip("\"'") for p in _PIECE.findall(m.group(group))]
            out.append((*m.span(group), "".join(pieces)))
    return out


def beside(text: str, detect) -> list[tuple[int, int]]:
    """The strings side by side in text that hold one token together (_BESIDE)."""
    out = []
    for rx, one in zip(_BESIDE, _STRINGS):
        for m in rx.finditer(text):
            pieces = [(p.start() + 1, p.end() - 1) for p in re.finditer(one, text[m.start():m.end()])]
            places, at = [], 0
            for a, b in pieces:
                places.append((at, at + b - a, m.start() + a, m.start() + b))
                at += b - a
            said = "".join(text[a:b] for _, _, a, b in places)
            for s in detect(said):
                if s.type == "SECRET" and "entropy" not in s.source and "assignment" not in s.source:
                    held = [p for p in places if p[0] < s.end and s.start < p[1]]
                    # The rest of a token is random: `"x-api-key", "sk-ant-…"` is a name and a value.
                    if len(held) > 1 and all(re.search(r"\d|[a-z][A-Z]", text[a:b]) and re.search(r"[A-Za-z]", text[a:b]) for _, _, a, b in held[1:]):
                        out += [(a, b) for _, _, a, b in held if b - a >= 6]  # a shorter piece says nothing alone
    return out


_HEX_RUN = re.compile(r"(?<![\w])(?:0x)?((?:[2-7][0-9a-fA-F]){8,512})(?![\w])")


def in_hex(text: str) -> list[tuple[int, int, str]]:
    """The runs of hex in text that are printable ASCII, and what they say."""
    return [(m.start(1), m.end(1), said) for m in _HEX_RUN.finditer(text)
            if (said := bytes.fromhex(m.group(1)).decode("ascii")).isprintable()]


# --- Tokens -----------------------------------------------------------------------------------------------------

_JWT_PART = re.compile(r"(?<![\w-])eyJ[\w-]{8,}(?:\.[\w-]*){0,4}", re.ASCII)  # a JWE has five parts


def _jwt_spans(text: str) -> list[tuple[int, int]]:
    """A JWT whose parts are too short for the jwt rule, or its header alone: JSON that names an algorithm."""
    out = []
    for m in _JWT_PART.finditer(text):
        head = m.group().split(".")[0]
        try:
            said = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
        except (binascii.Error, ValueError):
            continue
        if isinstance(said, dict) and "alg" in said:
            out.append(m.span())
    return out


# --- After a label ----------------------------------------------------------------------------------------------

_IS = r"[\"']?[ \t_-]*(?:(?:number|num|no|nr|id|code)\b\.?|\#)?[\"']?[ \t]*(?:[:=\#\uff1a]|->|=>|is\b|was\b)?[ \t]*[\"']?"
_LABEL_END = r"(?:(?![a-z])|(?=(?:number|num|no|nr|id)\b))"  # passportNumber
# Documents that name one person. What follows needs four digits, so `passport renewal` is none.
_ID = re.compile(
    r"(?i)(?<![a-z])(?:ssn|social[ _-]security|itin|ein|tin|tax[ _-]?(?:payer)?[ _-]?id(?:entification)?|national[ _-](?:id(?:entity)?|insurance)(?:[ _-]card)?"
    r"|nino|ni(?=[ ]n(?:o|umber))|passport|driv(?:er'?s?|ing)[ _-]licen[cs]e|aadhaar|aadhar|pan[ ]card|pesel|sin|cpf|cnpj|curp|dni|nie|nif|codice[ _-]fiscale"
    r"|personnummer|bsn|nhs|medicare|steuer-?id|identity[ _-]card|id[ _-]card"
    r"|(?:num[\u00e9e]ro[ ]de[ ])?s[\u00e9e]curit[\u00e9e][ ]sociale|seguridad[ ]social|(?:sozial|renten)versicherungs(?:nummer|nr)|(?:personal)?ausweis(?:nummer|nr)?|reisepass(?:nummer|nr)?"
    r"|passeport|pasaporte|passaporto|paszport|\u8eab\u4efd\u8bc1(?:\u53f7\u7801?)?|\u62a4\u7167(?:\u53f7\u7801?)?)" + _LABEL_END + _IS +
    r"(?=(?:[^\d\n]{0,8}\d){4})((?-i:[A-Z]{0,6})[ -]?\d(?:[ ./-]?(?-i:[A-Z]{0,3})\d){3,17}(?:[ ./-]?(?-i:[A-Z]{1,3}))?|(?-i:[A-Z0-9]{8,20}))(?![\w])")
# A Social Security number's own shape, or a taxpayer's (9xx), without a label: not after a word for another number.
_SSN = re.compile(r"(?<![\w.+/-])(?!000|666)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-]|\.\d)", re.ASCII)
_OTHER_NUMBER = re.compile(r"(?i)\b(?:order|part|invoice|sku|ticket|case|model|serial|item|ref(?:erence)?|version|build|tracking)[ \t]*(?:number|num|no\.?|id|\#)?[ \t]*[:=\#]?[ \t]*$")
_ACCOUNT = re.compile(
    r"(?i)(?<![a-z])(?:(?:bank[ _-])?(?:account|acct|a/c)|routing|aba|sort[ _-]code|konto(?:nummer|nr)?|blz|compte|cuenta|conto|conta|\u8d26\u53f7|\u8d26\u6237)\.?" + _LABEL_END + _IS +
    r"(\d(?:[ -]?\d){5,17})(?![\w-]|\.\d)")
_IBAN_NAMED = re.compile(r"(?i)\biban\b" + _IS + r"([a-z]{2}\d{2}(?:[ -]?[a-z0-9]{2,4}){3,8})(?![\w-])")
_PHONE = re.compile(
    r"(?i)(?<![a-z])(?:phone|telephone|tel|ph|mobile|mob|cell|fax|call(?:back)?|dial|ring|text|sms|whatsapp|contact"
    r"|telefon(?:nummer|e|o)?|tel\u00e9fono|t\u00e9l\u00e9phone|handy(?:nummer)?|m\u00f3vil|celular|portable|\u7535\u8bdd|\u624b\u673a\u53f7?)\.?" + _LABEL_END + _IS +
    r"((?:\+|00)?\(?\d(?:[ .()/-]{0,2}\d){6,14})(?![\w-]|\.\d)")
_PHONE_LINK = re.compile(r"(?i)(?:\bwa\.me/|\b(?:tel|sms|whatsapp):(?://)?)(\+?\d{8,15})(?!\d)")
_TOLL = re.compile(r"(?:(?<![\w.+/-])|(?<=\n[+-]))1([ .-])[2-9]\d{2}\1\d{3}\1\d{4}(?![\w-]|\.\d)", re.ASCII)
_CODE = re.compile(
    r"(?i)(?<![a-z])(?:pin(?:[ _-]code)?|otp|cvv2?|cvc2?|(?:one[ _-]time|verification|security|2fa|mfa|login|auth(?:entication)?)[ _-](?:pass)?code|passcode)(?![a-z])"
    r"[\"']?[ \t]*(?:[:=\#]|->|=>|is\b|was\b)?[ \t]*[\"']?(\d{3,8})(?![\w.-]*\w)")
_TO = r"[\"']?[ \t]*(?:[:=\uff1a]|->|=>|\u2192|(?<=[ \t])(?:is|was|ist|es|est|\u00e8|\u00e9)(?=[ \t]))[ \t]*"
_PASSWORD_WORD = (r"(?:passwor[dt]|passwd|pwd|pass|passphrase|passcode|kennwort|contrase\u00f1a|contrasena|clave|mot[ ]de[ ]passe|senha|wachtwoord"
                  r"|has\u0142o|l\u00f6senord|\u043f\u0430\u0440\u043e\u043b\u044c|\u5bc6\u7801|\u5bc6\u78bc|\u30d1\u30b9\u30ef\u30fc\u30c9|\ube44\ubc00\ubc88\ud638)")
_PASSWORD = re.compile(rf"(?i)(?<!\w){_PASSWORD_WORD}{_TO}(?:\"([^\"\n]{{4,200}})\"|'([^'\n]{{4,200}})'|([^\s\"'`,;]{{4,199}}[^\s\"'`,;.?:)]))")
_LOGIN = re.compile(r"(?i)\b(?:log-?in|credentials?|creds|user(?:name)?)\b[ \t]*:?[ \t]*[\w.@+-]{2,64}[ \t]*/[ \t]*([^\s\"'`,;/]{6,199})")
_CHANGED = re.compile(rf"(?i)\b{_PASSWORD_WORD}[ ](?:back[ ])?to[ :]+[\"'`]?([^\s\"'`,;]{{4,199}}[^\s\"'`,;.?:)])")
# No mark between them: only what has a small letter, a digit and a mark, as `WiFi password Copper096?m`.
_BARE = re.compile(rf"(?i)(?<!\w){_PASSWORD_WORD}[ ]((?=[^\s]*\d)(?=[^\s]*(?-i:[a-z]))(?=[^\s]*[!@#$%^&*?+=~])[^\s\"'`,;()<>{{}}\[\]]{{8,64}})")
_SQL = re.compile(r"(?i)\b(?:identified[ ]by|with[ ](?:encrypted[ ])?password)[ ]'([^'\n]{4,200})'")
_OPTION = re.compile(r"(?:\bsshpass[ ]+-p[ ]?|(?<!\S)--?(?:password|passwd|pass|passphrase)[ =])[\"']?([^\s\"';|&]{4,200})")
_ON_A_COMMAND = re.compile(r"\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n;|&]{0,200}?[ \t]-p([^\s\"';|&]{4,200})")


def _password_like(value: str) -> bool:
    """A word says something about a password (`password: required`); a password has a digit or a mark in it too."""
    return " " not in value and any(c.isalpha() for c in value) and any(c.isdigit() or c in "!@#$%^&*?+=~" for c in value)


def _phrase(value: str) -> bool:
    """Words in quotes after a passphrase's name: three or more, and no sentence's capital or stop."""
    words = value.split()
    return 3 <= len(words) <= 12 and all(w.isalpha() and w.islower() for w in words)


def labeled(text: str, placeholder) -> list[Span]:
    """Spans of what a label names, and of cards, IBANs and tokens in shapes the default rules leave alone.
    `placeholder(value)`: a template or a reference, which is no value."""
    out: list[Span] = []

    def add(name: str, a: int, b: int, confidence: float = 0.8) -> None:
        if a < b:
            out.append(Span(a, b, CHECKS[name], confidence, f"rules:{name}"))

    for m in _ID.finditer(text):
        add("labeled-id", *m.span(1))
    for m in _SSN.finditer(text):
        if not _OTHER_NUMBER.search(text[max(0, m.start() - 32):m.start()]):
            add("labeled-id", *m.span(), 0.7)
    for rx in (_ACCOUNT, _IBAN_NAMED):
        for m in rx.finditer(text):
            add("labeled-account", *m.span(1))
    for m in _PHONE.finditer(text):
        if len(set(re.sub(r"\D", "", m.group(1)))) > 2:  # not 000-000-0000
            add("labeled-phone", *m.span(1))
    for m in _PHONE_LINK.finditer(text):
        add("labeled-phone", *m.span(1))
    for m in _TOLL.finditer(text):
        add("labeled-phone", *m.span())
    for m in _CODE.finditer(text):
        add("labeled-code", *m.span(1))
    for m in _PASSWORD.finditer(text):
        value = m.group(m.lastindex)
        if (_password_like(value) or m.lastindex < 3 and _phrase(value)) and not placeholder(value):
            add("labeled-password", *m.span(m.lastindex), 0.7)
    for rx, name in ((_LOGIN, "labeled-password"), (_CHANGED, "labeled-password"), (_BARE, "labeled-password"), (_SQL, "command-password"), (_OPTION, "command-password"), (_ON_A_COMMAND, "command-password")):
        for m in rx.finditer(text):
            if _password_like(m.group(1)) and not placeholder(m.group(1)):
                add(name, *m.span(1), 0.7)
    for a, b in _jwt_spans(text):
        add("jwt-header", a, b)
    return out


def disguised(text: str, detect) -> list[Span]:
    """Spans of values text disguises: `detect` run over what it says, put back where it is written."""
    out: list[Span] = []
    if (read := plain(text)) is not None:
        said, starts, ends = read
        for s in detect(said):
            a, b = starts[s.start], ends[s.end - 1]
            if b - a != s.end - s.start or text[a:b] != said[s.start:s.end]:  # written plain, the rules had it already
                out.append(Span(a, b, s.type, s.confidence, "rules:disguised"))
    for a, b, said in joined(text) + in_hex(text):
        if found := detect(said):
            out.append(Span(a, b, min(found, key=lambda s: s.type != "SECRET").type, 0.8, "rules:disguised"))
    for a, b in beside(text, detect):
        out.append(Span(a, b, "SECRET", 0.8, "rules:disguised"))
    for m in _SPOKEN.finditer(text):
        out.append(Span(*m.span(m.lastgroup), "EMAIL", 0.8, "rules:disguised"))
    for m in itertools.chain(_SPACED_AT.finditer(text), _QUOTED_LOCAL.finditer(text)):
        out.append(Span(*m.span(), "EMAIL", 0.7, "rules:disguised"))
    return out
