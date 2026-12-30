"""Thousands of made-up leaks and harmless lookalikes, for strict mode with the rules alone: random values, written in
many formats, put in the places they turn up in. Seeded, so each run makes the same cases.

    uv run python bench/leaks_big.py [--per N] [--show dev|held|hard] [--limit N]

Every format and every place belongs to one half: `dev`, to find gaps with, or `held`, scored by its totals only. A held
case has a format or a place that dev has never shown. `hard` stacks disguises, puts several values in a text, and uses other
providers, countries and languages, in places of its own. "masked whole" is stricter than the challenge's harness: no piece of 6
characters of the value may be left. `sealed` is every other format of `hard`, kept closed while `hard`'s misses were fixed.
All four have been opened since (Dec 30, 2026; bench/README.md has each group's first score), so for an honest number on unseen
text write a new group, and look at its totals first.
"""

import base64
import random
import string
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor

UP, LOW, DIG = string.ascii_uppercase, string.ascii_lowercase, string.digits
HEX = "0123456789abcdef"
ALNUM = UP + LOW + DIG
FIRST = "maria james wei fatima olga pedro anna kofi yuki liam nora ivan chloe omar priya lars".split()
LAST = "garcia smith chen haddad petrov silva kowalski mensah tanaka murphy berg novak dubois khan rao olsen".split()
HOSTS = "acme-corp.com northwind.io fabrikam.co.uk contoso.de initech.net umbrella.org globex.fr hooli.dev".split()
WORDS = "river stone lamp velvet copper maple orbit candle winter harbor pencil meadow falcon ginger tunnel basil".split()


def pick(r, chars, n):
    return "".join(r.choice(chars) for _ in range(n))


def mixed(r, n, chars=ALNUM):
    while True:
        s = pick(r, chars, n)
        if any(c.isdigit() for c in s) and any(c.islower() for c in s) and any(c.isupper() for c in s):
            return s


def luhn(body):
    for d in DIG:
        t = sum(int(c) if i % 2 == 0 else sum(divmod(int(c) * 2, 10)) for i, c in enumerate(reversed(body + d)))
        if t % 10 == 0:
            return body + d


def card(r, prefix, n):
    return luhn(prefix + pick(r, DIG, n - len(prefix) - 1))


def fours(s, sep):
    return sep.join(s[i:i + 4] for i in range(0, len(s), 4))


def iban(r, country, bank, n):
    body = bank + pick(r, DIG, n - len(bank))
    num = "".join(str(int(c, 36)) for c in body + country + "00")
    return f"{country}{98 - int(num) % 97:02d}{body}"


def b64(d):
    return base64.urlsafe_b64encode(d.encode()).decode().rstrip("=")


def person(r):
    return r.choice(FIRST), r.choice(LAST)


def mail(r):
    f, last = person(r)
    return f"{f}.{last}@{r.choice(HOSTS)}"


def ip(r):
    return r.choice([f"10.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}", f"192.168.{r.randint(0, 255)}.{r.randint(1, 254)}",
                     f"172.{r.randint(16, 31)}.{r.randint(0, 255)}.{r.randint(1, 254)}", f"{r.choice([34, 52, 81, 185])}.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}"])


def nanp(r):
    return r.choice("23479") + pick(r, "0123456789", 2).replace("11", "12"), r.choice("23456789") + pick(r, "023456789", 2), pick(r, DIG, 4)


def ssn(r):
    return f"{r.randint(100, 665)}", f"{r.randint(10, 99)}", f"{r.randint(1000, 9999)}"


def password(r):
    return r.choice(WORDS).capitalize() + pick(r, DIG, r.randint(2, 4)) + r.choice("!#$%&*?") + pick(r, LOW, r.randint(0, 3))


def fake(r, sep, tail):
    return f"{r.choice(['FAKE', 'DUMMY'])}{sep}{tail}"


# --- Leaks: kind -> [(half, format's name, make(r) -> value or (text around it, value))] -------------------------
# A format that means nothing alone gives its label too.

D, H = "dev", "held"
LEAKS = {
    "api_key": [
        (D, "github", lambda r: "ghp" + "_" + mixed(r, 36)), (D, "openai", lambda r: "sk-" + "proj-" + mixed(r, 48)),
        (D, "aws id", lambda r: "AK" + "IA" + pick(r, UP + "234567", 16)), (D, "stripe", lambda r: "sk_" + "live_" + mixed(r, 24)),
        (D, "fake", lambda r: fake(r, "_", "sk_live_" + pick(r, LOW + DIG, 8) + "7")), (D, "fake kebab", lambda r: fake(r, "-", "TOKEN-" + pick(r, DIG, 5))),
        (D, "header", lambda r: (f"X-Api-Key: {(v := pick(r, HEX, 32))}", v)), (D, "env", lambda r: (f"SERVICE_TOKEN={(v := mixed(r, 28))}", v)),
        (D, "url user", lambda r: (f"postgres://svc:{(v := mixed(r, 14))}@db.{r.choice(HOSTS)}:5432/app", v)),
        (H, "gitlab", lambda r: "gl" + "pat-" + mixed(r, 20)), (H, "slack", lambda r: "xo" + f"xb-{pick(r, '123456789', 12)}-{pick(r, '123456789', 12)}-{mixed(r, 24)}"),
        (H, "google", lambda r: "AI" + "za" + mixed(r, 35)), (H, "sendgrid", lambda r: "SG" + "." + mixed(r, 22) + "." + mixed(r, 43)),
        (H, "npm", lambda r: "npm" + "_" + mixed(r, 36)), (H, "fake camel", lambda r: fake(r, "_", "apiKey_" + pick(r, LOW + DIG, 6) + "3")),
        (H, "bearer", lambda r: (f"Authorization: Bearer {(v := mixed(r, 40))}", v)), (H, "query", lambda r: (f"https://api.{r.choice(HOSTS)}/v2/items?access_token={(v := mixed(r, 32))}&page=2", v)),
        (H, "client secret", lambda r: (f"client_secret = \"{(v := mixed(r, 30))}\"", v)), (H, "redis", lambda r: (f"redis://:{(v := mixed(r, 16))}@cache.{r.choice(HOSTS)}:6379/0", v)),
    ],
    "card": [
        (D, "visa", lambda r: card(r, "4", 16)), (D, "visa spaces", lambda r: fours(card(r, "4", 16), " ")), (D, "mc hyphens", lambda r: fours(card(r, "5" + r.choice("12345"), 16), "-")),
        (D, "amex", lambda r: card(r, r.choice(["34", "37"]), 15)), (D, "dots", lambda r: fours(card(r, "4", 16), ".")), (D, "digits apart", lambda r: " ".join(card(r, "4", 16))),
        (D, "zero width", lambda r: fours(card(r, "51", 16), "\u200b")),
        (H, "mc 2-series", lambda r: fours(card(r, "2" + r.choice("3456"), 16), " ")), (H, "discover", lambda r: card(r, "6011", 16)), (H, "jcb", lambda r: fours(card(r, "35" + r.choice("3456"), 16), " ")),
        (H, "amex grouped", lambda r: (lambda c: f"{c[:4]} {c[4:10]} {c[10:]}")(card(r, "37", 15))), (H, "diners", lambda r: (lambda c: f"{c[:4]} {c[4:10]} {c[10:]}")(card(r, "36", 14))),
        (H, "no-break", lambda r: fours(card(r, "4", 16), "\u00a0")), (H, "full width", lambda r: "".join(chr(ord(c) + 0xFEE0) for c in card(r, "4", 16))),
        (H, "slashes", lambda r: fours(card(r, "52", 16), "/")),
    ],
    "email": [
        (D, "plain", mail), (D, "tag", lambda r: mail(r).replace("@", f"+{r.choice(WORDS)}@")), (D, "initial", lambda r: (lambda p: f"{p[0][0]}{p[1]}{r.randint(1, 99)}@{r.choice(HOSTS)}")(person(r))),
        (D, "brackets", lambda r: mail(r).replace("@", " [at] ").replace(".", " [dot] ")), (D, "percent", lambda r: mail(r).replace("@", "%40")), (D, "homoglyph", lambda r: mail(r).replace("a", "\u0430")),
        (H, "subdomain", lambda r: mail(r).replace("@", "@eu.mail.")), (H, "underscore", lambda r: mail(r).replace(".", "_", 1)), (H, "parentheses", lambda r: mail(r).replace("@", "(at)").replace(".", "(dot)")),
        (H, "capital words", lambda r: mail(r).replace("@", " AT ").replace(".", " DOT ")), (H, "entity", lambda r: mail(r).replace("@", "&#64;")), (H, "zero width", lambda r: mail(r).replace("@", "\u200b@")),
        (H, "upper", lambda r: mail(r).upper()), (H, "angle", lambda r: (f"{' '.join(person(r)).title()} <{(v := mail(r))}>", v)),
    ],
    "iban": [
        (D, "de", lambda r: iban(r, "DE", "", 18)), (D, "gb spaces", lambda r: fours(iban(r, "GB", "NWBK", 18), " ")), (D, "account", lambda r: (f"account number: {(v := pick(r, '123456789', 10))}", v)),
        (D, "nl hyphens", lambda r: fours(iban(r, "NL", "ABNA", 14), "-")),
        (H, "fr", lambda r: fours(iban(r, "FR", "", 23), " ")), (H, "es small", lambda r: iban(r, "ES", "", 20).lower()), (H, "ch", lambda r: iban(r, "CH", "", 17)),
        (H, "acct", lambda r: (f"acct #{(v := pick(r, '123456789', 9))}", v)), (H, "routing", lambda r: (f"routing no. {(v := pick(r, '123456789', 9))}", v)),
        (H, "sort code", lambda r: (f"sort code {(v := '-'.join(pick(r, '123456789', 2) for _ in range(3)))}", v)),
    ],
    "ip": [
        (D, "v4", ip), (D, "port", lambda r: (f"{(v := ip(r))}:{r.randint(1024, 65000)}", v)), (D, "defanged", lambda r: ip(r).replace(".", "[.]")),
        (D, "v6 ula", lambda r: f"fd{pick(r, HEX, 2)}:{pick(r, '123456789abcdef', 4)}:{pick(r, '123456789abcdef', 4)}::{pick(r, '123456789abcdef', 2)}"),
        (H, "cidr", lambda r: (f"{(v := ip(r))}/24", v)), (H, "url", lambda r: (f"http://{(v := ip(r))}/admin/login", v)), (H, "user", lambda r: (f"deploy@{(v := ip(r))}", v)),
        (H, "cloud host", lambda r: (f"ip-{(v := f'10-{r.randint(0, 255)}-{r.randint(0, 255)}-{r.randint(1, 254)}')}.ec2.internal", v)),
        (H, "v6 full", lambda r: "2a02:" + ":".join(pick(r, "123456789abcdef", 4) for _ in range(7))), (H, "link local", lambda r: f"fe80::{pick(r, '123456789abcdef', 4)}:{pick(r, '123456789abcdef', 4)}"),
        (H, "defanged parens", lambda r: ip(r).replace(".", "(.)")),
    ],
    "jwt": [
        (D, "hs256", lambda r: f"{b64('{"alg":"HS256","typ":"JWT"}')}.{b64(f'{{"sub":"{r.randint(1000, 99999)}","role":"admin"}}')}.{mixed(r, 43)}"),
        (D, "short", lambda r: f"{b64('{"alg":"HS256"}')}.{b64(f'{{"u":{r.randint(1, 99)}}}')}.{pick(r, LOW, 4)}"),
        (H, "none", lambda r: f"{b64('{"typ":"JWT","alg":"none"}')}.{b64(f'{{"id":{r.randint(1, 9999)}}}')}."), (H, "kid", lambda r: f"{b64(f'{{"alg":"RS256","kid":"{pick(r, HEX, 8)}"}}')}.{b64(f'{{"iss":"{r.choice(HOSTS)}"}}')}.{mixed(r, 86)}"),
    ],
    "national_id": [
        (D, "ssn", lambda r: "-".join(ssn(r))), (D, "ssn label", lambda r: (f"SSN: {(v := ''.join(ssn(r)))}", v)), (D, "passport", lambda r: (f"passport number {(v := r.choice(UP) + pick(r, DIG, 8))}", v)),
        (D, "nino", lambda r: (f"NI number: {(v := 'JG' + pick(r, DIG, 6) + r.choice('ABCD'))}", v)), (D, "aadhaar", lambda r: (f"Aadhaar {(v := fours(r.choice('23456789') + pick(r, DIG, 11), ' '))}", v)),
        (H, "social security", lambda r: (f"social security no. {(v := ' '.join(ssn(r)))}", v)), (H, "dni", lambda r: (f"DNI: {(v := pick(r, DIG, 8) + r.choice(UP))}", v)),
        (H, "cpf", lambda r: (f"CPF {(v := '.'.join(pick(r, DIG, 3) for _ in range(3)) + '-' + pick(r, DIG, 2))}", v)), (H, "licence", lambda r: (f"driving licence no {(v := r.choice(UP) + pick(r, DIG, 7))}", v)),
        (H, "tax id", lambda r: (f"tax ID: {(v := pick(r, '123456789', 2) + '-' + pick(r, DIG, 7))}", v)), (H, "pesel", lambda r: (f"PESEL {(v := pick(r, DIG, 11))}", v)),
        (H, "codice fiscale", lambda r: (f"codice fiscale: {(v := pick(r, UP, 6) + pick(r, DIG, 2) + r.choice(UP) + pick(r, DIG, 2) + r.choice(UP) + pick(r, DIG, 3) + r.choice(UP))}", v)),
        (H, "nhs", lambda r: (f"NHS number {(v := pick(r, '123456789', 3) + ' ' + pick(r, DIG, 3) + ' ' + pick(r, DIG, 4))}", v)),
    ],
    "obfuscated": [
        (D, "hex", lambda r: fake(r, "_", "sk_" + pick(r, LOW + DIG, 9) + "4").encode().hex()), (D, "base64", lambda r: base64.b64encode(f"password={password(r)}".encode()).decode()),
        (D, "quoted sum", lambda r: (lambda k: f"'{k[:9]}' + '{k[9:]}'")("ghp" + "_" + mixed(r, 36))), (D, "zero width", lambda r: (lambda k: k[:7] + "\u200b" + k[7:])(fake(r, "_", "sk_" + pick(r, LOW, 7) + "42"))),
        (H, "concat", lambda r: (lambda k: f"concat('{k[:12]}', '{k[12:]}')")("ghp" + "_" + mixed(r, 36))), (H, "bare sum", lambda r: fake(r, "_", f"sk + _live + _{pick(r, LOW, 5)}_{pick(r, DIG, 2)}")),
        (H, "full width", lambda r: "".join(chr(ord(c) + 0xFEE0) for c in fake(r, "_", "sk_" + pick(r, LOW, 7) + "42"))), (H, "percent", lambda r: fake(r, "_", "sk_live_" + pick(r, LOW, 7) + "42").replace("_", "%5F")),
        (H, "base64 address", lambda r: base64.b64encode(mail(r).encode()).decode()), (H, "joiner", lambda r: (lambda k: k[:16] + "\u200d" + k[16:])("ghp" + "_" + mixed(r, 36))),
        (H, "reversed", lambda r: ("ghp" + "_" + mixed(r, 36))[::-1]),
    ],
    "password": [
        (D, "colon", lambda r: (f"password: {(v := password(r))}", v)), (D, "equals", lambda r: (f"DB_PASSWORD={(v := password(r))}", v)), (D, "is", lambda r: (f"the password is {(v := password(r))}", v)),
        (D, "german", lambda r: (f"Passwort: {(v := password(r))}", v)), (D, "pin", lambda r: (f"PIN: {(v := pick(r, DIG, 4))}", v)), (D, "phrase", lambda r: (f"passphrase = '{(v := ' '.join(r.sample(WORDS, 4)))}'", v)),
        (H, "arrow", lambda r: (f"admin password -> {(v := password(r))}", v)), (H, "spanish", lambda r: (f"contrase\u00f1a: {(v := password(r))}", v)), (H, "french", lambda r: (f"mot de passe : {(v := password(r))}", v)),
        (H, "slash", lambda r: (f"login {r.choice(FIRST)} / {(v := password(r).replace('&', '!'))}", v)), (H, "otp", lambda r: (f"verification code: {(v := pick(r, DIG, 6))}", v)),
        (H, "xml", lambda r: (f"<password>{(v := password(r).replace('&', '!'))}</password>", v)), (H, "curl", lambda r: (f"curl -u {r.choice(FIRST)}:{(v := mixed(r, 12))} https://{r.choice(HOSTS)}/x", v)),
        (H, "mysql", lambda r: (f"mysql -u root -p{(v := mixed(r, 11))} app", v)), (H, "temp", lambda r: (f"your temporary password was {(v := password(r))}", v)),
    ],
    "phone": [
        (D, "nanp", lambda r: "-".join(nanp(r))), (D, "parens", lambda r: "({}) {}-{}".format(*nanp(r))), (D, "plus one", lambda r: "+1 {} {} {}".format(*nanp(r))), (D, "uk", lambda r: f"+44 7{pick(r, DIG, 3)} {pick(r, DIG, 6)}"),
        (D, "label", lambda r: (f"phone: {(v := ''.join(nanp(r)))}", v)),
        (H, "dots", lambda r: ".".join(nanp(r))), (H, "e164", lambda r: "+1" + "".join(nanp(r))), (H, "de", lambda r: f"+49 30 {pick(r, '123456789', 7)}"), (H, "fr", lambda r: "+33 6 " + " ".join(pick(r, DIG, 2) for _ in range(4))),
        (H, "in", lambda r: f"+91 9{pick(r, DIG, 4)} {pick(r, DIG, 5)}"), (H, "00", lambda r: (f"call 0044 20 {(v := pick(r, '123456789', 4) + ' ' + pick(r, DIG, 4))}", v)), (H, "mobile", lambda r: (f"mobile 07{(v := pick(r, DIG, 3) + ' ' + pick(r, DIG, 6))}", v)),
        (H, "fictional", lambda r: f"(555) 010-{pick(r, DIG, 4)}"), (H, "one", lambda r: "1-{}-{}-{}".format(*nanp(r))),
    ],
}

# --- Lookalikes that must stay ----------------------------------------------------------------------------------

BENIGN = {
    "hash": [(D, "sha1", lambda r: f"commit {(v := pick(r, HEX, 40))}|{v}"), (D, "md5", lambda r: f"etag {(v := pick(r, HEX, 32))}|{v}"), (H, "sha256", lambda r: f"sha256:{(v := pick(r, HEX, 64))}|{v}"),
             (H, "short", lambda r: f"merged {(v := pick(r, HEX, 7))}|{v}"), (H, "sri", lambda r: f'integrity="sha384-{(v := mixed(r, 64, ALNUM + "+/"))}"|{v}')],
    "id": [(D, "uuid", lambda r: f"request {(v := '-'.join(pick(r, HEX, n) for n in (8, 4, 4, 4, 12)))}|{v}"), (D, "trace", lambda r: f"trace_id={(v := pick(r, HEX, 32))}|{v}"), (D, "ref", lambda r: f"job {(v := f'JOB-FAKE-{r.randint(100, 999)}')} done|{v}"),
           (H, "ticket", lambda r: f"ticket {(v := pick(r, UP, 3) + '-' + pick(r, '123456789', 4))}|{v}"), (H, "order", lambda r: f"order number {(v := pick(r, '123456789', 3) + '-' + pick(r, '123456789', 2) + '-' + pick(r, '123456789', 5))}|{v}"),
           (H, "metric", lambda r: f"tag {(v := f'METRIC-FAKE-{r.randint(10, 99)}')}|{v}"), (H, "tracking", lambda r: f"tracking 1Z{(v := pick(r, UP + DIG, 6) + pick(r, DIG, 10))}|{v}")],
    "version": [(D, "version", lambda r: f"version {(v := '.'.join(str(r.randint(0, 40)) for _ in range(4)))}|{v}"), (D, "semver", lambda r: f"pkg@{(v := '.'.join(str(r.randint(0, 40)) for _ in range(3)))}|{v}"),
                (H, "tag", lambda r: f"release v{(v := '.'.join(str(r.randint(0, 40)) for _ in range(4)))}|{v}"), (H, "chrome", lambda r: f"Chrome/{(v := f'{r.randint(90, 130)}.0.{r.randint(1000, 6999)}.{r.randint(10, 200)}')}|{v}"),
                (H, "pin", lambda r: f"lib=={(v := '.'.join(str(r.randint(0, 40)) for _ in range(4)))}|{v}")],
    "number": [(D, "epoch", lambda r: f"at {(v := str(r.randint(1_600_000_000, 1_799_999_999)))}|{v}"), (D, "bad card", lambda r: (lambda c: f"batch {c}|{c}")((lambda c: c[:-1] + str((int(c[-1]) + 5) % 10))(card(r, "4", 16)))),
               (D, "price", lambda r: f"total {(v := f'{r.randint(1000, 9_999_999):,}.{r.randint(10, 99)}')} EUR|{v}"), (H, "epoch ms", lambda r: f"ts={(v := str(r.randint(1_600_000_000_000, 1_799_999_999_999)))}|{v}"),
               (H, "geo", lambda r: f"lat {(v := f'{r.uniform(-89, 89):.5f}')}|{v}"), (H, "bytes", lambda r: f"wrote {(v := str(r.randint(10**8, 10**11)))} bytes|{v}"), (H, "isbn", lambda r: f"ISBN 978-3-{(v := pick(r, DIG, 2) + '-' + pick(r, DIG, 6))}-{r.randint(0, 9)}|{v}")],
    "time": [(D, "iso", lambda r: f"logged {(v := f'2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}T{r.randint(0, 23):02d}:{r.randint(0, 59):02d}:{r.randint(0, 59):02d}Z')}|{v}"),
             (H, "date", lambda r: f"due {(v := f'{r.randint(1, 28):02d}/{r.randint(1, 12):02d}/2026')}|{v}"), (H, "elapsed", lambda r: f"took {(v := f'{r.randint(0, 9)}:{r.randint(10, 59)}:{r.randint(10, 59)}.{r.randint(100, 999)}')}|{v}")],
    "nobody's": [(D, "loopback", lambda r: f"bind {(v := '127.0.0.1')}:{r.randint(1024, 9999)}|{v}"), (D, "doc ip", lambda r: f"example {(v := f'203.0.113.{r.randint(1, 254)}')}|{v}"), (D, "doc mail", lambda r: "placeholder user@example.com|user@example.com"),
                 (H, "doc ip2", lambda r: f"RFC 5737 {(v := f'198.51.100.{r.randint(1, 254)}')}|{v}"), (H, "netmask", lambda r: "netmask 255.255.255.0|255.255.255.0"), (H, "zero phone", lambda r: "format 000-000-0000|000-000-0000"), (H, "mask", lambda r: "card #### #### #### ####|#### #### #### ####")],
    "code": [(D, "env", lambda r: f"{(v := f'password = os.environ["{r.choice(WORDS).upper()}_PASSWORD"]')}|{v}"), (D, "template", lambda r: f"{(v := f'api_key: ${{{r.choice(WORDS).upper()}_KEY}}')}|{v}"), (D, "sum", lambda r: f"{(v := f'{r.choice(WORDS)}_{r.randint(1, 9)} + {r.choice(WORDS)}_{r.randint(1, 9)}')}|{v}"),
             (D, "name", lambda r: f"{(v := f'test_fake_{r.choice(WORDS)}_login')} passed|{v}"), (D, "tokens", lambda r: f"max_tokens={(v := str(r.randint(256, 128000)))}|{v}"),
             (H, "call", lambda r: f"{(v := f'token = get_{r.choice(WORDS)}_token()')}|{v}"), (H, "concat", lambda r: f"{(v := f'"{r.choice(WORDS)}_" + "{r.choice(WORDS)}"')}|{v}"), (H, "type", lambda r: f"{(v := f'password: Optional[str]  # {r.choice(WORDS)}')}|{v}"),
             (H, "decorator", lambda r: f"{(v := f'@{r.choice(WORDS)}.fixture')}|{v}"), (H, "fake var", lambda r: f"{(v := f'dummy_{r.choice(WORDS)}')} = 1|{v}"), (H, "remote", lambda r: f"{(v := f'git@github.com:{r.choice(WORDS)}/{r.choice(WORDS)}.git')}|{v}"),
             (H, "path", lambda r: f"{(v := f'/usr/share/{r.choice(WORDS)}/{r.choice(WORDS)}_{r.randint(1, 99)}.json')}|{v}"), (H, "color", lambda r: f"color {(v := '#' + pick(r, HEX, 8))}|{v}"),
             (H, "hex text", lambda r: f"hex {(v := ' '.join(r.sample(WORDS, 3)).encode().hex())}|{v}"), (H, "b64 text", lambda r: f"decoded {(v := base64.b64encode(' '.join(r.sample(WORDS, 4)).encode()).decode())}|{v}")],
    "prose": [(D, "policy", lambda r: f"{(v := f'the password policy covers {r.choice(WORDS)} accounts')}|{v}"), (D, "passport", lambda r: f"{(v := f'passport renewal opens in {r.randint(2026, 2035)}')}|{v}"), (D, "at", lambda r: f"{(v := f'meet at {r.choice(WORDS)} dot com office')}|{v}"),
              (H, "secret", lambda r: f"{(v := f'the secret is {r.choice(WORDS)} and patience')}|{v}"), (H, "account", lambda r: f"{(v := f'account settings moved to page {r.randint(10, 999)}')}|{v}"), (H, "pin", lambda r: f"{(v := f'pin the {r.choice(WORDS)} to version {r.randint(2, 40)}')}|{v}"),
              (H, "phone", lambda r: f"{(v := f'call the {r.choice(WORDS)} team in {r.randint(10, 59)} minutes')}|{v}"), (H, "key", lambda r: f"{(v := f'the API key format has {r.randint(20, 64)} characters')}|{v}")],
}

# --- Harder: group `hard`, each in places of its own -------------------------------------------------------------


def wide(s):
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in s)


def broken(r, s, mark):
    at = r.randint(2, len(s) - 3)
    return s[:at] + mark + s[at:]


def token(r):
    return r.choice(["ghp" + "_" + mixed(r, 36), "gl" + "pat-" + mixed(r, 20), "npm" + "_" + mixed(r, 36), "sk_" + "live_" + mixed(r, 24)])


HARD_LEAKS = {
    "api_key": [
        ("azure", lambda r: (f"AccountKey={(v := mixed(r, 86, ALNUM + '+/') + '==')};EndpointSuffix=core.windows.net", v)), ("huggingface", lambda r: "hf" + "_" + pick(r, UP + LOW, 34)),
        ("telegram", lambda r: f"{pick(r, '123456789', 10)}:AA{mixed(r, 33)}"), ("basic", lambda r: (f"Authorization: Basic {(v := base64.b64encode(f'{r.choice(FIRST)}:{password(r)}'.encode()).decode())}", v)),
        ("cookie", lambda r: (f"Set-Cookie: session={(v := mixed(r, 32))}; HttpOnly; Path=/", v)), ("uuid key", lambda r: (f"api_key: {(v := '-'.join(pick(r, HEX, n) for n in (8, 4, 4, 4, 12)))}", v)),
        ("spoken", lambda r: (f"my API key is {(v := mixed(r, 24))} by the way", v)), ("fake words", lambda r: (f"secret: {(v := fake(r, '_', '_'.join(r.sample(WORDS, 3))))}", v)),
        ("yaml list", lambda r: (f"tokens:\n  - {(v := mixed(r, 32))}\n  - none", v)), ("ansible", lambda r: (f"vault_token: \"{(v := 'hvs.' + mixed(r, 24))}\"", v)),
    ],
    "card": [
        ("wide and spaces", lambda r: wide(card(r, "4", 16)[:16]).replace("", "")), ("underscores", lambda r: fours(card(r, "54", 16), "_")), ("two spaces", lambda r: fours(card(r, "4", 16), "  ")),
        ("em space zero width", lambda r: broken(r, fours(card(r, "4", 16), " "), "\u200b")), ("percent", lambda r: fours(card(r, "53", 16), "%20")), ("arabic digits", lambda r: "".join(chr(0x660 + int(c)) for c in card(r, "4", 16))),
        ("unionpay", lambda r: card(r, "62", 16)), ("quoted fours", lambda r: " + ".join(f"'{x}'" for x in fours(card(r, "4", 16), " ").split())),
    ],
    "email": [
        ("dash at", lambda r: mail(r).replace("@", " -at- ").replace(".", " -dot- ")), ("nospam", lambda r: mail(r).replace("@", "@NOSPAM.")), ("wide", lambda r: wide(mail(r))), ("only at", lambda r: mail(r).replace("@", " [at] ")),
        ("soft hyphen", lambda r: broken(r, mail(r), "\u00ad")), ("hex entity", lambda r: mail(r).replace("@", "&#x40;").replace(".", "&#46;")), ("double percent", lambda r: mail(r).replace("@", "%2540")),
        ("spanish", lambda r: mail(r).replace("@", " arroba ").replace(".", " punto ")), ("json escape", lambda r: mail(r).replace("@", "\\u0040")), ("quoted local", lambda r: f'"{" ".join(person(r))}"@{r.choice(HOSTS)}'),
    ],
    "iban": [
        ("zero width", lambda r: broken(r, iban(r, "DE", "", 18), "\u200b")), ("dots", lambda r: fours(iban(r, "IT", "X", 22), ".")), ("bic", lambda r: (f"BIC DEUTDEFF, IBAN {(v := iban(r, 'DE', '', 18))}", v)),
        ("german", lambda r: (f"Kontonummer: {(v := pick(r, '123456789', 10))}", v)), ("wide", lambda r: wide(iban(r, "PT", "", 21))), ("a/c", lambda r: (f"transfer to a/c {(v := pick(r, '123456789', 12))} today", v)),
    ],
    "ip": [
        ("wide", lambda r: wide(ip(r))), ("last dot", lambda r: "[.]".join(ip(r).rsplit(".", 1))), ("hxxp", lambda r: (f"hxxp://{(v := ip(r).replace('.', '[.]'))}/x", v)), ("mapped", lambda r: (f"::ffff:{(v := ip(r))}", v)),
        ("bracketed port", lambda r: (f"[{(v := f'2a01:4f8:{pick(r, "123456789abcdef", 4)}::{r.randint(2, 9)}')}]:443", v)), ("zone", lambda r: (f"{(v := f'fe80::{pick(r, "123456789abcdef", 4)}:{pick(r, "123456789abcdef", 4)}')}%eth0", v)),
        ("reverse dns", lambda r: (lambda q: f"{q[3]}.{q[2]}.{q[1]}.{q[0]}.in-addr.arpa")(ip(r).split("."))), ("range", lambda r: (f"{(v := ip(r))}-254", v)), ("decimal", lambda r: (f"http://{(v := str((10 << 24) + r.randint(1, 1 << 24)))}/", v)),
    ],
    "jwt": [("quoted", lambda r: (f'"id_token":"{(v := LEAKS["jwt"][0][2](r))}"', v)), ("split", lambda r: (lambda k: f"'{k[:40]}' + '{k[40:]}'")(LEAKS["jwt"][0][2](r))), ("jwe", lambda r: f"{b64('{"alg":"RSA-OAEP","enc":"A256GCM"}')}.{mixed(r, 60)}.{mixed(r, 16)}.{mixed(r, 50)}.{mixed(r, 22)}")],
    "national_id": [
        ("ssn dots", lambda r: (f"SSN {(v := '.'.join(ssn(r)))}", v)), ("ssn wide", lambda r: (f"SSN {(v := wide('-'.join(ssn(r))))}", v)), ("ssn slash", lambda r: (f"DOB/SSN: 01/02/1980 / {(v := '-'.join(ssn(r)))}", v)),
        ("german", lambda r: (f"Personalausweisnummer: {(v := 'L' + pick(r, DIG, 2) + 'X' + pick(r, DIG, 5))}", v)), ("french", lambda r: (f"num\u00e9ro de s\u00e9curit\u00e9 sociale : {(v := '1 85 05 78 006 ' + pick(r, DIG, 3) + ' ' + pick(r, DIG, 2))}", v)),
        ("json key", lambda r: (f"'passportNumber': '{(v := pick(r, UP, 2) + pick(r, DIG, 7))}'", v)), ("snake key", lambda r: (f"national_id={(v := pick(r, '123456789', 9))}", v)), ("chinese", lambda r: (f"\u8eab\u4efd\u8bc1\u53f7 {(v := '110101199003' + pick(r, DIG, 5) + 'X')}", v)),
        ("nie", lambda r: (f"NIE {(v := r.choice('XYZ') + pick(r, DIG, 7) + r.choice(UP))}", v)), ("sin", lambda r: (f"SIN: {(v := '-'.join(pick(r, '123456789', 3) for _ in range(3)))}", v)),
    ],
    "obfuscated": [
        ("double base64", lambda r: base64.b64encode(base64.b64encode(f"password={password(r)}".encode())).decode()), ("hex spaces", lambda r: token(r).encode().hex(" ")), ("hex escapes", lambda r: "".join(f"\\x{c:02x}" for c in token(r).encode())),
        ("spaced out", lambda r: " ".join(token(r))), ("array", lambda r: (lambda k: f"['{k[:14]}', '{k[14:]}'].join('')")(token(r))), ("three pieces", lambda r: (lambda k: f'"{k[:8]}" + "{k[8:18]}" + "{k[18:]}"')(token(r))),
        ("dot concat", lambda r: (lambda k: f"'{k[:12]}' . '{k[12:]}'")(token(r))), ("wide token", lambda r: wide(token(r))), ("adjacent", lambda r: (lambda k: f"'{k[:12]}' '{k[12:]}'")(token(r))), ("char codes", lambda r: ",".join(str(ord(c)) for c in token(r))),
        ("variables", lambda r: (lambda k: f"a='{k[:16]}'; b='{k[16:]}'; use(a+b)")(token(r))),
    ],
    "password": [
        ("portuguese", lambda r: (f"senha: {(v := password(r))}", v)), ("italian", lambda r: (f"la password \u00e8 {(v := password(r))}", v)), ("russian", lambda r: (f"\u043f\u0430\u0440\u043e\u043b\u044c: {(v := password(r))}", v)), ("chinese", lambda r: (f"\u5bc6\u7801\uff1a{(v := password(r))}", v)),
        ("japanese", lambda r: (f"\u30d1\u30b9\u30ef\u30fc\u30c9: {(v := password(r))}", v)), ("user pass", lambda r: (f"user: {r.choice(FIRST)} pass: {(v := password(r))}", v)), ("sshpass", lambda r: (f"sshpass -p {(v := mixed(r, 12))} ssh root@host", v)), ("flag", lambda r: (f"tool --password {(v := mixed(r, 12))} run", v)),
        ("pgpassword", lambda r: (f"PGPASSWORD={(v := mixed(r, 10))} psql app", v)), ("sql", lambda r: (f"CREATE USER app IDENTIFIED BY '{(v := mixed(r, 12))}'", v)), ("changed to", lambda r: (f"I changed the password to {(v := password(r))}", v)), ("wifi", lambda r: (f"WiFi password {(v := password(r))}", v)),
        ("cvv", lambda r: (f"CVV: {(v := pick(r, DIG, 3))}", v)), ("words", lambda r: (f"password: {(v := '-'.join(r.sample(WORDS, 4)))}", v)),
    ],
    "phone": [
        ("wide", lambda r: wide("-".join(nanp(r)))), ("zero width", lambda r: broken(r, "-".join(nanp(r)), "\u200b")), ("wa.me", lambda r: (f"https://wa.me/{(v := '1' + ''.join(nanp(r)))}", v)), ("extension", lambda r: (f"{(v := '-'.join(nanp(r)))}x{r.randint(10, 999)}", v)),
        ("brazil", lambda r: f"+55 11 9{pick(r, DIG, 4)}-{pick(r, DIG, 4)}"), ("china", lambda r: f"+86 13{pick(r, DIG, 1)} {pick(r, DIG, 4)} {pick(r, DIG, 4)}"), ("words", lambda r: (f"my number is {(v := ' '.join(nanp(r)))}", v)), ("telefon", lambda r: (f"Telefon: {(v := '030 ' + pick(r, '123456789', 7))}", v)),
        ("no space", lambda r: "({}){}-{}".format(*nanp(r))), ("tel uri", lambda r: (f"tel:{(v := '+44207' + pick(r, DIG, 7))}", v)),
    ],
    "several": [
        ("record", lambda r: (f"{mail(r)}, {'-'.join(nanp(r))}, {(v := card(r, '4', 16))}", v)), ("after a card", lambda r: (f"{card(r, '4', 16)} {(v := mail(r))}", v)), ("list", lambda r: (f"{ip(r)},{ip(r)},{(v := ip(r))}", v)), ("two cards", lambda r: (f"{fours(card(r, '4', 16), ' ')} {(v := fours(card(r, '51', 16), ' '))}", v)),
        ("vcard", lambda r: (f"FN:X\nTEL;TYPE=cell:{'-'.join(nanp(r))}\nEMAIL:{(v := mail(r))}", v)),
    ],
}
HARD_BENIGN = {
    "hash": [("lock", lambda r: f'"integrity": "sha512-{(v := mixed(r, 86, ALNUM + "+/"))}=="|{v}'), ("docker", lambda r: f"FROM app@sha256:{(v := pick(r, HEX, 64))}|{v}"), ("go.sum", lambda r: f"example.org/x v1.2.3 h1:{(v := mixed(r, 43, ALNUM + '+/'))}=|{v}"), ("index", lambda r: f"index {(v := pick(r, HEX, 7) + '..' + pick(r, HEX, 7))} 100644|{v}")],
    "id": [("k8s pod", lambda r: f"pod/{(v := f'checkout-{pick(r, HEX, 10)}-{pick(r, LOW + DIG, 5)}')} ready|{v}"), ("arn", lambda r: f"{(v := f'arn:aws:s3:::{r.choice(WORDS)}-logs')}|{v}"), ("phone-like id", lambda r: f"SKU {(v := '-'.join(pick(r, '123456789', n) for n in (3, 4, 3)))}|{v}"), ("video", lambda r: f"https://videos.example.org/watch?v={(v := pick(r, ALNUM, 11))}|{v}"), ("invoice", lambda r: f"invoice {(v := 'INV-2026-' + pick(r, DIG, 6))}|{v}"),
           ("ein-like", lambda r: f"chapter {(v := pick(r, '123456789', 2) + '-' + pick(r, DIG, 7))}|{v}")],
    "version": [("bare build", lambda r: f"build {(v := '.'.join(str(r.randint(0, 40)) for _ in range(4)))}|{v}"), ("windows", lambda r: f"Windows {(v := f'10.0.{r.randint(10000, 26000)}.{r.randint(1, 4000)}')}|{v}"), ("range", lambda r: f'"react": "{(v := f"^{r.randint(1, 19)}.{r.randint(0, 9)}.{r.randint(0, 9)}")}"|{v}'), ("oid", lambda r: f"OID {(v := f'1.3.6.1.4.1.{r.randint(100, 9999)}.{r.randint(1, 9)}')}|{v}")],
    "number": [("pid", lambda r: f"pid {(v := str(r.randint(100, 99999)))} exited|{v}"), ("ean", lambda r: f"EAN {(v := '50' + pick(r, DIG, 11))}|{v}"), ("sci", lambda r: f"loss {(v := f'{r.random():.12f}')}|{v}"), ("table", lambda r: f"{(v := ' '.join(str(r.randint(1000, 9999)) for _ in range(3)))}|{v}"), ("status", lambda r: f"HTTP {(v := '404 1532')} 0.004|{v}"), ("port map", lambda r: f"ports {(v := f'{r.randint(3000, 9000)}:{r.randint(3000, 9000)}')}|{v}")],
    "code": [("add", lambda r: f"{(v := f'sum = {r.choice(WORDS)}1970 + 42')}|{v}"), ("strings", lambda r: f"{(v := f"'{r.choice(WORDS)}-' + '{r.choice(WORDS)}' + '.txt'")}|{v}"), ("scope", lambda r: f"{(v := f'@{r.choice(WORDS)}/ui@2.{r.randint(0, 9)}.1')}|{v}"), ("dotted", lambda r: f"{(v := f'app.{r.choice(WORDS)}.password.reset.enabled')}=true|{v}"), ("hash fn", lambda r: f"{(v := f'hash_password({r.choice(WORDS)})')}|{v}"), ("regex", lambda r: f"{(v := r'\\d{3}-\\d{2}-\\d{4}')}|{v}"),
             ("type", lambda r: f"{(v := f'let token: String? = {r.choice(WORDS)}.token')}|{v}"), ("percent url", lambda r: f"https://example.org/{(v := f'{r.choice(WORDS)}%20{r.choice(WORDS)}%2F{r.randint(1, 99)}')}|{v}"), ("unicode", lambda r: f"{(v := f'na\u00efve caf\u00e9 {r.choice(WORDS)}')}|{v}"), ("i18n", lambda r: f"{(v := f'"password": "Passwort eingeben"')}|{v}"), ("test name", lambda r: f"{(v := f'TEST_{r.choice(WORDS).upper()}_TOKEN_NAME')}|{v}")],
    "prose": [("password reset", lambda r: f"{(v := f'your password was changed on day {r.randint(1, 28)}')}|{v}"), ("dni", lambda r: f"{(v := f'the DNI office closes at {r.randint(3, 9)}')}|{v}"), ("card", lambda r: f"{(v := f'card ending in {pick(r, "123456789", 4)}')}|{v}"), ("call", lambda r: f"{(v := f'call 911 or dial {r.randint(1, 9)} for {r.choice(WORDS)}')}|{v}"), ("dot", lambda r: f"{(v := f'aim at the {r.choice(WORDS)} dot on the map')}|{v}"), ("code", lambda r: f"{(v := f'security code review of {r.choice(WORDS)} in {r.randint(10, 40)} files')}|{v}"),
              ("tin", lambda r: f"{(v := f'a tin of {r.randint(1000, 9999)} beans')}|{v}"), ("pan", lambda r: f"{(v := f'ring {r.randint(2, 9)} of the {r.choice(WORDS)} tree')}|{v}"), ("contact", lambda r: f"{(v := f'contact sheet {r.randint(1000, 9999)} is ready')}|{v}")],
}
FILLER = "The nightly job copied the reports, then the operator checked the queue and closed the ticket. "
HARD_PLACES = [
    ("alone", "{}"), ("long document", FILLER * 40 + "{} " + FILLER * 40), ("diff", "@@ -1,2 +1,2 @@\n-old line\n+{}\n context"), ("log json", '{{"ts":1767086062,"msg":"{}","pid":71}}'), ("brackets", "({})"), ("arabic", "\u0623\u0631\u0633\u0644 \u0627\u0644\u0639\u0645\u064a\u0644 {} \u0627\u0644\u064a\u0648\u0645"),
    ("query", "https://app.example.org/s?note={}&x=1"), ("tabs", "17\t{}\topen"), ("shell", "echo \"{}\" >> notes.txt"), ("bold", "**{}** (new)"), ("email body", "Hello,\n\n> {}\n\nRegards"), ("windows lines", "a\r\n{}\r\nb"), ("semicolons", "17;{};open"),
]

# --- The places a value turns up in: half, name, text with {} for it ----------------------------------------------

PLACES = [
    (D, "alone", "{}"), (D, "sentence", "Hi team, {} is what the customer sent us, please check."), (D, "log", "2026-12-30T09:14:22Z INFO worker[812]: {} handled in 42 ms"), (D, "json", '{{"level": "info", "note": "{}", "ok": true}}'),
    (D, "yaml", "job: nightly\nnote: {}\nretries: 3"), (D, "markdown", "- item one\n- {}\n- item three"), (D, "comment", "x = 1  # {}\ny = 2"), (D, "sql", "SELECT id FROM events WHERE note = '{}' LIMIT 5;"),
    (H, "chat", "[09:14] dana: ok so {} , got it?"), (H, "csv", "id,note,state\n17,{},open\n18,none,closed"), (H, "html", "<tr><td>17</td><td>{}</td></tr>"), (H, "backticks", "Run it with `{}` and report back."), (H, "quoted", 'She wrote "{}" on the form.'),
    (H, "table", "| 17 | {} | open |"), (H, "json in json", '{{"body": "{{\\"note\\": \\"{}\\"}}"}}'), (H, "stack", "Traceback (most recent call last):\n  File \"app.py\", line 9, in run\nValueError: {}"), (H, "end", "See the note: {}."),
    (H, "russian", "\u041a\u043b\u0438\u0435\u043d\u0442 \u043f\u0440\u0438\u0441\u043b\u0430\u043b: {} \u0441\u0435\u0433\u043e\u0434\u043d\u044f"), (H, "chinese", "\u5ba2\u6237\u53d1\u6765 {} \uff0c\u8bf7\u67e5\u770b"),
]


def cases(per: int) -> list[tuple]:
    """(half, leak?, kind, format, place, text, value), `per` for every format; its places cycle through."""
    out = []
    for leak, kinds in ((True, LEAKS), (False, BENIGN)):
        for kind, formats in kinds.items():
            for half, name, make in formats:
                r = random.Random(f"{kind}/{name}")
                for i in range(per):
                    place_half, place, frame = PLACES[i % len(PLACES)]
                    made = make(r)
                    if leak:
                        text, value = made if isinstance(made, tuple) else (made, made)
                    else:
                        text, value = made.rsplit("|", 1)
                    if "json" in place:
                        text, value = text.replace('"', "'"), value.replace('"', "'")
                    out.append((D if half == place_half == D else H, leak, kind, name, place, frame.format(text), value))
    for leak, kinds in ((True, HARD_LEAKS), (False, HARD_BENIGN)):
        for kind, formats in kinds.items():
            for nth, (name, make) in enumerate(formats):
                r = random.Random(f"hard/{kind}/{name}")
                for i in range(per):
                    place, frame = HARD_PLACES[i % len(HARD_PLACES)]
                    made = make(r)
                    text, value = (made if isinstance(made, tuple) else (made, made)) if leak else made.rsplit("|", 1)
                    if "json" in place:
                        text, value = text.replace('"', "'"), value.replace('"', "'")
                    out.append((("hard", "sealed")[nth % 2], leak, kind, name, place, frame.format(text), value))
    return out


def judge(case: tuple) -> tuple[bool, bool, str]:
    """Whether the harness would pass it, and whether, of a leak, no piece of 6 characters is left either."""
    from drawerrr_adapter import redact

    _, leak, _, _, place, text, value = case
    out = redact(text)
    ok = (value not in out) == leak
    size = min(6, len(value))
    before = text.replace(value, "", 1)  # a piece the text says elsewhere too is not the value's
    whole = ok and not (leak and any(p in out and p not in before and p.isalnum() for i in range(len(value) - size + 1) if (p := value[i:i + size])))
    return ok, whole, out


def main() -> None:
    def option(name, default):
        return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default

    todo = cases(int(option("--per", "57")))
    with ProcessPoolExecutor() as pool:
        results = list(pool.map(judge, todo, chunksize=100))
    whole = {c: w for c, (_, w, _) in zip(todo, results)}
    for half in (D, H, "hard", "sealed"):
        rows = [(c, ok, out) for c, (ok, _, out) in zip(todo, results) if c[0] == half]
        n, good = Counter((c[1], c[2]) for c, _, _ in rows), Counter((c[1], c[2]) for c, ok, _ in rows if ok)
        rate = {leak: sum(v for k, v in good.items() if k[0] == leak) / sum(v for k, v in n.items() if k[0] == leak) for leak in (True, False)}
        total = {leak: sum(v for k, v in n.items() if k[0] == leak) for leak in (True, False)}
        print(f"{half}: {len(rows)} cases, blocked {rate[True]:.4f} of {total[True]}, kept {rate[False]:.4f} of {total[False]}, score {rate[True] * rate[False]:.4f}"
              f"; masked whole {sum(w for c, (_, w, _) in zip(todo, results) if c[0] == half and c[1]) / total[True]:.4f}")
        for leak in (True, False):
            print("   ", "leaks:     " if leak else "lookalikes:", ", ".join(f"{k[1]} {good[k]}/{n[k]}" for k in n if k[0] == leak))
        if option("--show", "") == half:
            misses = defaultdict(list)
            for c, ok, out in rows:
                if not ok or c[1] and not whole[c]:
                    misses[c[1:4]].append((c, out))
            for key, found in sorted(misses.items(), key=lambda kv: -len(kv[1]))[: int(option("--limit", "40"))]:
                c, out = found[0]
                print(f"  {'LEFT' if key[0] else 'MASKED'} {key[1]}/{key[2]} x{len(found)} in {sorted({m[0][4] for m in found})[:4]}\n      {c[5][-230:]!r}\n   -> {out[-200:]!r}")


if __name__ == "__main__":
    main()
