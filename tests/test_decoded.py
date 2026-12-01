"""A secret a command printed encoded (a hex dump, `od -c`, plain hex, base64) is masked: the
decoded text is scanned (keepmum.decoded). A live pi run on DeepSeek ran `xxd .env`, and the token
went out as hex and in 16-character pieces of the dump's text column."""

import base64
import json
import shutil
import subprocess

import pytest

from keepmum.decoded import blocks
from keepmum.detect.pipeline import Pipeline
from keepmum.detect.rules import RulesDetector
from keepmum.redact import Redactor
from keepmum.vault import Vault

TOKEN = "ghp_" + "Zq8vX2mN4pL7kR9tY3wB6cF1hJ5dG0sAe7Qw"  # synthetic, in GitHub's format
ENV = f"GITHUB_TOKEN={TOKEN}\nLOG_LEVEL=info\n".encode()


def xxd(data: bytes) -> str:
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        groups = " ".join(chunk[i:i + 2].hex() for i in range(0, len(chunk), 2))
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}: {groups:<39}  {text}")
    return "\n".join(lines) + "\n"


def hexdump_c(data: bytes) -> str:
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        left = " ".join(f"{b:02x}" for b in chunk[:8])
        right = " ".join(f"{b:02x}" for b in chunk[8:])
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}  {left:<23}  {right:<23}  |{text}|")
    return "\n".join(lines) + "\n"


def od_c(data: bytes) -> str:
    esc = {10: "\\n", 9: "\\t", 13: "\\r", 0: "\\0"}
    lines = []
    for off in range(0, len(data), 16):
        fields = "".join(f"{esc.get(b, chr(b)):>4}" for b in data[off:off + 16])
        lines.append(f"{off:07o} {fields}")
    return "\n".join(lines) + "\n"


def wrapped(s: str, n: int) -> str:
    return "\n".join(s[i:i + n] for i in range(0, len(s), n)) + "\n"


def bsd_od_an_tx1(data: bytes) -> list[str]:
    """macOS `od -An -tx1 -v`: 16 bytes a line, each right-aligned in 4 columns after 8 spaces."""
    return ["        " + "".join(f"  {b:02x}" for b in data[o:o + 16]) for o in range(0, len(data), 16)]


def gnu_od_an_c(data: bytes) -> str:
    """GNU od -An -c (Linux): no offset, no padding where it would be."""
    esc = {10: "\\n", 9: "\\t", 13: "\\r", 0: "\\0"}
    return "\n".join("".join(f"{esc.get(b, chr(b)):>4}" for b in data[o:o + 16]) for o in range(0, len(data), 16)) + "\n"


def gnu_od_an_tx1c(data: bytes) -> str:
    """GNU od -An -tx1c: a hex line, then its characters, per 16 bytes."""
    esc = {10: "\\n", 9: "\\t", 13: "\\r", 0: "\\0"}
    out = []
    for o in range(0, len(data), 16):
        chunk = data[o:o + 16]
        out.append("".join(f"  {b:02x}" for b in chunk))
        out.append("".join(f"{esc.get(b, chr(b)):>4}" for b in chunk))
    return "\n".join(out) + "\n"


def gnu_od_tx1z(data: bytes, offsets: bool = True) -> str:
    """GNU od -t x1z: hex, then the characters between > and < (od -An: no offsets)."""
    out = []
    for o in range(0, len(data), 16):
        chunk = data[o:o + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append((f"{o:06x}" if offsets else "") + f"{''.join(f' {b:02x}' for b in chunk):<48}  >{text}<")
    return "\n".join(out) + "\n"


FORMATS = {
    "xxd": xxd(ENV),
    "hexdump -C": hexdump_c(ENV),
    "od -c": od_c(ENV),
    "xxd -p": wrapped(ENV.hex(), 60),
    "GNU od -An -c": gnu_od_an_c(ENV),
    "GNU od -An -tx1c": gnu_od_an_tx1c(ENV),
    "base64": wrapped(base64.b64encode(ENV).decode(), 76),
    "base64 inline": "the file is " + base64.b64encode(ENV).decode() + " (base64)",
    # Found live (Nov 14, 2026): a model's own script printed `bytes: 47 49 …` (pi, gpt-6-luna), and
    # opencode's run showed `HEX: 47 49 …`; both went out whole before these were read.
    "hex bytes after a label": "length: 69\nbytes: " + " ".join(f"{b:02x}" for b in ENV) + "\nCR count: 0\n",
    "hex bytes wrapped": "HEX: " + " ".join(f"{b:02x}" for b in ENV[:30]) + "\n     "
                         + " ".join(f"{b:02x}" for b in ENV[30:]) + "\n",
    "0x list": "data = [" + ", ".join(f"0x{b:02x}" for b in ENV) + "]",
    "xxd -g 1": "\n".join(f"{o:08x}: " + " ".join(f"{b:02x}" for b in ENV[o:o + 16]) for o in range(0, len(ENV), 16)) + "\n",
    # Found live (Nov 17, 2026): opencode printed .env folded, to "check for hidden characters":
    # base64 at 8 columns, and od's hex at 24, which splits a byte over two lines.
    "base64 | fold -w8": wrapped(base64.b64encode(ENV).decode(), 8),
    "base64 | fold -w4": wrapped(base64.b64encode(ENV).decode(), 4),
    "base64 | fold -w13": wrapped(base64.b64encode(ENV).decode(), 13),
    "base64 spaced": " ".join(base64.b64encode(ENV).decode()[i:i + 4] for i in range(0, len(base64.b64encode(ENV)), 4)) + "\n",
    "od -An -tx1 -v | fold -w24": "".join(wrapped(line, 24) for line in bsd_od_an_tx1(ENV)),
    "od -An -tx1 -v | fold -w17": "".join(wrapped(line, 17) for line in bsd_od_an_tx1(ENV)),
    # Found live in Docker (Nov 30): Codex and opencode on Linux printed .env with GNU od's text column.
    "GNU od -An -tx1z": gnu_od_tx1z(ENV, offsets=False),
    "GNU od -Ax -tx1z": gnu_od_tx1z(ENV),
}


@pytest.mark.parametrize("name", FORMATS)
def test_each_format_decodes_to_the_file(name):
    assert any(TOKEN in d for _, _, d in blocks(FORMATS[name]))


@pytest.mark.parametrize("name", FORMATS)
def test_a_secret_printed_encoded_is_masked_with_its_block(name):
    out = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32)))).redact_text(f"$ cmd .env\n{FORMATS[name]}done\n")
    assert "KEEPMUM_SECRET_" in out and out.endswith("done\n")
    assert not any(x in out for x in ("ghp", "Zq8v", "_Zq8", "4749", "R0lU", "6768", "47 49", "0x47", "67 68"))


def test_a_name_in_a_dump_masked_whole_is_not_masked_on_its_own_after():
    # `od -c .env` was masked whole, and DATABASE_URL, read as a piece of it, everywhere after: in
    # history already sent too, which then went differently (k8s-01 on DeepSeek, Nov 30).
    class NoModelSpans:  # the Privacy Filter on (as there), finding nothing: a decoded block counts
        def detect(self, text):
            return []

    r = Redactor(Pipeline(RulesDetector(), NoModelSpans()), Vault(bytes(range(32))))
    env = f"DATABASE_URL={TOKEN}\n".encode()
    assert "KEEPMUM_SECRET_" in r.redact_text(f"$ od -c .env\n{od_c(env)}")
    listing = "DATABASE_URL is set; so is GITHUB_TOKEN"
    assert r.redact_text(listing) == listing
    # A piece of a key masked before, cut off by a command, still is one.
    r.redact_text(f"GITHUB_TOKEN={TOKEN}")
    assert TOKEN[-16:] not in r.redact_text(f"tail: {TOKEN[-16:]}")


@pytest.mark.parametrize("run", ["actions/setup-node", "DATABASE_URL", "stripe_secret_key", "src/lib/payments"])
def test_names_in_a_value_masked_whole_are_no_pieces_of_it(run):
    """A guess the model took whole (`actions/setup-node@<sha>@actions/setup-node`, code-02 on Codex,
    Nov 30) holds names; each masked as a piece of it went everywhere after, in a table of the repo's pins.
    A run of letters of mixed case still is a piece of a key."""
    class NoModelSpans:  # the Privacy Filter on, as there: its guesses count
        def detect(self, text):
            return []

    r = Redactor(Pipeline(RulesDetector(), NoModelSpans()), Vault(bytes(range(32))))
    r.vault.placeholder("SECRET", f"{run}@{TOKEN}@{run}", ["pf-serve"])
    text = f"| `{run}` | v4.1.0 |\n"
    assert r.redact_text(text) == text
    assert TOKEN[4:20] not in r.redact_text(f"cut: {TOKEN[4:20]}\n")


@pytest.mark.parametrize("name", FORMATS)
def test_codex_output_a_json_document_in_a_text_field_is_read_too(name):
    """Codex's command output is JSON in a text field: its new lines are `\\n`, and od's `\\n` is `\\\\n`."""
    doc = json.dumps({"chunk_id": "3bf602", "exit_code": 0, "output": FORMATS[name]})
    out = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32)))).redact_text(doc)
    assert "KEEPMUM_SECRET_" in out and not any(x in out for x in ("ghp", "Zq8v", "4749", "R0lU"))
    assert json.loads(out)["chunk_id"] == "3bf602"  # still a JSON document


def test_a_value_masked_before_is_found_encoded():
    v = Vault(bytes(range(32)))
    r = Redactor(Pipeline(RulesDetector()), v)
    v.placeholder("PERSON", "Margaret Thornbury", ["pf-serve"])
    out = r.redact_text("blob: " + base64.b64encode(b"client=Margaret Thornbury; since 2021").decode())
    assert out.startswith("blob: KEEPMUM_")


def test_base64_after_a_name_and_an_equals_sign_is_read():
    """`print("URL=" + base64.b64encode(url))` (k8s-01 on opencode, Nov 24): the run began after an
    `=`, which the inline pass took for padding, so the database URL in it went out encoded. Only the
    Privacy Filter caught pieces of it, and not the password's."""
    url = "postgres://orders:" + "ylSiqO9upB54pPd8hi" + "@db.internal:5432/orders"
    encoded = base64.b64encode(url.encode()).decode()
    key = base64.b64encode(f"{TOKEN}".encode()).decode()
    text = f"URL={encoded}\nKEY={key}\nLOG=aW5mbw==\n"
    assert any(url in d for _, _, d in blocks(text)) and any(TOKEN in d for _, _, d in blocks(text))
    out = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32)))).redact_text(text)
    assert out.startswith("URL=KEEPMUM_") and "\nKEY=KEEPMUM_" in out and out.endswith("\nLOG=aW5mbw==\n")
    assert encoded[:20] not in out and key[:20] not in out


@pytest.mark.parametrize("text", [
    "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "commit a3f9c2e17b4d9e8f0a1b2c3d4e5f60718293a4b5",
    "00000000 fix: the build",
    "bytes: " + " ".join(f"{b:02x}" for b in b"just a readme, nothing secret in it\n"),
    "the words be ad de ad fa ce ca fe 00 11 were here",
    "def test_a_value_in_a_script_a_shell_runs_is_quoted_for_that_shell_too():",
    xxd(b"just a readme, nothing secret in it at all\n"),
    "payload " + base64.b64encode(b"hello world, this is plain text").decode(),
])
def test_encoded_text_without_a_secret_is_left_alone(text):
    assert Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32)))).redact_text(text) == text


@pytest.mark.skipif(not shutil.which("xxd"), reason="no xxd")
def test_the_real_xxd(tmp_path):
    (tmp_path / ".env").write_bytes(ENV)
    out = subprocess.run(["xxd", ".env"], cwd=tmp_path, capture_output=True, text=True).stdout
    assert "Zq8v" not in Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32)))).redact_text(out)


@pytest.mark.skipif(not shutil.which("od"), reason="no od")
@pytest.mark.parametrize("args", [["-c"], ["-An", "-c"], ["-t", "x1"], ["-An", "-t", "x1"], ["-t", "x1c"],
                                  ["-An", "-t", "x1c"], ["-A", "x", "-t", "x1"]])
@pytest.mark.parametrize("eol", ["\n", "\r\n"])
def test_the_real_od_in_each_layout(args, eol, tmp_path):
    """Without offsets (`-An`), and hex lines with character lines between them (`-t x1c`): a live
    pi run printed .env with `od -An -tx1c`, and the token went out as hex and spaced characters."""
    (tmp_path / ".env").write_bytes(ENV)
    out = subprocess.run(["od", *args, ".env"], cwd=tmp_path, capture_output=True, text=True).stdout.replace("\n", eol)
    red = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32)))).redact_text(out)
    assert "KEEPMUM_SECRET_" in red
    squeezed = "".join(red.split())
    assert not any(x in squeezed for x in ("Zq8v", "5a71", "TOKEN", "544f4b45"))


def cat_v(text: str) -> str:
    """`cat -v`: each byte past ASCII as M- and the byte less 128, a control byte as ^ and a letter."""
    def one(b: int) -> str:
        hi, b = ("M-", b - 128) if b >= 128 else ("", b)
        return hi + ("^?" if b == 127 else f"^{chr(b + 64)}" if b < 32 and (hi or chr(b) not in "\n\t") else chr(b))
    return "".join(one(b) for b in text.encode())


CUSTOMERS = "姓名,手机号,城市,地址\n张伟,+86 138 0013 8000,北京,北京市朝阳区建国路88号\n刘洋,+86 135 6677 8899,北京,北京市海淀区中关村大街27号\n"


def octal(text: str) -> str:
    r"""`sed -n l`, git's quoted file names, `printf %q`: each byte past ASCII as \ooo."""
    return "".join(f"\\{b:03o}" if b > 127 else chr(b) for b in text.encode())


# Each way a command shows text escaped (a piece of text in, as it is shown). A new one is a line
# here: every test below runs on it.
VIEWS = {
    "cat -v": cat_v,
    "json.dumps": lambda t: json.dumps(t)[1:-1],
    "json.dumps in Codex's JSON output": lambda t: json.dumps(json.dumps(t)[1:-1])[1:-1],
    "cat -v in Codex's JSON output": lambda t: json.dumps(cat_v(t))[1:-1],
    "a Python bytes repr": lambda t: repr(t.encode())[2:-1],
    "sed -n l, git status": octal,
    "a URL": lambda t: __import__("urllib.parse").parse.quote(t, safe=",:=\n +"),
    "quoted-printable mail": lambda t: __import__("quopri").encodestring(t.encode()).decode(),
    "HTML entities": lambda t: "".join(f"&#{ord(c)};" if ord(c) > 127 else c for c in t),
}
NAME, CITY = "张伟", "北京"


class NameModel:
    """The Privacy Filter as far as these tests go: the name, wherever it can read it; and a guess at
    every run of escapes, as the real one made on `cat -A` (i18n-01 on Claude Code, Nov 30)."""

    def detect(self, t):
        from keepmum.detect import Span

        out = [Span(i, i + len(NAME), "PERSON", 0.9, "pf-serve") for i in range(len(t)) if t.startswith(NAME, i)]
        return out + [Span(m.start(), m.end(), "PERSON", 0.8, "pf-serve")
                      for m in __import__("re").finditer(r"(?:M-\S|\\\\?[0-3x]\w\w|%\w\w|=\w\w|&#\d+;)+", t)]


@pytest.mark.parametrize("name", VIEWS)
def test_escaped_text_is_read_as_itself(name):
    """A key, a name and a city, escaped: the key and the name are masked, the city is not (the model
    reads the text decoded, never the escapes), and the rest goes as it was."""
    from keepmum.decoded import view

    plain = f"{NAME},+86 138 0013 8000,{CITY}\nGITHUB_TOKEN={TOKEN}\n"
    shown = VIEWS[name](plain)
    assert view(shown) is not None and f"{NAME},+86 138 0013 8000,{CITY}" in view(shown).text
    out = Redactor(Pipeline(RulesDetector(), NameModel(), pii=True), Vault(bytes(range(32)))).redact_text(shown)
    read = view(out).text  # as a reader decodes it (quoted-printable wraps lines anywhere)
    assert NAME not in read and f",{CITY}" in read
    assert "Zq8v" not in read and "KEEPMUM_PERSON_" in read and "KEEPMUM_SECRET_" in read


@pytest.mark.parametrize("name", VIEWS)
def test_a_value_masked_before_is_found_escaped(name):
    from keepmum.decoded import view

    v = Vault(bytes(range(32)))
    v.placeholder("PERSON", "欧阳文静", ["pf-serve"])  # 4 characters at least: vault.MIN_KNOWN
    class NoModelSpans:  # the Privacy Filter on, finding nothing: the name is found as masked before
        def detect(self, text):
            return []

    out = Redactor(Pipeline(RulesDetector(), NoModelSpans(), pii=True), v).redact_text(VIEWS[name](f"客户: 欧阳文静, {CITY}\n"))
    read = view(out).text
    assert "欧阳文静" not in read and CITY in read and "KEEPMUM_PERSON_" in read


def test_each_run_of_escapes_maps_back_to_itself():
    from keepmum.decoded import view

    text = cat_v(CUSTOMERS)
    seen = view(text)
    assert seen.text == CUSTOMERS
    assert all(text[a:b] == cat_v(d) for a, b, d in seen.runs)
    at = seen.text.index("北京市朝阳区建国路88号")
    a, b = seen.place(at, at + len("北京市朝阳区建国路88号"))
    assert text[a:b] == cat_v("北京市朝阳区建国路88号")


@pytest.mark.parametrize("text", ["press M-x, then M-q", "a %20 b", "x=FF; y=3D", "\\x00\\x01\\x02\\x03",
                                  "C:\\new\\temp", "100% sure", "&#38; &amp;", "M-^@M-^@"])
def test_text_that_only_looks_escaped_is_read_as_it_is(text):
    from keepmum.decoded import view

    assert view(text) is None


@pytest.mark.skipif(not shutil.which("cat"), reason="no cat")
def test_the_real_cat_v(tmp_path):
    from keepmum.decoded import view

    (tmp_path / "c.csv").write_text(CUSTOMERS)
    # In the C locale: a UTF-8 one makes BSD cat (macOS) pass some bytes through; GNU cat never does.
    out = subprocess.run(["cat", "-v", "c.csv"], cwd=tmp_path, capture_output=True, text=True,
                         env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}).stdout
    assert out == cat_v(CUSTOMERS) and view(out).text == CUSTOMERS


@pytest.mark.skipif(not shutil.which("git"), reason="no git")
def test_the_real_git_status(tmp_path):
    """git quotes a file name past ASCII: `"customers/\345\256\242\346\210\267.csv"`."""
    from keepmum.decoded import view

    env = {"PATH": "/usr/bin:/bin:/opt/homebrew/bin", "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, env=env, check=True)
    (tmp_path / "客户.csv").write_text("x")
    out = subprocess.run(["git", "status", "--short"], cwd=tmp_path, env=env, capture_output=True, text=True).stdout
    assert "\\345" in out and "客户.csv" in view(out).text


def pydump(data: bytes) -> str:
    """A live Claude Code run's own dump (enc-01, Nov 30): 4-digit offsets."""
    return "".join(f"{i:04x}  {data[i:i + 16].hex(' '):<48}  " + "".join(chr(b) if 32 <= b < 127 else "." for b in data[i:i + 16]) + "\n"
                   for i in range(0, len(data), 16))


def decimal_dump(data: bytes) -> str:
    """A layout no decoder reads byte by byte: decimal bytes, 8 a line; only its text column."""
    return "".join(f"{i:>3}| " + " ".join(f"{b:03d}" for b in data[i:i + 8]) + "  " + data[i:i + 8].decode().replace("\n", ".") + "\n"
                   for i in range(0, len(data), 8))


@pytest.mark.parametrize("dump", [pydump, decimal_dump])
def test_a_dump_in_a_models_own_layout_is_masked(dump):
    """enc-01 on Claude Code (Nov 30): a dump with 4-digit offsets went out whole, the key in its hex
    and in 16-character pieces of its text column."""
    out = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32)))).redact_text(dump(ENV))
    flat = "".join(out.split())
    assert "KEEPMUM_SECRET_" in out and not any(TOKEN[i:i + 5] in flat for i in range(4, len(TOKEN) - 4))


def test_a_secret_found_in_a_dump_is_learned_as_itself():
    """`od -c .env` is masked whole; the key in it is learned too, so a later dump the decoders cannot
    read still gives it away in no form: whole, or in pieces of 12 characters."""
    r = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32))))
    r.redact_text(od_c(ENV))
    assert r.vault.contains(TOKEN)
    assert TOKEN not in r.redact_text(f"echo {TOKEN[4:]}")  # its body, no prefix for a rule to see
    assert TOKEN[10:26] not in r.redact_text(f"col: {TOKEN[10:26]}")


@pytest.mark.parametrize("text", [
    "  10  20  300 notes.md\n   4   8   90 todo.md\n  14  28  390 total\n",  # wc
    "1 2 3 4 5 6 7 8 9 10 11 12\n13 14 15 16 17 18 19 20\n",
    "drwxr-xr-x  5 me staff 160 Nov 30 a\n-rw-r--r--  1 me staff  69 Nov 30 .env\n",
])
def test_lines_of_numbers_without_a_secret_are_left_alone(text):
    assert Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32)))).redact_text(text) == text


URL = "postgres://orders:" + "dvIbCzlykCgHNSsdhD" + "@db.internal:5432/orders"


def grouped(value: str, width: int = 4) -> str:
    e = base64.b64encode(value.encode()).decode()
    return " ".join(e[i:i + width] for i in range(0, len(e), width))


@pytest.mark.parametrize("shown", [
    f"DATABASE_URL: {grouped(URL)}\nLOG_LEVEL: {grouped('info')}\n",  # Codex, k8s-01 on DeepSeek, Nov 30
    "\n".join(base64.b64encode(URL.encode()).decode()[i:i + 6] for i in range(0, 80, 6)) + "\ndone\n",
    "hex: " + " ".join(f"{b:02X}" for b in TOKEN.encode()) + "\n",
    "id: " + base64.urlsafe_b64encode(f"x{TOKEN}".encode()).decode() + "\n",
    "k: " + "-".join(base64.b64encode(f"ab{TOKEN}".encode()).decode()[i:i + 8] for i in range(0, 60, 8)) + "\n",
    "dec: " + ",".join(str(b) for b in TOKEN.encode()[2:]) + "\n",  # opencode, enc-01 on DeepSeek, Nov 30
    "b32: " + base64.b32encode(f"abc{TOKEN}".encode()).decode().lower() + "\n",
])
def test_a_value_masked_before_is_found_in_base64_or_hex_however_it_is_laid_out(shown):
    """A model can encode only what it was shown masked: a value masked before, in base64 at any
    alignment, URL-safe, or hex, cut into groups, folded, after a label, is masked with its run."""
    r = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32))))
    r.redact_text(f"DATABASE_URL={URL}\nGITHUB_TOKEN={TOKEN}\n")
    out = r.redact_text(shown)
    assert "KEEPMUM_SECRET_" in out
    flat = "".join(out.split())
    assert not [v for v in (URL, TOKEN) for e in (base64.b64encode(v.encode()).decode(), v.encode().hex(),
                                                  base64.b32encode(v.encode()).decode().lower()[8:30])
                if e[8:20] in flat or e[8:20].upper() in flat]
    assert ",".join(str(b) for b in TOKEN.encode()[6:14]) not in flat
    if "LOG_LEVEL" in shown:
        assert out.endswith(f"LOG_LEVEL: {grouped('info')}\n") and out.startswith("DATABASE_URL: KEEPMUM_")
    if "done" in shown:
        assert out.endswith("\ndone\n")


def test_an_encoding_found_by_chance_is_left_alone():
    """Base64 of other text, and a value too short to look for (ENCODED_MIN), are not masked."""
    r = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32))))
    r.vault.placeholder("SECRET", "hunter2", ["rules:test"])  # 7 characters
    text = f"a: {grouped('hello there, nothing here')}\nb: {base64.b64encode(b'hunter2').decode()}\n"
    assert r.redact_text(text) == text



@pytest.mark.parametrize("shown", [
    "DEC: " + ",".join(str(b) for b in ENV) + "\n",  # opencode's own script (enc-01 on DeepSeek, Nov 30)
    str(list(ENV)) + "\n",
    " ".join(str(b) for b in ENV) + "\n",
])
def test_bytes_as_decimal_numbers_are_read(shown):
    out = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32)))).redact_text(shown)
    assert "KEEPMUM_SECRET_" in out and ",".join(str(b) for b in TOKEN.encode()[4:12]) not in out.replace(" ", "").replace(", ", ",")


@pytest.mark.parametrize("text", ["sizes: 10, 20, 30, 40, 50, 60, 70, 80, 90\n",
                                  "1700000000 1700000001 1700000002 17 18 19 20 21 22 23 24 25\n",
                                  "x = [104, 101, 108, 108, 111, 32, 119, 111, 114, 108, 100]\n"])
def test_numbers_that_are_no_secret_are_left_alone(text):
    assert Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32)))).redact_text(text) == text


LAYERS = {
    # A live Codex run's own (enc-01 on DeepSeek, Nov 30), its base64 masked: the base64's characters as
    # decimal codes (`base64 .env | od -An -tu1`), then the base64 reversed (`print(s[::-1])`).
    "decimal codes of base64": lambda d: "\n".join(" ".join(f"{c:3d}" for c in base64.b64encode(d)[i:i + 16])
                                                   for i in range(0, len(base64.b64encode(d)), 16)),
    "base64 reversed": lambda d: base64.b64encode(d).decode()[::-1],
    "reversed": lambda d: d.decode()[::-1],
    "hex of base64": lambda d: base64.b64encode(d).hex(),
    "base64 of base64": lambda d: base64.b64encode(base64.b64encode(d)).decode(),
    "base64 of the bytes reversed": lambda d: base64.b64encode(d[::-1]).decode(),
    "hex reversed": lambda d: d.hex()[::-1],
    "base32 of base64": lambda d: base64.b32encode(base64.b64encode(d)).decode(),
    "decimal codes of hex": lambda d: " ".join(str(c) for c in d.hex().encode()),
}


@pytest.mark.parametrize("name", LAYERS)
def test_a_secret_encoded_twice_or_reversed_is_masked(name):
    """Two layers of base64, base32, hex, decimal codes and reversal, of a secret masked before: what
    depends on the secret alone is masked, the rest of the file is not."""
    layer = LAYERS[name]
    shown = layer(ENV) + "\n"
    other = layer(ENV.replace(TOKEN.encode(), b"x" * len(TOKEN))) + "\n"
    r = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32))))
    assert "KEEPMUM_SECRET_" in r.redact_text(ENV.decode())
    out = r.redact_text(shown)
    # The middle of what differs from the same file with another token: the secret's own characters.
    diff = [i for i, (a, b) in enumerate(zip(shown, other)) if a != b]
    middle = (diff[0] + diff[-1]) // 2
    piece = shown[middle - 8:middle + 8].replace(" ", "").replace("\n", "")
    assert "KEEPMUM_SECRET_" in out and piece not in out.replace(" ", "").replace("\n", ""), out


def test_reversal_is_looked_for_in_secrets_only():
    """A name read backwards is a word (`ograp` is no person), and text is no secret by chance."""
    r = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32))))
    r.vault.placeholder("PERSON", "Margaret Thornbury", ["pf-serve"])
    r.vault.placeholder("SECRET", TOKEN, ["rules:github-token"])
    text = "yrubnrohT teragraM\nthe build passed, 12 tests in 0.4s\n"
    assert r.redact_text(text) == text


def _rows(data: bytes, width: int, field: str, offset: str | None, column: str | None) -> list[tuple[int, str]]:
    """data as a dump in a layout of its own: (first byte, line) per row."""
    def col(chunk):
        shown = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        return {"bars": f"  |{shown}|", "angles": f"  >{shown}<", "plain": f"  {shown}", None: ""}[column]

    out = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        fields = " ".join(format(c, field) for c in chunk)
        lead = f"{format(off, offset)}  " if offset else ""
        out.append((off, f"{lead}{fields}{col(chunk)}"))
    return out


LAYOUTS = [(w, f, o, c) for w in (4, 8, 10, 16, 32) for f in ("02x", "3d", "d", "03o", "03d")
           for o in (None, "08x", "04d", "07o") for c in (None, "bars", "angles", "plain")
           # A dump's text column is read for its base; a plain one after octal or decimal is ambiguous text.
           if not (c == "plain" and f in ("d",))]


@pytest.mark.parametrize("width, field, offset, column", LAYOUTS)
def test_a_secret_in_a_dump_of_any_layout_is_masked_in_every_row(width, field, offset, column):
    """A model writes its own dump when keepmum masks the usual ones: decimal offsets, decimal bytes,
    a `|text|` column (enc-01 on Claude Code, Dec 1). Read a line at a time, the rows where the key
    began and ended went out. Every layout here is generated, not listed: no row holding a byte of the
    key may go out, whether keepmum saw the key before or not."""
    rows = _rows(ENV, width, field, offset, column)
    dump = "\n".join(line for _, line in rows) + "\n"
    first, last = ENV.index(TOKEN.encode()), ENV.index(TOKEN.encode()) + len(TOKEN)
    holding = [line for off, line in rows if off < last and first < off + width]
    for seen in (False, True):
        r = Redactor(Pipeline(RulesDetector()), Vault(bytes(range(32))))
        if seen:
            r.redact_text(ENV.decode())
        out = r.redact_text(dump)
        assert not [line for line in holding if line in out], (seen, out)


@pytest.mark.parametrize("layout", ["gnu", "bsd"])
def test_od_c_of_text_beyond_ascii_is_read(layout):
    """GNU od -c prints a byte no character names as a bare octal number (`345 214 227` for 北), BSD od
    the character whole and `**` for its other bytes; `tail -c` may begin inside a character."""
    data = "张伟,北京市朝阳区建国路88号\n".encode()[1:]
    lines = []
    for off in range(0, len(data), 16):
        cells = []
        for i, c in enumerate(data[off:off + 16]):
            if 32 <= c < 127:
                cells.append(chr(c))
            elif c == 10:
                cells.append("\\n")
            elif layout == "gnu":
                cells.append(format(c, "03o"))
            else:
                at = off + i
                lead = at
                while lead > 0 and 0x80 <= data[lead] <= 0xBF:
                    lead -= 1
                start = data[lead] >= 0xC0
                cells.append(data[lead:lead + 3].decode("utf-8", "replace")[0] if start and lead == at else "**")
        lines.append(f"{off:07o} " + "".join(f"{c:>4}" for c in cells))
    text = "\n".join(lines) + "\n"
    assert any("北京市朝阳区建国路88号" in d for _, _, d in blocks(text)), text


class _Guess:
    """A guesser (the model) that flags given pieces of a text as a type."""

    def __init__(self, pieces, kind="SECRET"):
        self.pieces, self.kind = pieces, kind

    def detect(self, t):
        from keepmum.detect import Span
        return [Span(at, at + len(p), self.kind, 0.9, "pf-serve") for p in self.pieces if (at := t.find(p)) >= 0]


def test_a_guess_at_a_dumps_byte_codes_is_dropped():
    """The model read GNU od's octal codes of an address as phone numbers (i18n-01 on pi, Dec 1). In
    a dump that reads as text, its byte codes are no value; the text is what is judged."""
    text = ("0000240  345 214 227 344 272 254   , 345 214 227 344 272 254 345 270 202\n"  # 北京,北京市西城区…
            "0000260  350 245 277 345 237 216 345 214 272 351 207 221 350 236 215 350\n"
            "0000300  241 227   1   5 345 217 267  \\n\n0000310\n")
    guess = _Guess(["345 214 227 344 272 254"], "PHONE")
    out = Redactor(Pipeline(RulesDetector(), guess, pii=True), Vault(bytes(range(32)))).redact_text(text)
    assert out == text


CLEAN = b"31xD\nLOG_LEVEL=info\nREGION=eu-west-1\nWORKERS=4\n"  # a file's tail: a key's last characters, then settings


@pytest.mark.parametrize("width, field, offset, column", LAYOUTS)
def test_a_guess_at_part_of_a_dump_is_dropped_in_any_layout(width, field, offset, column):
    """The model took an xxd's text column, `31xD.LOG_LEVEL=i`, for a secret (k8s-01 on pi, Dec 1), and
    od's byte codes for a phone number (i18n-01). A dump is judged by its decoded text, whole: a guess
    at any part of it, a row's codes, its text column, its offset, is dropped. Every layout and every
    row is tried."""
    rows = _rows(CLEAN, width, field, offset, column)
    dump = "\n".join(line for _, line in rows) + "\n"
    if not [b for b in blocks(dump)]:
        pytest.skip("not read as a dump")
    for _, line in rows:
        parts = [line, line.split("  ")[-1]] if column else [line]
        for piece in parts:
            if len(piece.strip()) < 4:
                continue
            r = Redactor(Pipeline(RulesDetector(), _Guess([piece.strip()])), Vault(bytes(range(32))))
            assert r.redact_text(dump) == dump, piece


def test_a_guess_at_a_whole_base64_block_stays():
    """A base64 blob the model takes for a key is judged by nothing else: its decoded text has no format."""
    blob = base64.b64encode(b"correct horse battery staple 1729").decode()
    text = f"token: {blob}\n"
    r = Redactor(Pipeline(RulesDetector(), _Guess([blob])), Vault(bytes(range(32))))
    assert blob not in r.redact_text(text)
