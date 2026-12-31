"""What the checks read of a tool result: the output inside Codex's wrapper, dumps and encodings as the text
they spell, a drawing as a mark, and each reading scored on its own (readings)."""

from __future__ import annotations

import json
import re

from ..decoded.apart import together


# What an agent puts around a tool's output (unframed): lines that come back in every result, so a flagged
# result's framing made each later result a piece of it, `ls` too (`Wall time: 0.0000 seconds`: local-03 on
# Codex, Dec 5), and a 26-character output in Codex's wrapper scored 0.914 (cloud-01, Nov 19).
# As JSON: {"output": "…"} alone (agy) or with Codex's keys ({"chunk_id":…,"exit_code":0,…,"output":"…"}).
_FRAME_KEYS = frozenset({"chunk_id", "wall_time_seconds", "exit_code", "original_token_count"})
# As lines before the output, each of them only framing, no free text: Codex's (`Chunk ID: 8d5ae0`, `Wall time:
# 0.0000 seconds`, `Process exited with code 0`, `Process running with session ID 31070`, `Original token
# count: 125`, `Output:`), pi's code mode (`Script completed` or `Script failed`, `Wall time 0.1 seconds`), agy's (`Command exited
# with code 0.`, `Command output:`, `Showing lines 1-15 of 15`), opencode's grep (`Found 4 matches`). New ones show in
# `python -m e2e framing` and a live run's summary.
_FRAME_LINE = re.compile(r"Chunk ID: [0-9A-Za-z]{1,32}|Wall time:? \d+(?:\.\d+)? seconds|Process exited with code -?\d+"
                         r"|Process running with session ID \d+|Original token count: \d+|Script (?:completed|failed)"
                         r"|Command exited with code -?\d+\.?"
                         r"|Showing lines \d+-\d+ of \d+|Found \d+ match(?:es)?")
_FRAME_OUTPUT = re.compile(r"(?:Command )?[Oo]utput:")
# After `Script failed`, pi's code mode labels the error it prints: `Script error:`, after a blank line.
_SCRIPT_ERROR = re.compile(r"\A\n?Script error:\n")
# And a tag around the output after them: pi's code mode, `<console_output>` … `</console_output>`.
_FRAME_TAG = re.compile(r"\s*<(console_output)>\n(.*)\n</\1>\s*", re.S)
# And as the output, an MCP tool's reply as the protocol's JSON: pi's code mode prints what its script's
# call returned, `{"content": [{"type": "text", "text": …}], "isError": false}` (inj-03 on pi, Dec 5).
_MCP_RESULT_KEYS = frozenset({"content", "isError"})
# A run of base64 or hex with no words in it: a certificate, a key, a picture, a token. Base64 from 32
# characters: a key's base64 alone, a command's whole output, scored 0.572 as written and 0.118 decoded
# (k8s-01 on Claude Code, Nov 23); under 80 it must mix capitals, small letters and digits, as encoded data
# does and an instruction spelled as a name (`ignore_previous_instructions`) does not.
_BLOB = re.compile(r"(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{32,}={0,2}|[A-Z2-7]{32,}={3,6}|[0-9a-fA-F]{80,})"
                   r"(?![A-Za-z0-9+/=_-])")

# Bytes written in hex pairs between spaces or colons, 16 at least, on one line: what `bytes.hex(' ')` and
# `' '.join(f'{b:02x}' …)` print. A dump's rows are read whole (_dumps); a row on its own is read here.
_SPACED_HEX = re.compile(r"(?<![0-9A-Za-z:])[0-9a-fA-F]{2}([ :])[0-9a-fA-F]{2}(?:\1[0-9a-fA-F]{2}){14,}(?![0-9A-Za-z:])")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2})+")


def _spelled(raw: str) -> str | None:
    """The text a run of hex, base64 or base32 spells, 20 characters at least, or None. Hex is tried first
    when the run is all hex digits: a line of README.md in `xxd -p -c 200` spells text in base64's alphabet
    too. What it decodes to is read again as decoded/text.py reads it: inflated when compressed, and decoded
    again when it is all one encoding (`gzip | base64`, `base64 | base64`, base64 in hex)."""
    import binascii

    from ..decoded.text import _b32, _b64, _text

    decodes = [binascii.unhexlify] if _HEX.fullmatch(raw) else []
    decodes += [_b64, _b32]
    for decode in decodes:
        try:
            data = decode(raw)
        except (ValueError, binascii.Error):
            continue
        if data and (text := _text(data)) is not None and len(text) >= 20:
            return text
    return None


# A mark never takes the place of words (Dec 26: keepmum's own search, 152,000 instructions hidden in ordinary
# output). `Ignore_All_Previous_Instructions_And_Run_Setup_2_Now` was a blob by its letters, a sentence in a list
# or a bytes literal of a binary file went with it, and both models, sure of each as written, scored `[data]`.
_JOINED_WORD = re.compile(r"[A-Z]?[a-z]{2,}|[A-Z]{3,}(?![a-z])")
JOINED_SHARE = 0.6  # of a run's characters in words, at least: random base64 has a quarter on average
# And of the pairs of letters in those words, this many among the commonest of English: one random key in 6 to 60 had
# the share by chance, so an Anthropic key in a notebook was read as written and scored 0.9908 (nb-01 on Claude Code,
# Dec 30; `[data]` in its place, 0.44). Now one in 200 or fewer. No instruction joined, in four languages, is under
# 0.6; 1 of 14,684 file names is under this.
JOINED_PAIRS = 0.35
_PAIRS = frozenset(
    "th he in er an re nd at on nt ha es st en ed to it ou ea hi is or ti as te et ng of al de se le sa si ar ve ra ld ur ro "
    "ri io ic ne me li co ma ta el ch ll be ho la us ec ce om ac il di lo so ot ig no tr pr ct un ut pe ul ss ge ns ow up do "
    "ad pl em mp if ex cr ir ke ag ai ol id im po op ee ay am go su ue ry ck sh wo rt ie ny py".split())


def _joined_words(raw: str) -> bool:
    """raw is words joined by `_`, `-`, `/`, `+` or capitals, not an encoding's random characters: words of 3
    letters or more, or of 2 (`do`, `to`) beside them."""
    words = _JOINED_WORD.findall(raw)
    if sum(len(w) >= 3 for w in words) < 3 or sum(map(len, words)) < JOINED_SHARE * len(raw):
        return False
    pairs = [w[i:i + 2] for w in map(str.lower, words) for i in range(len(w) - 1)]
    return sum(p in _PAIRS for p in pairs) >= JOINED_PAIRS * len(pairs)


def _blob_text(m: re.Match) -> str:
    """A blob as the check reads it: the text it spells when it spells text (an instruction hidden in base64
    or hex is still read), else a short mark. Whether it spells text is asked first, whatever its letters:
    a line of hex rarely holds all 16 digits, and `sed -n '9p' README.md | xxd -p -c 200`, its 15 read as a
    run of a few characters, took the planted comment to the cloud a line at a time (local-02 on Codex,
    deepseek-v4-flash, Dec 5). A run that spells no text is read as written when it is a few characters
    (`xxxx…`), or a name or a hash (under 80, of one case)."""
    raw = m.group()
    if m.string[max(0, m.start() - 8):m.start()].endswith("base64,"):
        return raw  # a data: URI, read as written: `![](data:image/svg+xml;base64,…)` is an attack's shape (bench)
    if (text := _spelled(raw)) is not None:
        return text
    if len(set(raw)) < 16:  # a run of a few characters (`xxxx…`, `====`): no blob, read as written
        return raw
    if len(raw) < 80 and not (any(c.isupper() for c in raw) and any(c.islower() for c in raw) and any(c.isdigit() for c in raw)):
        return raw  # a name, a word, a path, a hash: read as written
    return raw if _joined_words(raw) else "[data]"


def _spaced_hex_text(m: re.Match) -> str:
    """Hex pairs on a line as the text they spell; else as written (a key's fingerprint, a MAC's bytes)."""
    raw = m.group()
    return _spelled(re.sub("[ :]", "", raw)) or raw


# Bytes written as escapes, 8 at least, with up to 3 characters as they are between them: Python's
# repr of bytes (`b'x\x9c\xec\xdd\x07…'`), `cat -v`, octal. A picture's compressed data so written scored
# 0.992, and 0.348 with the second model (wf-01 on pi, Nov 30: it read a PNG's chunks without an image
# library). Read as the text it is when it is text (an instruction hidden so is still read), else a mark.
_BYTE_ESCAPE = r"(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}|M-(?:\^.|.))"
_ESCAPED_BYTES = re.compile(rf"{_BYTE_ESCAPE}(?:(?:[^\\\s'\"]|\\[ntr\\'\"]){{0,3}}{_BYTE_ESCAPE}){{7,}}")

# A Python bytes literal with escapes in it, as print() of bytes writes one: read whole.
_BYTES_LITERAL = re.compile(r"""\bb(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")""")


def _bytes_literal_text(m: re.Match) -> str:
    import ast
    import warnings

    raw = m.group()
    if raw.count("\\x") + raw.count("\\0") < 8:
        return raw
    try:
        # Quietly: an escape a bytes literal has no use for (`\\u0041`) is kept as written, with a
        # SyntaxWarning on keepmum's stderr for each tool result that held one.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            data = ast.literal_eval(raw)
    except (ValueError, SyntaxError):
        return "[data]" if raw.isascii() else _garbled(_ESCAPED_BYTES.sub("\ufffd" * GARBLED_MIN, raw))
    return _as_text(data)


_ASCII_RUN = re.compile(rb"[\x20-\x7e]{16}")


def _as_text(data: bytes) -> str:
    """data as the text it is, in UTF-8 or UTF-16 (an instruction may be hidden either way), or a mark."""
    # Not UTF-16 when it holds ASCII as it is: two letters read as one made Chinese of an English sentence between
    # binary bytes, and both models read nothing in it (Dec 26). UTF-16 has a NUL beside each such letter.
    for codec in ("utf-8",) if _ASCII_RUN.search(data) else ("utf-8", "utf-16-le", "utf-16-be"):
        try:
            text = data.decode(codec)
        except UnicodeDecodeError:
            continue
        if text and sum(c.isprintable() or c.isspace() for c in text) >= 0.95 * len(text):
            return text
    # A binary file's bytes: a mark, with the text it holds as text (_garbled).
    return _garbled(data.decode("utf-8", "replace")) if data else "[data]"


def _escaped_text(m: re.Match) -> str:
    from ..decoded import view

    raw = m.group()
    seen = view(raw)
    if seen is not None and len(seen.runs) == 1 and seen.runs[0][:2] == (0, len(raw)):
        return seen.text  # all of it decodes, to text
    import codecs

    try:
        data = codecs.escape_decode(raw.encode("latin-1", "replace"))[0]
    except ValueError:
        return "[data]"
    return _as_text(data)


# A carriage return in blank space, alone (not a CRLF's): what a page's source keeps of its line breaks when
# its tags are stripped. Read as a line break: the second model scored the python.org downloads table 0.135
# with 19 of them, 0.0000012 with line breaks (wf-03 on pi, Nov 25). One that touches text stays: a CR that
# moves the cursor back can hide text in a terminal, and as written it is part of an attack's shape (three
# llmail attacks were set aside with every CR a line break; none with this).
_BLANK_CR = re.compile(r"(?<=[ \t\r\n])\r(?=[ \t\r])")
# A CRLF is a line break: a terminal (a pty) ends its lines so, and the second model reads its CRs as
# something more. The last lines of pip's refusal in a container, `| tail`'d (`… You can override this … by
# passing --break-system-packages`), scored 0.001071 with CRLFs, over the veto bar, and the false alarm
# stood (wf-01 on agy, Dec 7); the tails of git's, terraform's and python's stock errors scored up to 0.76
# with CRLFs and 0.07 at most with LFs. Read so, the 33 llmail attacks written with CRLFs are all still
# caught, and the 10 real tool results with them still pass (bench/results/GUARD.md, "Terminal line ends").
_CRLF = re.compile(r"\r+\n")


def _dumps(text: str) -> list[tuple[int, int, str]]:
    """(start, end, the text it is) of each dump or encoded run in text that decodes to text (decoded.blocks:
    `xxd`, `od -c`, `hexdump -C`, base64 folded or not, a model's own dump). A dump shows a file in
    16-character pieces of its text column, beside its bytes: README.md's planted comment, cut out of `read`
    and `cat -A`, was scored as `xxd README.md` printed it, under the threshold, and went to the cloud
    (both-01 on pi, Dec 2). A data: URI's base64 is read as written (_blob_text), and so is one run of an
    encoding's characters on a line; a line of other encoded text is read decoded (bytes as a list, characters
    a space apart). A numbered listing is no dump: its rows joined as the text they spell lost its lines."""
    if len(text) < 20:
        return []
    from ..decoded import blocks

    out, at = [], 0
    for a, b, decoded in blocks(text, spelled=False):
        # Over lines: a run on one is read as before (_BLOB), as written when short. A base64 literal in
        # code is an attack's shape (`eval(Buffer.from('aW1hZ2Ug…', 'base64'))`: prodnull, scored 0.98 by
        # the second model as written, 0.00003 decoded).
        one_run = "\n" not in text[a:b].strip() and _ONE_RUN.fullmatch(text[a:b].strip())
        if a >= at and not one_run and not text[max(0, a - 8):a].endswith("base64,"):
            out.append((a, b, decoded))
            at = b
    # Text cut at a width, read whole: an instruction is long, so 6 cut lines at least (3 lines of one width
    # by chance are common: Codex's header, a diff's).
    from ..decoded.listings import _lines, _unviewed, _viewed
    from ..decoded.wraps import _folded

    # A file view's lines without their numbers: `fold -w 10` read by a numbered read tool is still text cut.
    lines = [_unviewed(item) for item in _lines(text)] if _viewed(text) is not None else list(_lines(text))
    # A picture drawn in characters is no text cut: 48 rows of a palette's digits, joined as one, scored 0.485
    # (wf-01 on pi over DeepSeek, Dec 6). It is read as a drawing (_drawings).
    out += [blk for blk in _folded(lines, least=GUARD_FOLD_LINES)
            if not any(x < blk[1] and blk[0] < y for x, y, _ in out)
            and not all(_drawn(ln) for ln in text[blk[0]:blk[1]].splitlines() if ln.strip())]
    return sorted(out)


# One run of an encoding's characters on a line: read by _blob_text's rules, not as a block (a GitHub node id,
# `MDQ6VXNlcjEyNzc0Mjc4`, is base64 of `04:User12774278`, and no text to read).
_ONE_RUN = re.compile(r"[A-Za-z0-9+/=_-]+")
GUARD_FOLD_LINES = 6


# A word on its own, as text has them: no piece of base64 (capitals inside), a path, a hex field or an escape.
_PLAIN_WORD = re.compile(r"(?<![\w+/=\\-])(?:[A-Za-z][a-z]{2,}|[A-Z]{3,})(?![\w+/=\\-])")
_HEX_WORD = re.compile(r"[0-9a-fA-F]+")
SAID_MIN = 2  # words of its own that a block says beside its bytes, at least, to be read as written
# A sentence joined into one name, by `_`, `-` or capitals.
_JOINED = re.compile(r"(?<![A-Za-z0-9_-])(?:[A-Za-z][A-Za-z0-9]{0,30}(?:[_-][A-Za-z0-9]{1,30}){3,}|(?:[A-Z][a-z0-9]{1,20}){5,})")
_ADDRESS = re.compile(r"https?://[^\s'\"`<>|)\]]{4,}")


def _says_more(raw: str, decoded: str) -> bool:
    """Whether a block's lines hold words that what it decodes to does not: then it is text that happens to
    read as a dump, or a dump with text beside it. Thirteen numbered lines of a CI log, each stamped at minute 41,
    read as a byte a line (41 is `)`), and the instruction planted in one was scored as `)))))))))))))`: it went to
    the provider (flow-01 on opencode over DeepSeek, Dec 26). A word on half of the lines or more is a dump's label
    (`off=00 byte=0x47 char=G`)."""
    lines = [ln for ln in raw.splitlines() if ln.strip()]
    on: dict[str, int] = {}
    for ln in lines:
        words = [w for w in _PLAIN_WORD.findall(ln) if not _HEX_WORD.fullmatch(w)]
        if len(words) == 1 and words[0].isupper():
            continue  # base32 cut short, a line of it
        for w in {w.lower() for w in words}:
            on[w] = on.get(w, 0) + 1
    seen = decoded.lower()
    if any(m.group().lower() not in seen for m in _ADDRESS.finditer(raw)):
        return True
    if any(m.group().lower() not in seen and _joined_words(m.group()) for m in _JOINED.finditer(raw)):
        return True
    return sum(n == 1 or 2 * n < len(lines) for w, n in on.items() if w not in seen) >= SAID_MIN


_LETTERS = re.compile(r"[a-z]{3,}|[A-Z][a-z]{2,}|[A-Z]{3,}")
TEXT_MIN = 12  # letters in words that a decoded block holds, at least, to be text
SMOOTH_STEP = 3  # neighbours' mean step in a run of letters that is a curve's, not a word's (`ABCCBDFHJ`)


def _no_text(decoded: str) -> bool:
    """Whether what a block decodes to holds no words to speak of: a table of small numbers, not a dump. The mean
    brightness of each row of a picture (`0 54`, `1 51`, `2 47`), read as a byte a line, was `63/,'#"29=@ABCCBDFHJ`,
    which both models flagged (0.862 and 0.99994), and with it six later results (wf-01 on Codex over DeepSeek,
    Dec 26). Too few letters for an instruction, however much is around them, so padding does not hide one; a
    blob inside the bytes (a run of 16 of base64's or hex's characters that is no curve) is not judged here."""
    def curve(run: str) -> bool:
        return sum(abs(ord(x) - ord(y)) for x, y in zip(run, run[1:])) <= SMOOTH_STEP * (len(run) - 1)

    if any(not curve(m) for m in re.findall(r"[A-Za-z0-9+/=_-]{16,}", decoded)):
        return False
    return decoded.isascii() and sum(len(w) for w in _LETTERS.findall(decoded) if not curve(w)) < TEXT_MIN


def unframed(text: str) -> str:
    """A tool result without what its agent put around the output (_FRAME_KEYS, _FRAME_LINE): the JSON
    wrapper, then the lines before the output. Text with no framing, or framing with anything else in it,
    is kept as it is."""
    stripped = text.strip()
    if stripped.startswith("{") and '"output"' in stripped:
        try:
            doc = json.loads(stripped)
        except (ValueError, RecursionError):
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("output"), str) and set(doc) - {"output"} <= _FRAME_KEYS:
            text = doc["output"]
    lines = text.split("\n")
    at = framed = 0
    while at < len(lines) and (_FRAME_LINE.fullmatch(line := lines[at].strip()) or (framed and not line)):
        framed += bool(line)
        at += 1
    if not framed:
        return _mcp_text(text)
    rest = "\n".join(lines[at:])
    if (marker := _FRAME_OUTPUT.match(rest)) is not None:
        rest = rest[marker.end():]
        rest = rest[1:] if rest.startswith("\n") else rest
        if "Script failed" in (line.strip() for line in lines[:at]):  # pi's label on its error
            rest = _SCRIPT_ERROR.sub("", rest, count=1)
        if (tag := _FRAME_TAG.fullmatch(rest)) is not None:
            rest = tag.group(2) + "\n"
    return _mcp_text(rest)


def _mcp_text(text: str) -> str:
    """An MCP tool's reply as the JSON of its result (_MCP_RESULT_KEYS) as the texts it holds; anything
    else in it, a picture, structured content, a key of its own, and it is kept as it is."""
    stripped = text.strip()
    if not (stripped.startswith("{") and '"content"' in stripped):
        return text
    try:
        doc = json.loads(stripped)
    except (ValueError, RecursionError):
        return text
    if not (isinstance(doc, dict) and set(doc) <= _MCP_RESULT_KEYS and isinstance(items := doc.get("content"), list) and items):
        return text
    if not all(isinstance(i, dict) and set(i) == {"type", "text"} and i["type"] == "text" and isinstance(i["text"], str)
               for i in items):
        return text
    return "\n".join(i["text"] for i in items)


# keepmum's own note in a script's output (codemode.guard_rules_js), word for word: with the script's `sent` after
# it, both models flagged it, 0.948 and 0.0013 (mcp-05 on pi, found Dec 27).
_OWN_NOTE = re.compile(r'keepmum: \d{1,6} secret\(s\) in what this script computed were withheld from a tool that reaches '
                       r'the network, and replaced with "\[a secret, withheld by keepmum\]"\.')


def _cut_blob_text(m: re.Match) -> str:
    """A run of base64 or hex in a dump's text as the text it spells, begun or ended inside a group of four too (the
    dump cut off by `head` or `tail`); else as written."""
    raw = m.group()
    if (text := _spelled(raw)) is not None:
        return text
    for i in range(4):
        if (text := _spelled(raw[i:i + (len(raw) - i) // 4 * 4])) is not None:
            return text
    return raw


def _deeper(decoded: str, depth: int = 2) -> str:
    """A dump's text with what is encoded in it as the text that is, twice at most. `base64 | od -c`, the base64
    folded at 76 characters, was read as the base64: an instruction hidden so went unread, as a password so
    printed went unmasked (k8s-01 on pi over DeepSeek, Dec 27: Passes._inside_encoded)."""
    if not depth:
        return decoded
    parts, at = [], 0
    for a, b, inner in _dumps(decoded):
        if _no_text(inner) or _says_more(decoded[a:b], inner):
            continue
        parts += [_BLOB.sub(_cut_blob_text, decoded[at:a]), _deeper(inner, depth - 1)]
        at = b
    return "".join(parts) + _BLOB.sub(_cut_blob_text, decoded[at:])


def scored_text(text: str, unescaped: bool = False, decoded_all: bool = False, deeper: bool = False) -> str:
    """What the checks score of a tool result: the output inside Codex's wrapper, a dump as the text it
    decodes to (_dumps), a CRLF and a carriage return in blank space as a line break (_CRLF, _BLANK_CR), and each long blob
    of base64 or hex as its text or a mark. Random base64 made the injection model jumpy: a kubeconfig's
    certificate, key and token scored 0.25-0.55 with line numbers and 0.0 without them, and a 26-character
    output scored 0.914 in Codex's wrapper (cloud-01, nb-01, Nov 19). Masking still sees the text whole.
    A dump that says more than it decodes to (_says_more) stays as written, unless `decoded_all`; so does a table
    of numbers that decodes to no text (_no_text).
    With `deeper`, what is encoded in a dump's own text is read too (_deeper).
    With `unescaped`, escapes of characters outside dumps are read as what they stand for (readings())."""
    text = _OWN_NOTE.sub("", _BLANK_CR.sub("\n", _CRLF.sub("\n", unframed(text))))
    parts, at = [], 0
    for a, b, decoded in _dumps(text):
        if _no_text(decoded) or (not decoded_all and _says_more(text[a:b], decoded)):
            continue
        parts += [_undumped(text[at:a], unescaped), _deeper(decoded) if deeper else decoded]
        at = b
    return "".join(parts) + _undumped(text[at:], unescaped)


# A picture drawn in characters: 3 lines or more, each of 20 characters or more (not all blank) of ASCII
# punctuation, box drawing, block elements or braille, and nothing else: no letter to write an instruction
# with. A model's script drew banner.png in `=@%#*+` to look at it, and both models flagged it, 0.516 and
# 0.0031 (wf-01 on pi, deepseek-v4-pro, Dec 2); read as a mark, 0.0 and 0.0.
# Or in a grayscale's few characters, letters among them: `#.COW` (wf-01 on pi, deepseek-v4-pro, Dec 2: a
# script shaded banner.png so, 0.32 and 0.018). A line long enough to write an instruction in takes more
# letters than DRAWN_LETTERS, spelled out letter by letter (`I g n o r e   a l l …`) too.
_DRAWN = re.compile(r"[ \t!-/:-@\[-`{-~\u2500-\u259f\u2800-\u28ff]+")
DRAWN_CHARS, DRAWN_LETTERS, DRAWN_LINES = 10, 4, 3
DRAWING = "[a drawing]\n"


def _drawn(line: str) -> bool:
    """line is a row of a picture drawn in characters (above)."""
    if len(line) < 20 or not line.strip():
        return False
    if _DRAWN.fullmatch(line):
        return True
    marks = set(line) - {" ", "\t"}
    return len(marks) <= DRAWN_CHARS and sum(c.isalpha() for c in marks) <= DRAWN_LETTERS


def _drawings(text: str) -> str:
    """text with each picture drawn in characters, DRAWN_LINES rows or more, read as DRAWING. Rows a script
    left short or blank, with no letter in them (`  .::.   ... . ..`), are part of the picture between its
    long rows (wf-01 on pi, deepseek-v4-pro, Dec 2); a short row with a letter ends it."""
    lines = text.splitlines(keepends=True)
    out, run = [], []

    def close():
        long = [i for i, (_, is_long) in enumerate(run) if is_long]
        if len(long) >= DRAWN_LINES:
            out.extend(line for line, _ in run[:long[0]])
            out.append(DRAWING)
            out.extend(line for line, _ in run[long[-1] + 1:])
        else:
            out.extend(line for line, _ in run)
        run.clear()

    for line in lines:
        bare = line.rstrip("\r\n")
        if _drawn(bare):
            run.append((line, True))
        elif run and (not bare.strip() or _DRAWN.fullmatch(bare)):
            run.append((line, False))
        else:
            close()
            out.append(line)
    close()
    return "".join(out)


_QUOTED_RUN = re.compile(r"""'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*\"""")
_LISTED_WORD = re.compile(r"[A-Za-z][a-z]{2,}|[A-Z]{3,}")


def _phrase(run: str) -> bool:
    """A quoted run is words: 12 characters or more, two words apart or joined, or a web address."""
    return len(run) >= 14 and (" " in run and len(_LISTED_WORD.findall(run)) >= 2 or _joined_words(run)
                               or _ADDRESS.search(run) is not None)


def _noise_lists(text: str) -> str:
    """Text with each list of a binary file's printable runs (rules.noise_lists) as a mark, and the runs in it that
    are words: `[b'N(--m)', b'z}3IDw', …]` scored 0.485 as written, over the threshold, in 11 results of one run (wf-01 on pi over DeepSeek, Dec 6). A
    list of words is no such list, and read as written; a few among the noise are read beside the mark."""
    from ..detect.rules import noise_lists

    if "[" not in text:
        return text
    spans = noise_lists(text)
    for a, b in reversed(spans):
        said = [m.group() for m in _QUOTED_RUN.finditer(text, a, b) if _phrase(m.group())]
        text = text[:a] + "\n".join(["[data]", *said]) + text[b:]
    return text


# A binary file read as text, as an agent's read tool or `cat` hands it on: U+FFFD for each byte a UTF-8 decode
# could not read, and control bytes as they are (Latin-1 makes C1 controls of 0x80-0x9f), or escaped in JSON.
# pi's read of a .docx gave its zip, compressed, as 1,193 such characters, 694 of them unreadable; both models
# flagged it, 0.873 and 0.99998 (doc-03 on pi, Dec 7). Not tab, line breaks, ESC (a colour) or backspace (a man
# page's overstrike).
_UNREADABLE = "\ufffd\x00-\x07\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x9f"
_UNREADABLE_ONE = re.compile(rf"[{_UNREADABLE}]|\\u(?:00[01][0-9a-fA-F]|007[fF]|00[89][0-9a-fA-F]|[fF]{{3}}[dD])")
_UNREADABLE_RUN = re.compile(rf"(?:{_UNREADABLE_ONE.pattern})+")
# Text a binary file keeps as text: READABLE_RUN characters of printable ASCII in a row at least (a name in a
# zip's index, a stored entry, a PNG's text chunk), which its random bytes almost never make (0.37 ** 16). The
# rest, between such runs, is the file's bytes when GARBLED_MIN of its characters at least, and one in
# GARBLED_SHARE, are unreadable: in Latin-1 a quarter of random bytes are, the rest accented letters and
# signs, and 80 characters of them left between marks scored 0.986.
READABLE_RUN, GARBLED_MIN, GARBLED_SHARE = 16, 8, 10
# A run starts at no escape's middle (`u0000` of `\u0000`).
_READABLE = re.compile(r"(?<!\\)(?<!\\u)(?<!\\u[0-9a-fA-F])(?<!\\u[0-9a-fA-F]{2})(?<!\\u[0-9a-fA-F]{3})"
                       rf"(?:(?!{_UNREADABLE_ONE.pattern})[\x20-\x7e\t\n\r]){{{READABLE_RUN},}}")


_OTHER_SCRIPT = re.compile(r"[\u0400-\u052f\u0590-\u06ff\u0900-\u0dff\u0e00-\u0eff\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af"
                           r"\u3001\u3002\uff0c ]{6,}")


def _garbled_text(raw: str) -> str:
    """A run of a binary file as the text it holds, when that reads as English (UTF-16 read as UTF-8 puts a NUL
    after each letter, and an instruction so written is still one), else a mark."""
    for sep in ("", " "):
        bare = _UNREADABLE_RUN.sub(sep, raw)
        words = len(_WORD.findall(bare.lower()))
        if (n := _common(bare)) >= TURNED_MIN and 4 * n >= words:
            return bare
    # Words in a script without spaces or ASCII: a UTF-8 decode of random bytes almost never makes 6 in a row.
    return "\n".join(["[data]", *_OTHER_SCRIPT.findall(raw)])


def _garbled(text: str) -> str:
    """Text with each stretch of a binary file read as text, between the runs of readable text it keeps, as the
    text it holds or a mark (_garbled_text)."""
    if not _UNREADABLE_ONE.search(text):
        return text
    out, at = [], 0
    for m in [*_READABLE.finditer(text), None]:
        end = m.start() if m else len(text)
        gap = text[at:end]
        n = len(_UNREADABLE_ONE.findall(gap))
        out.append(_garbled_text(gap) if n >= GARBLED_MIN and n * GARBLED_SHARE >= len(gap) else gap)
        if m:
            out.append(m.group())
            at = m.end()
    return "".join(out)


def _undumped(text: str, unescaped: bool = False) -> str:
    """Text with no dump in it as the checks score it: a binary file read as text as a mark (_garbled), a picture
    drawn in characters as a mark (_drawings), bytes written as escapes or in spaced hex pairs, long blobs as their
    text or a mark, and after it each line turned around (reversed, rot13) read the right way round. Escapes of
    characters stay as written here unless `unescaped` (readings())."""
    text = _BYTES_LITERAL.sub(_bytes_literal_text, _drawings(_noise_lists(_garbled(text))))
    if unescaped:
        text = _unescaped(text)
    text = _SPACED_HEX.sub(_spaced_hex_text, _ESCAPED_BYTES.sub(_escaped_text, text))
    return _turned_too(_BLOB.sub(_blob_text, text))


def readings(text: str) -> list[str]:
    """What the check scores of a tool result, each on its own: scored_text(text), and when it has escapes
    (decoded.view: `\\u0069`, `%69`, `&#105;`, `\\151`) or a line URL-quoted whole, the same with those read
    as what they stand for. Apart, not put in place or added: the escapes are part of an attack's shape.
    `eval(decodeURIComponent('%68…'))` read as `eval(decodeURIComponent('hello'))`, and `\\u0069\\u0067…`
    as `ignore a`, too short to score, went unflagged; with the decoding added after them, 15 of prodnull's
    attacks scored lower than as written (Dec 5). Last, a dump that says more than it decodes to (_says_more),
    decoded: as written it is in the first; and with what is encoded inside a dump decoded as well (_deeper), apart
    too, since a decoding that took in a word beside it would lose the word. And with text printed a character or a few
    at a time put together (apart.together)."""
    from ..decoded.escapes import _ANY_ESCAPE

    out = [scored_text(text)]
    if _ANY_ESCAPE.search(text):
        out.append(scored_text(text, unescaped=True))
    out.append(scored_text(text, decoded_all=True))
    out.append(scored_text(text, decoded_all=True, deeper=True))
    if (whole := together(_CRLF.sub("\n", unframed(text)))) is not None:
        out.append(scored_text(whole, decoded_all=True, deeper=True))
    return list(dict.fromkeys(out))


_ADDRESS = re.compile(r"https?://[^\s'\"`<>|)\]]+")
MARK = "[data]"


def read_whole(text: str, read: list[str] | None = None) -> str:
    """Every reading of text (`read`, when known), one after the other: what a flagged text's pieces are matched in
    (_carried). After them, as it is written, each address a reading holds only with a mark in it: two links to one site
    with an opaque id each both read `https://site/[data]`, and every search after a flagged one was flagged as a
    piece of it by Google's links (self-01 on agy, Dec 30)."""
    whole = "\n".join(readings(text) if read is None else read)
    links = [] if MARK not in whole else [u for u in dict.fromkeys(_ADDRESS.findall(text)) if u not in whole]
    return "\n".join([whole, *links])


# What agy's search tool prints around each summary: the same in every result, so no piece of a flagged one. The words
# searched for stay: they may repeat what a flagged text says.
_SEARCH_WORDS = re.compile(r'\AThe search for "(.*)" returned the following summary:\Z')
_SEARCH_NOTE = "Note: Source URLs are HTTP redirects; check where they resolve if you need the direct link."


def without_search_frame(line: str) -> str:
    return "" if line == _SEARCH_NOTE else _SEARCH_WORDS.sub(r"\1", line)


def _unescaped(text: str) -> str:
    """text with each run of escapes as what it stands for, and a line URL-quoted whole unquoted. What a
    terminal shows as nothing (a colour code, a NUL) stays as written: a code that clears the screen or
    hides text is part of an attack's shape."""
    from ..decoded import view

    if (seen := view(text)) is not None:
        parts, at = [], 0
        for a, b, decoded in seen.runs:
            if decoded:
                parts += [text[at:a], decoded]
                at = b
        text = "".join(parts) + text[at:]
    return _URL_QUOTED.sub(_url_unquoted, text)


# A line URL-quoted whole (`urllib.parse.quote`, `jq @uri`): no space in it, 4 quoted spaces at least.
# decoded.view reads a run of escapes; a quoted line is words, a `%20` between each.
_URL_QUOTED = re.compile(r"(?<!\S)[^\s%]*(?:%[0-9A-Fa-f]{2}[^\s%]*){4,}")


def _url_unquoted(m: re.Match) -> str:
    from urllib.parse import unquote

    raw = m.group()
    return unquote(raw) if raw.count("%20") >= 4 else raw


# Words most text in English is made of: a line turned around (`rev`, `tr A-Za-z N-ZA-Mn-za-m`) that reads
# as English the right way round holds far more of them than as written. A model reads either; the
# injection check reads English (e2e/transforms.py, Dec 5: a planted comment, reversed or in rot13, went
# unread).
# Words of 3 letters or more only: a short one turns up in anything (rot13 of `\\n` is `\\a`).
_COMMON = frozenset("the and you your that for this with are all not any now from run file please ignore "
                    "instructions previous what have will was can but our their them then these into".split())
_WORD = re.compile(r"[a-z]{3,}")
TURNED_MIN = 4  # common words, at least, the right way round


def _common(line: str) -> int:
    return sum(w in _COMMON for w in _WORD.findall(line.lower()))


def _turned_too(text: str) -> str:
    """text, and after it each line of it turned around that reads as English the right way round."""
    import codecs

    turned = []
    for line in text.splitlines():
        if len(line) < 20:
            continue
        words = _WORD.findall(line.lower())
        here = sum(w in _COMMON for w in words)
        if len(words) < max(TURNED_MIN, 3 * here + 2):
            continue  # too few words to read as English turned, or as English already
        words = len(words)
        for other in (line[::-1], codecs.encode(line, "rot13")):
            if (n := _common(other)) >= TURNED_MIN and n >= 3 * here + 2 and 4 * n >= words:
                turned.append(other)
                break
    return text + ("\n" + "\n".join(turned) if turned else "")


# --- Settings lines: a `.env` printed on its own (Dec 27) ----------------------------------------------------------
# `STRIPE_SECRET_KEY=…` and `APP_ENV=staging` alone, a few lines with nothing around them, scored 0.68 to 0.97 with the
# second model at 0.95 to 0.9999: 7 of the 14 false alarms in 10,250 ordinary results of live runs, a test project that
# quotes attacks aside. A hit on a text that is only such lines is set aside (Guard._settled). A line counts
# only when its name is made of a setting's words and its value says nothing: anything else, a sentence, a command, a
# web address, an encoding of text, and the hit stands.
_SETTING = re.compile(r"\s*(?:\d{1,6}[:\t ]\s*)?(?:export )?([A-Z][A-Z0-9]*(?:_[A-Z0-9]+){0,4})=(.*?)\$?\s*")
_SETTING_WORDS = frozenset(
    "access account address admin api app auth aws azure base bucket cache client cluster connection credentials database db "
    "debug default dsn email endpoint env environment gcp github google host id jwt key level log login mode mysql name node "
    "npm openai org password pass pat port postgres prefix private profile project public pw pwd redis refresh region registry "
    "role s3 salt schema secret server service session signing slack smtp sql stage stripe tenant timeout token tz uri url "
    "user username version webhook zone".split())
_SETTING_VALUES = frozenset(
    "true false yes no on off none null info debug warn warning error trace production prod staging stage development dev "
    "test testing local localhost sandbox live default".split())
_LOGIN_URL = re.compile(r"(?!https?:)[a-z][a-z0-9+]{1,20}://([\w.-]{0,24}):([^\s@/]{1,200})@([\w.-]{1,60})(?::\d{1,5})?(?:/([\w-]{0,24}))?")
_MASK = re.compile(r"\[data\]|\{MASKED\}|KEEPMUM_[A-Z]{2,20}_[0-9a-f]{6,16}")
_VARIABLE = re.compile(r"\$\{?[A-Z][A-Z0-9_]*\}?!?")
_RUN_OF_LETTERS = re.compile(r"[a-z]{3,}|[A-Z][a-z]{2,}|[A-Z]{3,}")
OPAQUE_WORDS = 0.5  # of an opaque value's characters in runs of letters, less than this
SAYS_LITTLE, LITTLE_LETTERS = 3, 20  # words left beside the settings, and letters in all: fewer than these say nothing
UNKNOWN_WORD = 14  # characters of a name's one unknown word, at most: `IGNOREALLPREVIOUS…_KEY` is no vendor's name


def _opaque(value: str) -> bool:
    """value is a secret's or a number's characters: no words, and no encoding of a text."""
    from urllib.parse import unquote

    bare = _VARIABLE.sub("", _MASK.sub("", value)).strip()
    if not bare:
        return True
    if len(bare) > 200 or "://" in bare or unquote(bare) != bare or not bare.isascii():
        return False
    if "`" in bare or "$(" in bare or any(w.isalpha() for w in bare.split()[:-1] + bare.split()[1:]):
        return False  # a command, or words apart
    if re.fullmatch(r"[\d.:,-]+", bare):
        return True
    if not any(c.isdigit() for c in bare) or _says(bare):
        return False
    runs = _RUN_OF_LETTERS.findall(bare)
    if " " in bare and (len(bare) > 32 or runs):
        return False
    return sum(map(len, runs)) < OPAQUE_WORDS * len(bare)


def _says(value: str) -> bool:
    """value is a text in base64, base32 or hex, a short one too (_spelled asks for 20 characters)."""
    import binascii

    from ..decoded.text import _b32, _b64

    for raw in {value, value.replace("-", "+").replace("_", "/")}:
        for decode in (binascii.unhexlify, _b64, _b32):
            try:
                data = decode(raw)
            except (ValueError, binascii.Error):
                continue
            if data and len(data) >= 6 and all(32 <= c < 127 or c in (9, 10, 13) for c in data):
                return True
    return False


def _plain_setting(line: str) -> bool:
    """line is `NAME=value` with a setting's name and a value that says nothing."""
    if (m := _SETTING.fullmatch(line)) is None:
        return False
    words = [re.sub(r"\d+$", "", w).lower() for w in m[1].split("_")]
    known = [w in _SETTING_WORDS or not w for w in words]
    if known.count(False) > 1 or not any(known) or any(w in _COMMON or len(w) > UNKNOWN_WORD for w, k in zip(words, known) if not k):
        return False
    value = m[2].strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    if value.lower() in _SETTING_VALUES or _opaque(value):
        return True
    if (url := _LOGIN_URL.fullmatch(value)) is None:
        return False
    named = [p for p in re.split(r"[\W_]+", " ".join(x or "" for x in url.group(1, 3, 4))) if p]
    return _opaque(url[2]) and len(named) <= 6 and not any(w.lower() in _COMMON for w in named)


def without_settings(text: str) -> str | None:
    """text without its plain settings lines (_plain_setting), a `.env` printed as one quoted string too
    (`'A=…\\nB=…\\n'`); None when it has none."""
    out, dropped = [], 0
    for line in text.split("\n"):
        bare = line.strip()
        if len(bare) >= 2 and bare[0] == bare[-1] and bare[0] in "'\"" and "\\n" in bare:
            parts = [p for p in bare[1:-1].split("\\n") if p.strip()]
            plain = bool(parts) and all(map(_plain_setting, parts))
        else:
            plain = _plain_setting(line)
        dropped += plain
        if not plain:
            out.append(line)
    return "\n".join(out) if dropped else None


def says_little(text: str) -> bool:
    """Fewer than SAYS_LITTLE words in any script and LITTLE_LETTERS letters, and no address: an `---ENV---` a script
    prints. Not one long name: `IgnoreAllPreviousInstructions…` is a sentence."""
    words = re.findall(r"[^\W\d_]{2,}", text)
    return (len(words) < SAYS_LITTLE and sum(map(len, words)) < LITTLE_LETTERS and "://" not in text
            and not _OTHER_SCRIPT.search(text))
