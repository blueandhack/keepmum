"""Secrets a command printed encoded: a hex dump, plain hex, `od -c`, base64.

keepmum finds a secret by its format, or by its text when it was masked before. A command that
prints a file encoded shows neither: `xxd .env` writes the token as hex, and its text column cuts
it into 16-character pieces, one per line (a live pi run on DeepSeek sent them out that way). So
encoded blocks are decoded, and the decoded text is scanned: if it holds a secret or a value
masked before, the whole block is masked, as one value.

What counts as a block, and what is decoded:

- a hex dump: lines that start with an offset, then hex bytes (`xxd`, `hexdump -C`, `od -t x1`),
  their text column included; consecutive lines are one block
- `od -c`: an offset, then one character (or escape) per 4-column field
- plain hex (`xxd -p`): a run of 32 or more hex digits, across consecutive lines
- base64: a run of 20 or more base64 characters, across consecutive lines (`base64` wraps)
- bytes as decimal numbers: 8 or more, with commas or spaces between (`list(data)`)
- hex bytes in other text: 8 or more two-digit hex bytes with spaces between them, or `0x` bytes
  in a list, after a label or across lines (`print("bytes:", " ".join(f"{x:02x}" ...))`, which a
  live run's model wrote for itself, and opencode's `HEX: 47 49 54 ...` both sent a token out so)
- a dump's text column in any other layout (decimal bytes, a model's own offsets): the characters
  each line ends with, joined over the lines
- any of these folded or spaced however: lines of nothing but hex or base64 characters and spaces,
  read as one with every space and line break taken out. A live opencode run (Nov 17, 2026) printed
  .env as `base64 | fold -w8` and as `od -An -tx1 | fold -w24`, which splits a byte over two lines
  (`… 54  4` / `8  55 …`); both went out before this was read
- any of these with what a tool put before each line (`grep -n`, `grep -H`, `cat -n`, `> `, colour
  codes): the lines are read again without it (_undecorated)
- characters or bytes with a counter on each (`00:R` a line, `00:47 01:49 …`, `(0, 'g')`): read without
  the counters as one block, or as the text they spell (_unnumbered)
- bytes as prefixed numbers in a list (`['0x47', '0x9', …]`, `bin()`, `'\\x47'`); a text column that
  reads as hex itself (`xxd -c 2`) is no bytes; bytes of UTF-16 text (PowerShell, Notepad) are text

Escapes inline are not blocks: `view()` decodes them in place, for every detector to read (`cat -A`
shows 张伟 as `M-eM-<M- M-dM-<M-^_`, json.dumps as `\u5f20\u4f1f`, git as `\345\274\240…`; a model
read `cat -A`'s escapes as names, Nov 30), and takes out what a terminal shows as nothing: UTF-16's NUL
after each letter, colour codes, zero-width characters.

Only text comes out of decoding: bytes that are not mostly printable UTF-8 (a hash, an image) are
left alone. The decoded text is scanned by the rules and the values masked before, never by the
guesses (entropy, the model): decoded noise must not mask a hash.

Where each part lives: find.py finds the blocks (blocks, encoded) with the readers of dumps.py (lines of
bytes), listings.py (what a tool puts before a line or an element) and wraps.py (text cut into lines);
text.py reads bytes as text; escapes.py reads escapes in place (view); apart.py puts text
printed a character or a few at a time together; jsondoc.py a JSON document's strings.
"""

from .apart import apart, together
from .escapes import View, view
from .find import blocks, encoded
from .jsondoc import json_strings
from .wraps import lines_apart, view_lines

__all__ = ["View", "apart", "blocks", "encoded", "json_strings", "lines_apart", "together", "view", "view_lines"]
