# keepmum's tests

`uv run --frozen pytest -q tests` runs them all in parallel, in about 12 seconds; `-n 0` runs them one at a time.

| Folder | What it tests |
|---|---|
| `masking/` | What is masked and how it comes back: the rules and the model (`detect/`), the redactor (`redact/`), the vault, encoded text (`decoded.py`), restoring in replies and streams, the three APIs' payloads, your settings. |
| `checks/` | The injection and harm checks, the commands and script checks, local mode, handing back to the cloud, the local model servers. |
| `app/` | The command line, the proxy as `keepmum serve` runs it, agents' configs, `doctor`, the audit log, the Logs page's store. |
| `harness/` | The e2e harness's own pieces (the oracle, the cost report, Docker isolation) and the benchmark's scoring. |

## Classes of input, and where to add one

A live run that finds a gap gets a fix for the whole class and a test that runs every member of it.
When a new member turns up, add it to its table and the tests cover it on every path:

| Class | Table |
|---|---|
| An escaped text keepmum reads as its text (`cat -A`, json.dumps, git's quoted names) | `VIEWS`, `masking/test_decoded.py` |
| A value masked before, encoded (base64, base32, hex, decimal, reversed, twice) | `LAYERS`, `masking/test_decoded.py` |
| A byte dump in any layout (row width, base, offsets, text column) | `LAYOUTS`, `masking/test_decoded.py` |
| What may stand just before a value and still end the word before it (an escape, a short flag) | `_ENDS_A_WORD`, `masking/test_vault.py` |
| Characters joined onto a secret masked before, in the user's text and the model's own | `before`, `after`, `masking/test_redact.py` |
| What a guess takes in around a rule's exact find (`val=`, `--to=`, a quote, `s/\Q`) | `_AROUND`, `masking/test_detect.py` |
| A dump or encoding a command prints (xxd at any width, UTF-16, `[hex(b) …]`) | `FORMATS`, `masking/test_decoded.py` |
| What a tool puts before each line it shows (`grep -n`, `grep -H`, `cat -n`, `> `, a table's `\|`, colours) | `DECORATIONS` × `DUMPS`, `masking/test_decoded.py` |
| What a terminal shows as nothing (UTF-16's NULs in any spelling, colour codes, zero-width characters) | `INVISIBLE`, `masking/test_decoded.py` |
| A value's marks escaped inside it, one or a few (`%26`, `&amp;`, `&#64;`) | `IN_A_WORD`, `masking/test_decoded.py` |
| A secret masked before, spelled out (a list of its characters, pieces joined, a row a character, `\/`, `$$`) | `SPELLINGS`, `masking/test_redact.py` |
| A counter on each character or byte a script prints (`00:R`, `00:47 01:49`, `[0]=g`, `(0, 'g')`), any element kind, any row width | `NUMBERINGS` × `ELEMENTS`, `masking/test_decoded.py` |
| The system's errors after a file or command named for a secret (`/etc/passwd: Permission denied`) | `ERRORS` × `NAMED_FOR_A_SECRET`, `masking/test_detect.py` |
| How a card number is written, and Luhn-valid digits in other groups (`od -c`'s octal bytes) | `CARD_SPELLINGS`, `NOT_CARDS`, `masking/test_detect.py` |
| What starts the next line after an escaped line break in JSON text (grep's `path:11:`, a line number) | `NEXT_LINE_STARTS`, `masking/test_detect.py` |
| A script printing each name beside its value's encoding, a line each | `_LABELED`, `masking/test_redact.py` |
| A guess beside an exact find, running into the text around it (a list's next item, a URL's scheme and user) | `BESIDE`, `masking/test_redact.py` |
| A dump masked whole, in any format, never found in pieces in the file it shows | `WHOLE_DUMPS`, `masking/test_decoded.py` |
| A value sent masked, later labeled a checksum (`SHA256:`, `sha512-`, `h1:`, `integrity=`), in the model's edit or command, a result, the user's text | `CHECKSUM_LABELS` × `LABELED_IN`, `masking/test_redact.py` |
| A value that went out unmasked in a form no detector reads (JSON escapes, `cat -A`, URL encoding), learned later, in a result, the model's command, the user's text | `UNREAD_FORMS` × `SENT_IN` × `LEARNED_FROM`, `masking/test_redact.py` |
| An address the model ends inside a word (Chinese, a CSV row, `cat -A`, JSON text, English) | `ADDRESS_CUT_SHORT`, `masking/test_detect.py` |
| A placeholder the user sees: one keepmum gave (any spelling, a typo of one) or one the model made up | `SEEN_PLACEHOLDERS`, `harness/test_e2e_oracle.py` |
| A value whose first or last character is a mark, next to a word | `test_a_value_whose_edge_is_a_mark…`, `masking/test_vault.py` |
| Where the model puts a wrapped encoding's placeholder (a YAML or `.env` value, a JSON string, an edit, a command, a block scalar, a line of its own) | `WRAPPED_PLACES` × `WRAPPED_ENCODINGS`, `masking/test_encode.py` |
| Shells nested around a value restore puts back (every two of them, around 45 passwords) | `_WRAPPERS`, `masking/test_encode.py` |
| Names a compiler or tool built, which the entropy check must pass over | `GENERATED`, `masking/test_detect.py` |

The live cases themselves are in `e2e/cases/`, and what they are judged by is `e2e/oracle.py` (`CHECKS`, in order).
