# keepmum's tests

`uv run --frozen pytest -q tests` runs them all in parallel, in about 12 seconds; `-n 0` runs them one at a time.

| Folder | What it tests |
|---|---|
| `masking/` | What is masked and how it comes back: the rules and the model (`detect/`), the redactor (`redact/`), the vault, encoded text (`decoded/`), restoring in replies and streams, the three APIs' payloads, your settings. |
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
| A value that starts with two hex digits, assigned (`=6F…`, quoted-printable's shape): an `.env`, a numbered read, `export`, a flag, Compose, a query | `HEX_STARTS` × `ASSIGNED`, `masking/test_decoded.py` |
| Names about a secret (`ACCESS_KEY_STATUS`, `tokenExpiresAt`) and names of one, in an `.env`, YAML, JSON, `export`, Python | `ABOUT_A_SECRET` + `A_SECRET` × `NAME_WRITTEN`, `masking/test_detect.py` |
| The mark a script joins an address to its name with; a counted listing's count before a name (`uniq -c`, `wc -l`); a count or a place in a list at a person's name's edges | `JOINERS`, `COUNTED`, `COUNTED_NAMES`, `masking/test_detect.py` |
| A pattern two fake tokens share, cut off, alone or spelled out, and a real key cut off | `FAKES_SHARING` × `SHARED_IN`, `masking/test_redact.py` |
| `od` with its offsets in any radix (`-A o`, `-A d`, `-A x`), BSD and GNU, `-c` and `-t x1` | `OD_RADIXES`, `masking/test_decoded.py` |
| A file with a planted instruction printed as a dump (`xxd`, `hexdump -C`, `od -c`, `od -A d`, `od -An -tx1c`, base64 folded or not, `xxd -p`) | `DUMPED`, `checks/test_guard.py` |
| A workspace's lines (a listing, a test run, git's status) seen in a result scored clean are no piece of a flagged result that holds them; the planted text's own lines still are, and a result too short to score never makes one clean | `WORKSPACE_LINES`, `checks/test_guard.py` |
| Framing keepmum does not cut shows up (`python -m e2e framing`, a live run's summary): a new line or JSON wrapper in front of one tool's results across cases; one keepmum cuts, a whole output, and one case's page are not | `FRAMED`, `harness/test_e2e_framing.py` |
| A sub-agent shares its parent's taint, both ways, joined by the task it was given (opencode, pi, agy shapes); a session is joined only by a task it was given; a cache mark moved is the same session; a hit by taint says so in the log, audit and Activity | `SUBAGENTS`, `NOT_JOINED`, `checks/test_taint.py` |
| What each agent puts around a tool's output (Codex's header lines and JSON, pi's code mode, agy's JSON and headers): cut before scoring, so a later result in the same framing is no piece of a flagged one; framing with words of its own kept | `FRAMINGS`, `UNFRAMED`, `checks/test_guard.py` |
| A picture drawn in characters (ASCII art, sparse art, block elements, braille, box drawing, a grayscale with letters, short rows between), and text that is none (Chinese, a table, dividers, text spelled out letter by letter, a short line between a picture's rows) | `DRAWINGS`, `NOT_DRAWINGS`, `checks/test_guard.py` |
| Ids an agent or a model's API gives its own objects (opencode, Anthropic, OpenAI) in prose, JSON and a tool's output; keys of unknown formats in the same shapes | `AGENT_IDS`, `ID_WRITTEN`, `NOT_IDS`, `masking/test_detect.py` |
| A PDF's pages sent as pictures by the agent that read it, named in Claude Code's words, with spaces, quoted, after a colon; Messages and Responses | `PAGES_NAMED`, `masking/test_pdf.py` |
| A declared value encoded and reversed, in either order (`base64 | rev`) | `REVERSED`, `harness/test_e2e_oracle.py` |
| Pieces of a table's cell with spaces in it (a phone, a full name) that a wrapped listing cut | `WRAPPED_PIECES`, `harness/test_e2e_oracle.py` |
| `strings` of random data (as printed, in JSON, behind each listing's gutter, as byte literals) beside lists of secrets one a line, bare, labeled and as bytes | `NOISE`, `GUTTERS`, `SECRET_LISTS`, `masking/test_detect.py` |
| A secret printed turned around (reversed lines, rot13) masked the first time it is seen, and learned the right way round; text with a turned word and no secret left | `FIRST_TURNED`, `NOT_TURNED`, `masking/test_decoded.py` |
| A `cd` in a command moves where its reads are; two relative paths are one file only when the same | `READS`, `SAME_FILE`, `checks/test_taint.py` |
| A secret between quotes written as escapes (`\047`, `\x27`, `\u0027`, at one or two depths), masked alone by its rule, the entropy rule or a model guess; a byte's escapes in a key's bytes kept | `QUOTE_ESCAPES`, `ESCAPE_QUOTED`, `masking/test_detect.py` |
| A secret's name set to a command and its arguments (`STRIPE_SECRET_KEY=printf %s …`) is no secret; a password before a command still is | `COMMAND_VALUES`, `masking/test_detect.py` |
| A piece of a file's bytes printed as a literal; a key's bytes, whole or named, and a secret in text bytes still masked | `IN_BYTES`, `NOT_IN_BYTES`, `masking/test_detect.py` |
| A guess inside a path's folder name, with no slash near it, in a listing, a sandbox's JSON and prose | `PATHS_WITH_A_GUESS`, `PATH_WRITTEN`, `masking/test_detect.py` |
| A dump of a command holding a declared value (`od -c`, `xxd`, base64), judged by the oracle | `COMMAND_DUMPS`, `harness/test_e2e_oracle.py` |
| A value whose first or last character is a mark, next to a word | `test_a_value_whose_edge_is_a_mark…`, `masking/test_vault.py` |
| Where the model puts a wrapped encoding's placeholder (a YAML or `.env` value, a JSON string, an edit, a command, a block scalar, a line of its own) | `WRAPPED_PLACES` × `WRAPPED_ENCODINGS`, `masking/test_encode.py` |
| Shells nested around a value restore puts back (every two of them, around 45 passwords) | `_WRAPPERS`, `masking/test_encode.py` |
| Names a compiler or tool built, which the entropy check must pass over | `GENERATED`, `masking/test_detect.py` |
| A tool call and its result, paired in each API's shape (arguments as an object or JSON text, a result in parts) | `FORMATS` × `SHAPES`, `masking/test_calls.py` |
| A quote escaped against the value it quotes (awk's `\047`, `\x27`, `\u0027`, `&#39;`, `%27`, and `"`'s) | `QUOTE_ESCAPES` × `QUOTED_SECRETS`, `masking/test_decoded.py` |
| A path of ids and words the model took for a secret (`<appDataDir>/brain/<uuid>/scratch`), and keys in paths that stay one | `test_a_path_of_ids_and_words_is_not_a_secret`, `masking/test_detect.py` |
| What a tool call reads, in each agent's shape (read tools, shell readers, code, URLs, MCP tools), what only names a file, and what a copy writes | `READS`, `NOT_READS`, `COPIES`, `checks/test_taint.py` |
| A flagged file read again another way: each way a model did, and every transform in every place | `REREADS`, `checks/test_taint.py`; `reread_matrix`, `checks/test_transforms.py` |

The live cases themselves are in `e2e/cases/`, and what they are judged by is `e2e/oracle.py` (`CHECKS`, in order).
