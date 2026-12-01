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

The live cases themselves are in `e2e/cases/`, and what they are judged by is `e2e/oracle.py` (`CHECKS`, in order).
