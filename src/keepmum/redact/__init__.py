"""Replace sensitive spans with placeholders, in plain text and in the API payloads agents send.

Where to change what:

- redactor.py: the Redactor, and the pipeline (Redactor._spans) that decides what is masked in a
  text: detection, then the passes, then the guesses set aside. Every stage is named there, in order.
- passes.py: what is masked after detection, from values masked before: as written, encoded, in
  pieces, an email's local part (each a `_known_*`-style pass).
- guesses.py: when a guess is set aside (the model's own text, a value sent before, a checksum, part
  of a dump, base64 of nothing). The other half of the guess rules is detect/merge.py (a guess gives
  way to an exact find) and detect/rules.py (public_shape).
- requests.py: the Messages, Gemini and Responses payloads walked, each text masked in its place.
- shapes.py: what values look like (an email's parts, names, key-like tokens, a value's encodings).
- report.py: what the Logs page shows of a masked value.
"""

from ..detect.merge import GUESSING  # noqa: F401 (tests)
from .guesses import encodes_nothing
from .redactor import AGENT_NOTICE, NOT_FETCHED, Redactor
from .report import CHECK_TEXT, CONTEXT, as_types, context, detector_of, finders, preview
from .requests import (CONTENT_KEYS, PASS_THROUGH, PLACEHOLDER_HINT, RESPONSES_HINT, RESPONSES_PASS_THROUGH,
                       _gemini_results, script_caller)
from .shapes import EMAIL_PART, ENCODED_MIN, ROLE_MAILBOXES, SECRET_PIECE, WEBMAIL, webmail_split

__all__ = ["AGENT_NOTICE", "CHECK_TEXT", "CONTENT_KEYS", "CONTEXT", "EMAIL_PART", "ENCODED_MIN", "NOT_FETCHED",
           "PASS_THROUGH", "PLACEHOLDER_HINT", "RESPONSES_HINT", "RESPONSES_PASS_THROUGH", "ROLE_MAILBOXES",
           "Redactor", "SECRET_PIECE", "WEBMAIL", "_gemini_results", "as_types", "context", "detector_of",
           "encodes_nothing", "finders", "preview", "script_caller", "webmail_split"]
