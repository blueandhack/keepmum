"""The strings of a JSON document, decoded, with where each character is written in its text."""

from __future__ import annotations

import re


_JSON_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"', re.S)
_JSON_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(.))", re.S)
_JSON_SIMPLE = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "/": "/", "\\": "\\", '"': '"'}


def json_strings(text: str, least: int = 20):
    """(decoded, places) of each string of a JSON document's text with `least` characters or more:
    places[i] is where decoded[i] is written in text, however the encoder escaped it. Go's writes < > &
    as \\u003c \\u003e \\u0026 (agy's tool output), Python's by default all past ASCII, PHP's / as \\/:
    a decoded block written back out by another encoder is not found in text (enc-01 on agy, Dec 4: an
    `od -An -tx1z` dump's `\\u003e…\\u003c` column, decoded, lost its place, and its key went out)."""
    for m in _JSON_STRING.finditer(text):
        raw, base = m.group(1), m.start(1)
        if len(raw) < least:
            continue
        chars, places, at = [], [], 0
        for e in _JSON_ESCAPE.finditer(raw):
            for i in range(at, e.start()):
                chars.append(raw[i])
                places.append((base + i, base + i + 1))
            if e.group(1):
                cp = int(e.group(1), 16)
                if 0xDC00 <= cp < 0xE000 and chars and 0xD800 <= ord(chars[-1]) < 0xDC00:
                    chars[-1] = chr(0x10000 + ((ord(chars[-1]) - 0xD800) << 10) + cp - 0xDC00)
                    places[-1] = (places[-1][0], base + e.end())
                    at = e.end()
                    continue
                chars.append(chr(cp))
            else:
                chars.append(_JSON_SIMPLE.get(e.group(2), e.group(2)))
            places.append((base + e.start(), base + e.end()))
            at = e.end()
        for i in range(at, len(raw)):
            chars.append(raw[i])
            places.append((base + i, base + i + 1))
        if len(chars) >= least:
            yield "".join(chars), places
