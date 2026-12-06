"""Bytes as the text they hold: UTF-8 or UTF-16, inflated when compressed, decoded again when they are
all one encoding (base64, base32, hex); else None."""

from __future__ import annotations

import base64
import binascii
import re


_HEX_ONLY = re.compile(r"[0-9a-fA-F]+")


def _shown(raw: bytes) -> str:
    """raw as a dump's text column shows it: printable ASCII as itself, any other byte as `.`."""
    return "".join(chr(x) if 32 <= x < 127 else "." for x in raw)


def _utf16(raw: bytes) -> str | None:
    """raw as UTF-16 text, when it is that: a byte-order mark, or a zero byte every other byte (Latin
    text; a dump that begins at an odd offset reads the same big-endian). PowerShell and Notepad write
    UTF-16, and PowerShell's -EncodedCommand is base64 of it."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        enc, raw = ("utf-16-le" if raw[:2] == b"\xff\xfe" else "utf-16-be"), raw[2:]
    elif len(raw) >= 16 and raw[1::2].count(0) >= 0.9 * len(raw[1::2]) and raw[0::2].count(0) < 0.5 * len(raw[0::2]):
        enc = "utf-16-le"
    elif len(raw) >= 16 and raw[0::2].count(0) >= 0.9 * len(raw[0::2]) and raw[1::2].count(0) < 0.5 * len(raw[1::2]):
        enc = "utf-16-be"
    else:
        return None
    try:
        return raw[:len(raw) - len(raw) % 2].decode(enc)
    except UnicodeDecodeError:
        return None


# What decoded bytes may be again: compressed (gzip's or zlib's header), and how much of it is read.
_COMPRESSED = (b"\x1f\x8b", b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")
_INFLATED_MAX = 1 << 20
_WHOLE_ENCODING = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}|[A-Z2-7]{16,}={0,6}|(?:[0-9a-fA-F]{2}){8,}")


def _inflated(raw: bytes) -> bytes:
    """raw decompressed when it is gzip's or zlib's (`gzip | base64`), at most _INFLATED_MAX; else raw."""
    import zlib

    if not raw.startswith(_COMPRESSED):
        return raw
    try:
        d = zlib.decompressobj(wbits=47)  # 32 + 15: gzip's header or zlib's, either
        return d.decompress(raw, _INFLATED_MAX) or raw
    except zlib.error:
        return raw


def _text(raw: bytes, cut_off: bool = False, depth: int = 2) -> str | None:
    """raw as text when it is text: valid UTF-8 (or UTF-16: _utf16), nearly all of it printable. A
    dump's bytes (cut_off) may begin or end inside a character, dropped: `tail -c 200` began inside one
    (i18n-01 on pi, Nov 30). Base64 or hex may not: what decodes so with a word after it is not one block.
    Compressed, it is read inflated; and text that is all one encoding of text is read as that text, twice
    at most: `base64 | base64`, base64 in hex (e2e/transforms.py, Dec 5: a .env line so went out)."""
    raw = _inflated(raw)
    if (wide := _utf16(raw)) is not None:
        raw = wide.encode("utf-8", "surrogatepass")
    i = 0
    while cut_off and i < min(3, len(raw)) and 0x80 <= raw[i] <= 0xBF:
        i += 1
    for cut in range(4 if cut_off else 1):
        try:
            s = raw[i:len(raw) - cut].decode("utf-8")
            break
        except UnicodeDecodeError:
            continue
    else:
        return None
    if len(s) < 8:
        return None
    printable = sum(c.isprintable() or c in "\n\r\t" for c in s)
    if printable < 0.95 * len(s):
        return None
    if depth and _WHOLE_ENCODING.fullmatch(inner := s.strip()):
        decoded = (bytes.fromhex(inner) if _HEX_ONLY.fullmatch(inner) and len(inner) % 2 == 0
                   else _b64(inner) or _b32(inner))
        if decoded and (again := _text(decoded, depth=depth - 1)) is not None:
            return again
    return s


def _b32(s: str) -> bytes | None:
    """base32's bytes (`base32`, an OTP secret), in either case; None when s is none."""
    s = s.upper().rstrip("=")
    if not re.fullmatch(r"[A-Z2-7]+", s) or len(s) % 8 in (1, 3, 6):
        return None
    try:
        return base64.b32decode(s + "=" * (-len(s) % 8))
    except (binascii.Error, ValueError):
        return None


def _b64(s: str) -> bytes | None:
    s = s.rstrip("=")
    if ("-" in s or "_" in s) and ("+" in s or "/" in s):
        return None  # both alphabets: not base64 (Python would drop the + and / with a warning)
    try:
        if "-" in s or "_" in s:
            return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
