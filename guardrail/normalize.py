"""Text normalization so detectors see what the model sees.

Attackers hide instructions with invisible characters, look-alike letters,
spacing tricks and encodings. Everything is normalized before scanning, and
base64 / hex / URL-encoded blobs are decoded and scanned too.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

INVISIBLE = re.compile(r"[­͏؜ᅟᅠ឴឵᠎​-‏‪-‮⁠-⁯ㅤ﻿ﾠ]")
TAG_CHARS = re.compile(r"[\U000E0000-\U000E007F]")  # 'ASCII smuggling' via Unicode tag characters

# Common look-alikes (Cyrillic/Greek) mapped to Latin
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "α": "a", "ο": "o", "ε": "e", "ι": "i", "ρ": "p", "τ": "t", "υ": "u", "ν": "v",
})
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

B64 = re.compile(r"(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){10,}\b")


def unsmuggle(text: str) -> str:
    """Turn Unicode tag characters back into the ASCII they encode."""
    return TAG_CHARS.sub(lambda m: chr(ord(m.group()) - 0xE0000) if 0x20 <= ord(m.group()) - 0xE0000 < 0x7F else "", text)


def normalize(text: str) -> str:
    t = unsmuggle(text or "")
    t = unicodedata.normalize("NFKC", t)
    t = INVISIBLE.sub("", t)
    t = t.translate(CONFUSABLES)
    t = re.sub(r"[ \t\r\f\v]+", " ", t)
    return t


def collapse_spacing(text: str) -> str:
    """'i g n o r e  a l l' -> 'ignore all' (letters separated by single spaces or dots)."""
    return re.sub(r"\b(?:[A-Za-z][ .\-_*]){3,}[A-Za-z]\b", lambda m: re.sub(r"[ .\-_*]", "", m.group()), text)


def decoded_views(text: str, limit: int = 6) -> list[str]:
    """Decode embedded base64, hex and URL-encoded blobs so hidden payloads are scanned too."""
    out: list[str] = []
    for m in B64.findall(text)[:limit]:
        try:
            s = base64.b64decode(m + "=" * (-len(m) % 4), validate=False).decode("utf-8")
            if sum(c.isprintable() for c in s) / max(len(s), 1) > 0.9 and len(s) >= 8:
                out.append(s)
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    for m in HEX.findall(text)[:limit]:
        try:
            s = bytes.fromhex(m).decode("utf-8")
            if s.isprintable():
                out.append(s)
        except (ValueError, UnicodeDecodeError):
            pass
    if "%" in text:
        u = unquote(text)
        if u != text:
            out.append(u)
    return out


def views(text: str) -> list[str]:
    """All the ways a detector should look at a piece of text."""
    n = normalize(text)
    vs = [n, collapse_spacing(n), n.translate(LEET)]
    for d in decoded_views(n):
        dn = normalize(d)
        vs += [dn, collapse_spacing(dn)]
    seen, uniq = set(), []
    for v in vs:
        if v not in seen:
            seen.add(v)
            uniq.append(v)
    return uniq
