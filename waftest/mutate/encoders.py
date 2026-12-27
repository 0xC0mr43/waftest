"""Encoders — reversible representations of a payload.

An encoder changes how a payload is *represented* on the wire without
changing what it means to a correctly-implemented parser. WAFs that inspect
the raw bytes but do not normalise (decode) the same way the backend does
can be fooled by an encoding the backend still understands.

Every encoder is ``str -> str``. Register via the ``@encoder`` decorator so
the chain builder and CLI can enumerate them by name.
"""
from __future__ import annotations

import base64
import html
import urllib.parse
from typing import Callable, Dict

ENCODERS: Dict[str, Callable[[str], str]] = {}


def encoder(name: str) -> Callable[[Callable[[str], str]], Callable[[str], str]]:
    def _reg(fn: Callable[[str], str]) -> Callable[[str], str]:
        ENCODERS[name] = fn
        fn.encoder_name = name  # type: ignore[attr-defined]
        return fn

    return _reg


@encoder("plain")
def enc_plain(s: str) -> str:
    """Identity — send the payload unchanged (baseline)."""
    return s


@encoder("url")
def enc_url(s: str) -> str:
    """Percent-encode every byte-ish char (quote_plus leaves fewer safe)."""
    return urllib.parse.quote(s, safe="")


@encoder("url_double")
def enc_url_double(s: str) -> str:
    """Double URL-encoding — defeats WAFs that decode once, backends twice."""
    return urllib.parse.quote(urllib.parse.quote(s, safe=""), safe="")


@encoder("url_all")
def enc_url_all(s: str) -> str:
    """Percent-encode EVERY character, including normally-safe ones."""
    return "".join("%{:02X}".format(b) for b in s.encode("utf-8", "surrogatepass"))


@encoder("base64")
def enc_base64(s: str) -> str:
    return base64.b64encode(s.encode("utf-8", "surrogatepass")).decode("ascii")


@encoder("base64_flat")
def enc_base64_flat(s: str) -> str:
    """Base64 without padding — some decoders accept it, some WAFs miss it."""
    return enc_base64(s).rstrip("=")


@encoder("html_entity")
def enc_html_entity(s: str) -> str:
    """Named/entity HTML-escape (<, >, &, quotes)."""
    return html.escape(s, quote=True)


@encoder("html_dec")
def enc_html_dec(s: str) -> str:
    """Decimal HTML numeric entities for every char: A -> &#65;."""
    return "".join("&#{};".format(ord(c)) for c in s)


@encoder("html_hex")
def enc_html_hex(s: str) -> str:
    """Hex HTML numeric entities: A -> &#x41;."""
    return "".join("&#x{:x};".format(ord(c)) for c in s)


@encoder("unicode_js")
def enc_unicode_js(s: str) -> str:
    r"""JS \uXXXX escapes — useful inside script contexts."""
    return "".join("\\u{:04x}".format(ord(c)) for c in s)


@encoder("unicode_css")
def enc_unicode_css(s: str) -> str:
    r"""CSS \XX escapes."""
    return "".join("\\{:x} ".format(ord(c)) for c in s)


@encoder("utf16_overlong_url")
def enc_overlong(s: str) -> str:
    """Overlong UTF-8 percent-encoding of ASCII (lenient decoders accept it)."""
    out = []
    for c in s:
        o = ord(c)
        if o < 0x80:
            # 2-byte overlong form of a 1-byte char
            out.append("%{:02X}%{:02X}".format(0xC0 | (o >> 6), 0x80 | (o & 0x3F)))
        else:
            out.append(urllib.parse.quote(c, safe=""))
    return "".join(out)


# Unicode "confusable"/homoglyph substitution table — ASCII letters common in
# attack keywords (SELECT, UNION, script, alert, etc.) mapped to visually
# identical or near-identical code points from other scripts (Cyrillic,
# Greek, fullwidth Latin). Grounded in documented Unicode-normalization WAF
# bypass research: a WAF that matches ASCII keywords literally sees none of
# these, while a backend that Unicode-normalizes (NFKC) or does
# script-insensitive comparison may still execute the original meaning.
# See: https://jlajara.gitlab.io/Bypass_WAF_Unicode (CAPEC-71 / UTS #39).
_CONFUSABLES = {
    "a": "а", "A": "А",   # Cyrillic а/А (U+0430/U+0410)
    "e": "е", "E": "Е",   # Cyrillic е/Е
    "o": "о", "O": "О",   # Cyrillic о/О
    "p": "р", "P": "Р",   # Cyrillic р/Р
    "c": "с", "C": "С",   # Cyrillic с/С
    "x": "х", "X": "Х",   # Cyrillic х/Х
    "i": "і", "I": "І",   # Cyrillic і/І (Ukrainian)
    "y": "у",             # Cyrillic у
    "s": "ѕ",             # Cyrillic ѕ (U+0455)
}


@encoder("homoglyph")
def enc_homoglyph(s: str) -> str:
    """Swap ASCII letters for Unicode confusables (Cyrillic/Greek lookalikes).

    Defeats WAF rules that match attack keywords as literal ASCII bytes, when
    the backend later Unicode-normalizes or does case/script-insensitive
    comparisons that still resolve the confusable back to its meaning.
    """
    return "".join(_CONFUSABLES.get(c, c) for c in s)


@encoder("unicode_fullwidth")
def enc_fullwidth(s: str) -> str:
    """Map ASCII 0x21-0x7E to their Unicode fullwidth forms (U+FF01-U+FF5E).

    A backend performing NFKC/NFKD Unicode normalization *after* a WAF's
    ASCII-literal check will collapse these back to plain ASCII — the
    canonical "normalization mismatch" bypass (CAPEC-71; see jlajara's
    Bypass_WAF_Unicode write-up and OWASP ASVS V1.1.1 on normalize-before-
    validate ordering).
    """
    out = []
    for c in s:
        o = ord(c)
        if 0x21 <= o <= 0x7E:
            out.append(chr(o - 0x21 + 0xFF01))
        else:
            out.append(c)
    return "".join(out)


def apply_encoder(name: str, payload: str) -> str:
    try:
        return ENCODERS[name](payload)
    except KeyError as exc:  # pragma: no cover - defensive
        raise KeyError(f"unknown encoder: {name!r}") from exc
