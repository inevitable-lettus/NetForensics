"""Make text that came from outside safe to show. DNS names, TLS server names and file
names are chosen by whoever sent them: a raw escape character could rewrite the terminal
an investigator is reading, and a half-decoded byte cannot be stored in the database."""

from __future__ import annotations


def _escaped(character: str) -> str:
    code = ord(character)
    if 0xDC80 <= code <= 0xDCFF:  # a raw byte kept by the `surrogateescape` decoder
        code -= 0xDC00
    if code <= 0xFF:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


def printable(text: str) -> str:
    """`text` with every control, invisible or undecodable character shown as an escape
    (`\\x1b`). Ordinary letters of any script are left alone."""
    return "".join(c if c.isprintable() else _escaped(c) for c in text)
