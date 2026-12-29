"""TLS ClientHello parsing and the JA3 fingerprint (docs/logic.md §4, dev-notes §13).

A TLS connection opens with a plain-text ClientHello listing what the client
supports. JA3 joins five of its fields as decimal numbers, in wire order, and takes
the MD5:

    version,ciphers,extensions,curves,point_formats      e.g. 771,4865-4866,0-23,29-23,0

GREASE values (RFC 8701: 0x0a0a, 0x1a1a ... 0xfafa) are random fillers modern
clients rotate per connection, so they are dropped first. Nothing is decrypted.

Limits (stated, not hidden): only a ClientHello that fits in the first TCP segment
the client sends is read (no TCP reassembly, Hard Rule 4); QUIC is not TLS-over-TCP
and is invisible here.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from backend.printable import printable

_HANDSHAKE_RECORD = 22
_CLIENT_HELLO = 1
_EXT_SERVER_NAME = 0
_EXT_SUPPORTED_GROUPS = 10
_EXT_EC_POINT_FORMATS = 11


class _Truncated(Exception):
    """The bytes end before a length field says they should."""


@dataclass(frozen=True)
class ClientHello:
    """The fields JA3 reads, GREASE already removed, in wire order."""

    version: int
    ciphers: tuple[int, ...]
    extensions: tuple[int, ...]
    curves: tuple[int, ...]
    point_formats: tuple[int, ...]
    server_name: str | None = None


def is_grease(value: int) -> bool:
    """RFC 8701 GREASE: both bytes equal and the low nibble is 0xA (0x0a0a ... 0xfafa)."""
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


class _Reader:
    """Bounds-checked big-endian reads over a byte string."""

    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def take(self, size: int) -> bytes:
        if self.pos + size > len(self.data):
            raise _Truncated
        chunk = self.data[self.pos:self.pos + size]
        self.pos += size
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("!H", self.take(2))[0]

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def vector(self, length_bytes: int) -> _Reader:
        size = self.u8() if length_bytes == 1 else self.u16()
        return _Reader(self.take(size))

    def done(self) -> bool:
        return self.pos >= len(self.data)


def _u16_list(reader: _Reader) -> tuple[int, ...]:
    values = []
    while not reader.done():
        values.append(reader.u16())
    return tuple(values)


def _server_name(body: _Reader) -> str | None:
    """First host_name entry of the SNI extension (RFC 6066), or None."""
    names = body.vector(2)
    while not names.done():
        name_type, name = names.u8(), names.vector(2)
        if name_type == 0:
            return printable(name.data.decode("ascii", errors="surrogateescape"))
    return None


def _read_extensions(reader: _Reader) -> tuple[list[int], tuple[int, ...], tuple[int, ...], str | None]:
    """Extension types in wire order, plus the curves, point formats and SNI they carry."""
    types: list[int] = []
    curves: tuple[int, ...] = ()
    points: tuple[int, ...] = ()
    server_name = None
    extensions = reader.vector(2)
    while not extensions.done():
        ext_type, body = extensions.u16(), extensions.vector(2)
        types.append(ext_type)
        if ext_type == _EXT_SUPPORTED_GROUPS:
            curves = _u16_list(body.vector(2))
        elif ext_type == _EXT_EC_POINT_FORMATS:
            point_vector = body.vector(1)
            points = tuple(point_vector.take(len(point_vector.data)))
        elif ext_type == _EXT_SERVER_NAME:
            server_name = _server_name(body)
    return types, curves, points, server_name


def _handshake_body(payload: bytes) -> _Reader | None:
    """The ClientHello body inside one TLS record, or None if this is not one."""
    record = _Reader(payload)
    if record.u8() != _HANDSHAKE_RECORD:
        return None
    record.u16()  # record-layer version: JA3 uses the ClientHello's own version field
    fragment = record.vector(2)
    if fragment.u8() != _CLIENT_HELLO:
        return None
    return _Reader(fragment.take(fragment.u24()))


def parse_client_hello(payload: bytes) -> ClientHello | None:
    """Parse the first TLS record of a client's first TCP payload. Returns None for
    anything that is not a complete ClientHello (other protocols, truncated or split
    records), never raises on bad bytes."""
    try:
        body = _handshake_body(payload)
        if body is None:
            return None
        version = body.u16()
        body.take(32)          # client random
        body.vector(1)         # session id
        ciphers = _u16_list(body.vector(2))
        body.vector(1)         # compression methods
        types, curves, points, server_name = (
            _read_extensions(body) if not body.done() else ([], (), (), None))
    except _Truncated:
        return None
    return ClientHello(
        version=version,
        ciphers=tuple(c for c in ciphers if not is_grease(c)),
        extensions=tuple(t for t in types if not is_grease(t)),
        curves=tuple(c for c in curves if not is_grease(c)),
        point_formats=points,
        server_name=server_name,
    )


def ja3_string(hello: ClientHello) -> str:
    """The five fields as JA3 text: `-` inside a field, `,` between fields."""
    fields = (hello.ciphers, hello.extensions, hello.curves, hello.point_formats)
    return ",".join([str(hello.version), *("-".join(map(str, field)) for field in fields)])


def ja3_hash(text: str) -> str:
    """MD5 of the JA3 string, as 32 lowercase hex digits. MD5 is what JA3 defines and
    what blocklists publish; it is a label here, not a security property."""
    return hashlib.md5(text.encode("ascii"), usedforsecurity=False).hexdigest()
