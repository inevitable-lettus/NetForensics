"""Read the records of a capture file: classic libpcap and pcapng.

A capture is often cut off mid-packet (tcpdump killed, disk full). `CaptureFile` then
returns every complete packet before the damage and says so in `note`, so a partial read
is never mistaken for a clean one. Files are untrusted: a record that claims an
impossible length stops the read instead of being believed.

Not read, but counted in `note`: pcapng Simple Packet Blocks, which carry no timestamp.
"""

from __future__ import annotations

import os
import struct
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import BinaryIO

PCAPNG_MAGIC = bytes.fromhex("0a0d0d0a")
# Classic pcap magic -> (byte order, timestamp fractions per second).
PCAP_MAGICS = {
    bytes.fromhex("d4c3b2a1"): ("<", 1e6),
    bytes.fromhex("a1b2c3d4"): (">", 1e6),
    bytes.fromhex("4d3cb2a1"): ("<", 1e9),
    bytes.fromhex("a1b23c4d"): (">", 1e9),
}
# A pcapng section's byte-order mark, as stored in the file -> byte order.
PCAPNG_BYTE_ORDERS = {bytes.fromhex("4d3c2b1a"): "<", bytes.fromhex("1a2b3c4d"): ">"}

_PCAP_HEADER_BYTES = 24
_MAX_FRAME_BYTES = 262_144           # libpcap's own limit for one packet
_MAX_BLOCK_BYTES = 16 * 1024 * 1024  # a pcapng block may also hold names or TLS keys
_BLOCK_INTERFACE, _BLOCK_OLD_PACKET, _BLOCK_SIMPLE_PACKET, _BLOCK_PACKET = 1, 2, 3, 6
_BLOCK_SECTION = int.from_bytes(PCAPNG_MAGIC, "big")  # reads the same in either byte order
_OPTION_TIME_RESOLUTION, _OPTION_TIME_OFFSET = 9, 14


class _Damaged(Exception):
    """The file ends inside a record, or a record makes no sense."""


@dataclass(frozen=True)
class RawFrame:
    link_type: int
    timestamp: datetime
    data: bytes         # the bytes the capture kept
    wire_length: int    # the packet's full length on the network


@dataclass(frozen=True)
class _Interface:
    link_type: int
    ticks_per_second: float = 1e6
    offset_seconds: int = 0


def _read_exactly(fh: BinaryIO, size: int, what: str) -> bytes:
    data = fh.read(size)
    if len(data) < size:
        raise _Damaged(f"the file ends inside {what} ({len(data)} of {size} bytes present)")
    return data


def _utc(seconds: float) -> datetime:
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (ValueError, OverflowError, OSError) as error:
        raise _Damaged("a packet has an impossible timestamp") from error


def _frame_from(link_type: int, seconds: float, data: bytes, wire_length: int) -> RawFrame:
    return RawFrame(link_type, _utc(seconds), data, max(wire_length, len(data)))


# --------------------------------------------------------------------------- #
# Classic pcap
# --------------------------------------------------------------------------- #


def _pcap_frames(fh: BinaryIO, link_type: int, order: str, fractions: float) -> Iterator[RawFrame]:
    record = struct.Struct(order + "IIII")
    while header := fh.read(record.size):
        if len(header) < record.size:
            raise _Damaged(f"the file ends inside a packet header ({len(header)} of "
                           f"{record.size} bytes present)")
        if not any(header):  # a crash or power cut can leave the end of a file as zeros
            raise _Damaged("the file continues with empty (all-zero) data")
        seconds, fraction, kept, wire_length = record.unpack(header)
        if kept > _MAX_FRAME_BYTES:
            raise _Damaged(f"a packet header claims an impossible length ({kept} bytes)")
        data = _read_exactly(fh, kept, "a packet")
        yield _frame_from(link_type, seconds + fraction / fractions, data, wire_length)


# --------------------------------------------------------------------------- #
# pcapng: a sequence of typed blocks, grouped in sections
# --------------------------------------------------------------------------- #


def _blocks(fh: BinaryIO) -> Iterator[tuple[str, int, bytes]]:
    """(byte order, block type, body) of every block. Each section sets its own order."""
    order = "<"
    while header := fh.read(8):
        if len(header) < 8:
            raise _Damaged(f"the file ends inside a block header ({len(header)} of 8 bytes present)")
        already_read = b""
        if header[:4] == PCAPNG_MAGIC:
            already_read = _read_exactly(fh, 4, "a section header")
            if already_read not in PCAPNG_BYTE_ORDERS:
                raise _Damaged("a section header has no valid byte-order mark")
            order = PCAPNG_BYTE_ORDERS[already_read]
        block_type, length = struct.unpack(order + "II", header)
        if length % 4 or not 12 + len(already_read) <= length <= _MAX_BLOCK_BYTES:
            raise _Damaged(f"a block claims an impossible length ({length} bytes)")
        rest = _read_exactly(fh, length - 8 - len(already_read), "a packet or block")
        yield order, block_type, already_read + rest[:-4]  # the last 4 repeat the length


def _options(body: bytes, order: str) -> Iterator[tuple[int, bytes]]:
    position = 0
    while position + 4 <= len(body):
        code, size = struct.unpack_from(order + "HH", body, position)
        if code == 0:
            return
        yield code, body[position + 4 : position + 4 + size]
        position += 4 + size + (-size % 4)


def _interface_from(body: bytes, order: str) -> _Interface:
    if len(body) < 8:
        raise _Damaged("an interface description is too short")
    (link_type,) = struct.unpack_from(order + "H", body)
    ticks, offset = 1e6, 0
    for code, value in _options(body[8:], order):
        if code == _OPTION_TIME_RESOLUTION and value:
            # Top bit clear: a power of ten. Set: a power of two.
            ticks = float((2 if value[0] & 0x80 else 10) ** (value[0] & 0x7F))
        elif code == _OPTION_TIME_OFFSET and len(value) == 8:
            (offset,) = struct.unpack(order + "q", value)
    return _Interface(link_type, ticks, offset)


def _packet_from(block_type: int, body: bytes, order: str,
                 interfaces: list[_Interface]) -> RawFrame:
    if len(body) < 20:
        raise _Damaged("a packet block is too short")
    # The old packet block has a 2-byte interface number and a 2-byte drop counter.
    (number,) = struct.unpack_from(order + ("I" if block_type == _BLOCK_PACKET else "H"), body)
    high, low, kept, wire_length = struct.unpack_from(order + "IIII", body, 4)
    if number >= len(interfaces):
        raise _Damaged(f"a packet names interface {number}, which the file never describes")
    if kept > len(body) - 20:
        raise _Damaged(f"a packet claims {kept} bytes, more than its block holds")
    interface = interfaces[number]
    seconds = interface.offset_seconds + ((high << 32) | low) / interface.ticks_per_second
    return _frame_from(interface.link_type, seconds, body[20 : 20 + kept], wire_length)


def _pcapng_frames(fh: BinaryIO) -> Iterator[RawFrame | None]:
    """Every packet; None stands for one stored without a timestamp."""
    interfaces: list[_Interface] = []
    for order, block_type, body in _blocks(fh):
        if block_type == _BLOCK_SECTION:
            interfaces = []  # interface numbers restart in every section
        elif block_type == _BLOCK_INTERFACE:
            interfaces.append(_interface_from(body, order))
        elif block_type in (_BLOCK_PACKET, _BLOCK_OLD_PACKET):
            yield _packet_from(block_type, body, order, interfaces)
        elif block_type == _BLOCK_SIMPLE_PACKET:
            yield None


# --------------------------------------------------------------------------- #
# The file
# --------------------------------------------------------------------------- #


def _pcap_header(fh: BinaryIO) -> tuple[int, str, float]:
    """(link type, byte order, timestamp fractions per second)."""
    header = fh.read(_PCAP_HEADER_BYTES)
    if len(header) < _PCAP_HEADER_BYTES or header[:4] not in PCAP_MAGICS:
        raise ValueError("not a pcap header")
    order, fractions = PCAP_MAGICS[header[:4]]
    (link_field,) = struct.unpack_from(order + "I", header, 20)
    return link_field & 0xFFFF, order, fractions  # the upper bits describe the checksum


def _is_pcapng(fh: BinaryIO) -> bool:
    magic = fh.read(4)
    fh.seek(0)
    return magic == PCAPNG_MAGIC


def first_link_type(fh: BinaryIO) -> int:
    """The link type of the capture's first interface. Raises ValueError when the file
    header, or the first interface description, cannot be read."""
    if not _is_pcapng(fh):
        return _pcap_header(fh)[0]
    try:
        for order, block_type, body in _blocks(fh):
            if block_type == _BLOCK_INTERFACE:
                return _interface_from(body, order).link_type
    except _Damaged as error:
        raise ValueError(str(error)) from error
    raise ValueError("no interface description")


class CaptureFile:
    """One pass over an open capture. After iterating, `note` is None for a clean read,
    or says in plain words what was not analysed."""

    def __init__(self, fh: BinaryIO, readable_link_types: Collection[int]) -> None:
        self._fh = fh
        self._readable = readable_link_types
        self._complete = 0
        self._unreadable = 0
        self._untimed = 0
        self._bytes_read = 0
        self._damage: str | None = None

    def __iter__(self) -> Iterator[RawFrame]:
        """Every complete frame whose link type is readable, in file order."""
        frames = (_pcapng_frames(self._fh) if _is_pcapng(self._fh)
                  else _pcap_frames(self._fh, *_pcap_header(self._fh)))
        try:
            for frame in frames:
                self._complete += 1
                self._bytes_read = self._fh.tell()
                if frame is None:
                    self._untimed += 1
                elif frame.link_type in self._readable:
                    yield frame
                else:
                    self._unreadable += 1
        except _Damaged as damage:
            self._damage = str(damage)

    @property
    def note(self) -> str | None:
        parts = []
        if self._damage is not None:
            size = os.fstat(self._fh.fileno()).st_size
            percent = self._bytes_read * 1000 // size / 10  # rounded down: never "100%"
            parts.append(f"The capture file is incomplete or damaged: after {self._complete} "
                         f"complete packets, {self._damage}. Only the packets before that "
                         f"point were analysed: {self._bytes_read} of the file's {size} bytes "
                         f"({percent}%).")
        if self._unreadable:
            parts.append(f"{self._unreadable} of {self._complete} packets were not analysed: "
                         "they come from a network interface of a type this tool cannot read.")
        if self._untimed:
            parts.append(f"{self._untimed} of {self._complete} packets were not analysed: "
                         "the file stores them without a timestamp.")
        return " ".join(parts) or None
