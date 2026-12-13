"""Upload boundary check — fail loudly on anything that is not a capture this tool can
read, before it is sealed or parsed (CLAUDE.md: validate inputs at boundaries).

Accepted: classic libpcap (either byte order, micro- or nanosecond timestamps) and
pcapng, with a link layer the parser decodes (`capture.SUPPORTED_LINK_TYPES`).
"""

from __future__ import annotations

from pathlib import Path

from backend.parse.capture import SUPPORTED_LINK_TYPES, link_type_of

# libpcap magic numbers: little/big endian, microsecond and nanosecond variants.
_PCAP_MAGICS = frozenset(
    {
        bytes.fromhex("d4c3b2a1"),
        bytes.fromhex("a1b2c3d4"),
        bytes.fromhex("4d3cb2a1"),
        bytes.fromhex("a1b23c4d"),
    }
)
_PCAPNG_MAGIC = bytes.fromhex("0a0d0d0a")
_PCAPNG_BYTE_ORDER = frozenset({bytes.fromhex("1a2b3c4d"), bytes.fromhex("4d3c2b1a")})
_PCAP_GLOBAL_HEADER_BYTES = 24


class InvalidCaptureError(ValueError):
    """The uploaded file is not a capture this tool can analyse."""


def _has_capture_header(header: bytes) -> bool:
    if header[:4] == _PCAPNG_MAGIC:
        return header[8:12] in _PCAPNG_BYTE_ORDER
    return len(header) >= _PCAP_GLOBAL_HEADER_BYTES and header[:4] in _PCAP_MAGICS


def validate_pcap_file(path: Path) -> None:
    """Raise `InvalidCaptureError` unless `path` is a pcap or pcapng capture whose link
    layer the parser can decode."""
    with path.open("rb") as fh:
        header = fh.read(_PCAP_GLOBAL_HEADER_BYTES)
    if not _has_capture_header(header):
        raise InvalidCaptureError(
            "File is not a pcap or pcapng capture (bad or missing header).")
    try:
        link_type = link_type_of(str(path))
    except (ValueError, EOFError) as error:
        raise InvalidCaptureError(f"Capture header could not be read: {error}") from error
    if link_type not in SUPPORTED_LINK_TYPES:
        raise InvalidCaptureError(
            f"Link type {link_type} is not supported (Ethernet, Linux cooked capture and "
            "raw IP are).")
