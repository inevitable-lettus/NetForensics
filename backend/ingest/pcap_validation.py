"""Upload boundary check — fail loudly on anything that is not a capture this tool can
read, before it is sealed or parsed (CLAUDE.md: validate inputs at boundaries).

Accepted: classic libpcap (either byte order, micro- or nanosecond timestamps) and
pcapng, with a link layer the parser decodes (`capture.SUPPORTED_LINK_TYPES`).
"""

from __future__ import annotations

from pathlib import Path

from backend.parse.capture import SUPPORTED_LINK_TYPES, link_type_of
from backend.parse.capture_file import PCAP_MAGICS, PCAPNG_BYTE_ORDERS, PCAPNG_MAGIC

_PCAP_GLOBAL_HEADER_BYTES = 24


class InvalidCaptureError(ValueError):
    """The uploaded file is not a capture this tool can analyse."""


def _has_capture_header(header: bytes) -> bool:
    if header[:4] == PCAPNG_MAGIC:
        return header[8:12] in PCAPNG_BYTE_ORDERS
    return len(header) >= _PCAP_GLOBAL_HEADER_BYTES and header[:4] in PCAP_MAGICS


def validate_pcap_file(path: Path) -> None:
    """Raise `InvalidCaptureError` unless `path` is a pcap or pcapng capture whose link
    layer the parser can decode. A capture cut off after its header is accepted: the
    parser analyses what is there and the case says it was incomplete."""
    with path.open("rb") as fh:
        header = fh.read(_PCAP_GLOBAL_HEADER_BYTES)
    if not _has_capture_header(header):
        raise InvalidCaptureError(
            "File is not a pcap or pcapng capture (bad or missing header).")
    try:
        link_type = link_type_of(str(path))
    except ValueError as error:
        raise InvalidCaptureError(f"Capture header could not be read: {error}") from error
    if link_type not in SUPPORTED_LINK_TYPES:
        raise InvalidCaptureError(
            f"Link type {link_type} is not supported (Ethernet, Linux cooked capture and "
            "raw IP are).")
