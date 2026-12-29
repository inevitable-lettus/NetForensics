"""Decode each frame of a capture to the TCP/UDP fields the parsers need. The one place
that knows link layers; `capture_file` knows the file formats.

Link layers: Ethernet (incl. 802.1Q VLAN), Linux cooked capture (SLL) and raw IP.
Network: IPv4 and IPv6. Transport: TCP and UDP. Anything else is skipped, not
raised: bulk-parse noise is not a boundary error (upload validation is).
"""

from __future__ import annotations

import socket
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime

import dpkt

from backend.parse.capture_file import CaptureFile, RawFrame, first_link_type

_LINK_ETHERNET = 1
_LINK_SLL = 113
_LINK_RAW = frozenset({12, 14, 101})       # DLT_RAW (OS variants) and LINKTYPE_RAW
_LINK_IPV4, _LINK_IPV6 = 228, 229
SUPPORTED_LINK_TYPES = frozenset({_LINK_ETHERNET, _LINK_SLL, _LINK_IPV4, _LINK_IPV6} | _LINK_RAW)


@dataclass(frozen=True)
class Packet:
    """One decoded TCP or UDP packet."""

    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str            # "tcp" | "udp"
    size_bytes: int          # full length on the network, even if the capture kept less
    payload: bytes           # transport payload (TCP data or UDP data)
    tcp_flags: int = 0       # 0 for UDP
    tcp_sequence: int = 0    # 0 for UDP
    carries_data: bool = False  # data was sent, even if the capture kept only headers

    @property
    def opens_connection(self) -> bool:
        """TCP SYN without ACK: the first packet of a handshake."""
        return bool(self.tcp_flags & dpkt.tcp.TH_SYN) and not self.tcp_flags & dpkt.tcp.TH_ACK

    @property
    def accepts_connection(self) -> bool:
        """TCP SYN with ACK: the contacted port is open and took the connection."""
        both = dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK
        return self.tcp_flags & both == both

    @property
    def acknowledges(self) -> bool:
        """TCP ACK: every packet of a conversation except its very first."""
        return bool(self.tcp_flags & dpkt.tcp.TH_ACK)

    @property
    def confirms_open_connection(self) -> bool:
        """TCP ACK without SYN or RST. A machine that does not have the connection answers
        a stray packet with a reset, so only one that has it open sends this."""
        others = dpkt.tcp.TH_SYN | dpkt.tcp.TH_RST
        return self.acknowledges and not self.tcp_flags & others


def _ip_layer(link_type: int, buf: bytes) -> object | None:
    """The IPv4/IPv6 layer of one frame for the capture's link type, or None."""
    try:
        if link_type == _LINK_ETHERNET:
            return dpkt.ethernet.Ethernet(buf).data
        if link_type == _LINK_SLL:
            return dpkt.sll.SLL(buf).data
        if link_type in _LINK_RAW or link_type == _LINK_IPV4:
            return dpkt.ip.IP(buf) if buf[:1] and buf[0] >> 4 == 4 else dpkt.ip6.IP6(buf)
        if link_type == _LINK_IPV6:
            return dpkt.ip6.IP6(buf)
    except (dpkt.dpkt.UnpackError, IndexError, ValueError, AttributeError):
        return None  # AttributeError: dpkt's own bug on some malformed IPv6 extension headers
    return None


def _addresses(ip: object) -> tuple[str, str] | None:
    if isinstance(ip, dpkt.ip.IP):
        return socket.inet_ntop(socket.AF_INET, ip.src), socket.inet_ntop(socket.AF_INET, ip.dst)
    if isinstance(ip, dpkt.ip6.IP6):
        return socket.inet_ntop(socket.AF_INET6, ip.src), socket.inet_ntop(socket.AF_INET6, ip.dst)
    return None


def _declared_data_length(ip: dpkt.ip.IP | dpkt.ip6.IP6, segment: object) -> int:
    """Transport data bytes according to the IP header. A capture taken with a small
    snapshot length drops the data itself, but the header still says it was there."""
    header = segment.off * 4 if isinstance(segment, dpkt.tcp.TCP) else segment.__hdr_len__
    if isinstance(ip, dpkt.ip.IP):
        return ip.len - ip.hl * 4 - header
    extensions = sum(len(extension) for extension in ip.all_extension_headers)
    return ip.plen - extensions - header


def decode_frame(frame: RawFrame) -> Packet | None:
    """One raw frame -> `Packet`, or None when it is not IPv4/IPv6 TCP/UDP."""
    ip = _ip_layer(frame.link_type, frame.data)
    addresses = _addresses(ip)
    if addresses is None:
        return None
    segment = ip.data
    if isinstance(segment, dpkt.tcp.TCP):
        protocol, flags, sequence = "tcp", segment.flags, segment.seq
    elif isinstance(segment, dpkt.udp.UDP):
        protocol, flags, sequence = "udp", 0, 0
    else:
        return None
    payload = bytes(segment.data)
    return Packet(
        timestamp=frame.timestamp,
        src_ip=addresses[0], dst_ip=addresses[1],
        src_port=segment.sport, dst_port=segment.dport,
        protocol=protocol, size_bytes=frame.wire_length, payload=payload,
        tcp_flags=flags, tcp_sequence=sequence,
        carries_data=bool(payload) or _declared_data_length(ip, segment) > 0,
    )


def link_type_of(capture_path: str) -> int:
    """The capture's first link type. Raises ValueError on a malformed header."""
    with open(capture_path, "rb") as fh:
        return first_link_type(fh)


class PacketReader:
    """Every TCP/UDP packet in the capture, in file order, in one read of the file.
    After iterating, `note` says what could not be analysed (None: nothing)."""

    def __init__(self, capture_path: str) -> None:
        self._path = capture_path
        self.note: str | None = None

    def __iter__(self) -> Iterator[Packet]:
        with open(self._path, "rb") as fh:
            capture = CaptureFile(fh, SUPPORTED_LINK_TYPES)
            for frame in capture:
                packet = decode_frame(frame)
                if packet is not None:
                    yield packet
            self.note = capture.note


def iter_packets(capture_path: str) -> Iterator[Packet]:
    """The packets alone, for callers that do not report on the capture (tests, tools)."""
    return iter(PacketReader(capture_path))
