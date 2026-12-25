"""Read a capture file once and decode each frame to the TCP/UDP fields the parsers
need. The one place that knows file formats and link layers.

Formats: classic libpcap and pcapng (first interface's link type; dpkt reads one).
Link layers: Ethernet (incl. 802.1Q VLAN), Linux cooked capture (SLL) and raw IP.
Network: IPv4 and IPv6. Transport: TCP and UDP. Anything else is skipped, not
raised: bulk-parse noise is not a boundary error (upload validation is).
"""

from __future__ import annotations

import socket
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import BinaryIO

import dpkt

_PCAPNG_MAGIC = bytes.fromhex("0a0d0d0a")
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
    size_bytes: int          # captured frame length
    payload: bytes           # transport payload (TCP data or UDP data)
    tcp_flags: int = 0       # 0 for UDP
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
    except (dpkt.dpkt.UnpackError, IndexError, ValueError):
        return None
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


def decode_frame(link_type: int, ts: float, buf: bytes) -> Packet | None:
    """One raw frame -> `Packet`, or None when it is not IPv4/IPv6 TCP/UDP."""
    ip = _ip_layer(link_type, buf)
    addresses = _addresses(ip)
    if addresses is None:
        return None
    segment = ip.data
    if isinstance(segment, dpkt.tcp.TCP):
        protocol, flags = "tcp", segment.flags
    elif isinstance(segment, dpkt.udp.UDP):
        protocol, flags = "udp", 0
    else:
        return None
    payload = bytes(segment.data)
    return Packet(
        timestamp=datetime.fromtimestamp(ts, tz=timezone.utc),
        src_ip=addresses[0], dst_ip=addresses[1],
        src_port=segment.sport, dst_port=segment.dport,
        protocol=protocol, size_bytes=len(buf), payload=payload, tcp_flags=flags,
        carries_data=bool(payload) or _declared_data_length(ip, segment) > 0,
    )


def _reader(fh: BinaryIO) -> dpkt.pcap.Reader | dpkt.pcapng.Reader:
    magic = fh.read(4)
    fh.seek(0)
    if magic == _PCAPNG_MAGIC:
        return dpkt.pcapng.Reader(fh)
    return dpkt.pcap.Reader(fh)


def link_type_of(capture_path: str) -> int:
    """The capture's link type. Raises ValueError (from dpkt) on a malformed header."""
    with open(capture_path, "rb") as fh:
        return _reader(fh).datalink()


def iter_packets(capture_path: str) -> Iterator[Packet]:
    """Every TCP/UDP packet in the capture, in file order. One read of the file."""
    with open(capture_path, "rb") as fh:
        reader = _reader(fh)
        link_type = reader.datalink()
        for ts, buf in reader:
            packet = decode_frame(link_type, ts, buf)
            if packet is not None:
                yield packet
