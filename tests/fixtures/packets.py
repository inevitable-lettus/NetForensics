"""dpkt-built raw Ethernet frames for parser / pipeline tests. Separate from
`pcap_builder` because that module is deliberately dependency-free."""

from __future__ import annotations

import struct
from pathlib import Path

import dpkt

_PCAP_GLOBAL_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def _ip(address: str) -> bytes:
    return bytes(int(octet) for octet in address.split("."))


def _frame(src_ip: str, dst_ip: str, proto: int, transport: bytes) -> bytes:
    ip = dpkt.ip.IP(src=_ip(src_ip), dst=_ip(dst_ip), p=proto, data=transport)
    ip.len = len(bytes(ip))
    eth = dpkt.ethernet.Ethernet(
        src=b"\x00" * 6, dst=b"\x11" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=bytes(ip)
    )
    return bytes(eth)


def tcp_frame(
    src_ip: str, dst_ip: str, sport: int, dport: int, flags: int = dpkt.tcp.TH_ACK,
    seq: int = 1,
) -> bytes:
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, seq=seq)
    return _frame(src_ip, dst_ip, dpkt.ip.IP_PROTO_TCP, bytes(tcp))


def syn_frame(src_ip: str, dst_ip: str, sport: int, dport: int, seq: int = 1) -> bytes:
    return tcp_frame(src_ip, dst_ip, sport, dport, flags=dpkt.tcp.TH_SYN, seq=seq)


def udp_frame(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes = b"") -> bytes:
    udp = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    udp.ulen = len(bytes(udp))
    return _frame(src_ip, dst_ip, dpkt.ip.IP_PROTO_UDP, bytes(udp))


def write_timed_pcap(path: Path, packets: list[tuple[float, bytes]],
                     keep_bytes: int = 65535) -> Path:
    """Write a libpcap file where each packet carries its own epoch timestamp —
    needed for timing-based detectors (beaconing, scan windows). `keep_bytes` cuts every
    packet the way a capture with a small snapshot length does."""
    with path.open("wb") as fh:
        fh.write(_PCAP_GLOBAL_HEADER)
        for ts, pkt in packets:
            seconds = int(ts)
            micros = int(round((ts - seconds) * 1_000_000))
            fh.write(struct.pack("<IIII", seconds, micros, len(pkt[:keep_bytes]), len(pkt)))
            fh.write(pkt[:keep_bytes])
    return path


def _vec(data: bytes, length_bytes: int = 2) -> bytes:
    return len(data).to_bytes(length_bytes, "big") + data


def client_hello(
    ciphers: tuple[int, ...] = (2570, 4865, 4866, 49195),
    extensions: tuple[int, ...] = (2570, 0, 23, 65281, 10, 11),
    curves: tuple[int, ...] = (6682, 29, 23, 24),
    point_formats: tuple[int, ...] = (0,),
    server_name: str = "example.com",
    version: int = 0x0303,
) -> bytes:
    """One TLS record holding a ClientHello. Defaults are the dev-notes section 13
    worked example (JA3 d513a2c384da97e772fef72dfe6d8276). Extension bodies are real
    for SNI (0), supported_groups (10) and ec_point_formats (11), empty otherwise."""
    bodies = {
        0: _vec(b"\x00" + _vec(server_name.encode())),
        10: _vec(b"".join(c.to_bytes(2, "big") for c in curves)),
        11: _vec(bytes(point_formats), 1),
    }
    exts = b"".join(e.to_bytes(2, "big") + _vec(bodies.get(e, b"")) for e in extensions)
    body = (version.to_bytes(2, "big") + b"\x42" * 32 + _vec(b"", 1)
            + _vec(b"".join(c.to_bytes(2, "big") for c in ciphers))
            + _vec(b"\x00", 1) + _vec(exts))
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + _vec(handshake)


def tcp_payload_frame(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes,
                      flags: int = dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH) -> bytes:
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, data=payload)
    return _frame(src_ip, dst_ip, dpkt.ip.IP_PROTO_TCP, bytes(tcp))


def ipv6_frame(src_ip: str, dst_ip: str, transport: dpkt.Packet, next_header: int) -> bytes:
    """Ethernet + IPv6 around a built TCP or UDP segment."""
    import socket
    data = bytes(transport)
    ip6 = dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, src_ip),
                       dst=socket.inet_pton(socket.AF_INET6, dst_ip),
                       nxt=next_header, hlim=64, plen=len(data), data=data)
    ip6.v = 6
    eth = dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x11" * 6,
                                 type=dpkt.ethernet.ETH_TYPE_IP6, data=bytes(ip6))
    return bytes(eth)


def write_timed_pcapng(path: Path, packets: list[tuple[float, bytes]], linktype: int = 1) -> Path:
    with path.open("wb") as fh:
        writer = dpkt.pcapng.Writer(fh, linktype=linktype)
        for ts, pkt in packets:
            writer.writepkt(pkt, ts=ts)
    return path
