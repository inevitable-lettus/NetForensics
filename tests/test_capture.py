from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import dpkt

from backend.parse.capture import decode_frame, iter_packets
from backend.parse.capture_file import RawFrame
from backend.parse.capture_parser import parse_capture
from backend.parse.dns_parser import parse_dns_flows
from backend.parse.flow_parser import parse_flows
from tests.fixtures.packets import (
    _frame,
    ipv6_frame,
    syn_frame,
    udp_frame,
    write_timed_pcap,
    write_timed_pcapng,
)

V6_CLIENT, V6_SERVER = "2001:db8::5", "2001:db8::443"


def _raw(link_type: int, data: bytes) -> RawFrame:
    return RawFrame(link_type, datetime(2026, 1, 1, tzinfo=timezone.utc), data, len(data))


def _v6_syn(sport: int = 40000) -> bytes:
    tcp = dpkt.tcp.TCP(sport=sport, dport=443, flags=dpkt.tcp.TH_SYN)
    return ipv6_frame(V6_CLIENT, V6_SERVER, tcp, dpkt.ip.IP_PROTO_TCP)


def _dns_query_payload(name: str) -> bytes:
    dns = dpkt.dns.DNS(op=dpkt.dns.DNS_QUERY, rd=1)
    dns.qd = [dpkt.dns.DNS.Q(name=name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)]
    return bytes(dns)


def test_ipv6_tcp_is_decoded_with_text_addresses():
    packet = decode_frame(_raw(1, _v6_syn()))
    assert (packet.src_ip, packet.dst_ip, packet.dst_port) == (V6_CLIENT, V6_SERVER, 443)
    assert packet.opens_connection


def test_ipv6_dns_query_becomes_a_dns_flow(tmp_path: Path):
    udp = dpkt.udp.UDP(sport=5353, dport=53, data=_dns_query_payload("abc.example.com"))
    udp.ulen = len(bytes(udp))
    frame = ipv6_frame(V6_CLIENT, "2001:db8::53", udp, dpkt.ip.IP_PROTO_UDP)
    (flow,) = parse_dns_flows(str(write_timed_pcap(tmp_path / "v6.pcap", [(1.0, frame)])))
    assert flow.src_ip == V6_CLIENT and flow.features.dns.parent_domain == "example.com"


def test_pcapng_gives_the_same_flows_as_pcap(tmp_path: Path):
    packets = [(1_700_000_000.0 + i, syn_frame("10.0.0.5", "10.0.0.9", 40000 + i, 80))
               for i in range(3)] + [(1_700_000_010.0, _v6_syn())]
    from_pcap = parse_flows(str(write_timed_pcap(tmp_path / "a.pcap", packets)))
    from_pcapng = parse_flows(str(write_timed_pcapng(tmp_path / "a.pcapng", packets)))
    assert [(f.src_ip, f.dst_ip, f.src_port) for f in from_pcap] == \
           [(f.src_ip, f.dst_ip, f.src_port) for f in from_pcapng]
    assert len(from_pcapng) == 4


def test_raw_ip_link_type_is_decoded(tmp_path: Path):
    ip_only = bytes(dpkt.ethernet.Ethernet(syn_frame("10.0.0.5", "10.0.0.9", 1, 2)).data)
    pcap = write_timed_pcapng(tmp_path / "raw.pcapng", [(1.0, ip_only)], linktype=101)
    (packet,) = list(iter_packets(str(pcap)))
    assert packet.src_ip == "10.0.0.5"


def test_linux_cooked_capture_is_decoded(tmp_path: Path):
    ip_only = bytes(dpkt.ethernet.Ethernet(syn_frame("10.0.0.5", "10.0.0.9", 1, 2)).data)
    sll = dpkt.sll.SLL(type=0, hrd=1, hlen=6, hdr=b"\x00" * 8, ethtype=0x0800, data=ip_only)
    pcap = write_timed_pcapng(tmp_path / "sll.pcapng", [(1.0, bytes(sll))], linktype=113)
    (packet,) = list(iter_packets(str(pcap)))
    assert packet.dst_ip == "10.0.0.9"


def test_non_ip_and_non_tcp_udp_frames_are_skipped():
    icmp = _frame("10.0.0.5", "10.0.0.9", dpkt.ip.IP_PROTO_ICMP, bytes(dpkt.icmp.ICMP()))
    assert decode_frame(_raw(1, icmp)) is None
    assert decode_frame(_raw(1, b"\x00" * 10)) is None
    assert decode_frame(_raw(999, syn_frame("10.0.0.5", "10.0.0.9", 1, 2))) is None


def test_single_pass_matches_the_separate_parsers(tmp_path: Path):
    packets = [(1_700_000_000.0 + i, udp_frame("10.0.0.5", "10.0.0.2", 40000, 53,
                                               _dns_query_payload(f"q{i}.example.com")))
               for i in range(4)]
    packets += [(1_700_000_005.0, syn_frame("10.0.0.5", "10.0.0.9", 50000, 443))]
    pcap = str(write_timed_pcap(tmp_path / "mix.pcap", packets))
    parsed = parse_capture(pcap)
    assert parsed.flows == parse_flows(pcap)
    assert parsed.dns_flows == parse_dns_flows(pcap)


def test_capture_is_read_once(tmp_path: Path, monkeypatch):
    import builtins
    pcap = str(write_timed_pcap(tmp_path / "one.pcap",
                                [(1.0, syn_frame("10.0.0.5", "10.0.0.9", 1, 2))]))
    opened: list[str] = []
    real_open = builtins.open

    def counting_open(file, *args, **kwargs):
        if str(file) == pcap:
            opened.append(str(file))
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", counting_open)
    parse_capture(pcap)
    assert len(opened) == 1
