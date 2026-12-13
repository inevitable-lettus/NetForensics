"""Stage 2 entry point: read the capture ONCE and build both flow views from that one
pass (CLAUDE.md: single pass over large captures).

    connection flows -> C2 beacon, port scan, JA3
    DNS flows        -> DNS exfiltration
"""

from __future__ import annotations

from dataclasses import dataclass

from backend.models import Flow
from backend.parse.capture import iter_packets
from backend.parse.dns_parser import DnsQuery, build_dns_flows, dns_queries
from backend.parse.flow_parser import FlowBuilder


@dataclass(frozen=True)
class ParsedCapture:
    flows: list[Flow]
    dns_flows: list[Flow]


def parse_capture(capture_path: str) -> ParsedCapture:
    """Decode every packet once; feed it to the flow builder and the DNS collector."""
    builder = FlowBuilder()
    queries: list[DnsQuery] = []
    for packet in iter_packets(capture_path):
        builder.add(packet)
        queries.extend(dns_queries(packet))
    return ParsedCapture(flows=builder.flows(), dns_flows=build_dns_flows(queries))
