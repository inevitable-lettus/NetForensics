"""Stage 2 (generic path) — fold decoded packets (`capture.iter_packets`) into one
`Flow` per connection, for the beaconing, port-scan and JA3 detectors.

TCP and UDP over IPv4 or IPv6 (no TCP reassembly — scope is fixed). A flow is
bidirectional: both directions of a conversation fold into one `Flow`, oriented so
`src_ip` is whoever opened it (the initiator). Orienting matters — if server replies
became their own flows, a scanned host would look like a scanner itself.

TLS: the initiator's first non-empty TCP payload is read once as a possible
ClientHello (`tls_client_hello`); when it is one, the flow carries its JA3 in
`Features.tls`. A ClientHello split over several segments is missed (no reassembly).

TCP splits into a new flow when a fresh SYN reappears. A SYN with the same sequence
number is the same attempt sent again (nobody answered) or recorded twice, so it stays in
its flow; counting it as a new connection hides a beacon's rhythm and invents refusals.

When the start of a TCP connection was not captured, who opened it is inferred: a SYN-ACK
comes from the contacted side, and otherwise the lower port is taken as the server's.
If the contacted side acknowledges such a connection, it was already open when the capture
started (`Features.already_open`): an idle one shows nothing but empty keep-alives.

Known limitation: a UDP conversation that reuses one 5-tuple stays one flow
(no idle timeout), and its first speaker is always taken as the initiator.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from backend.models import Features, Flow, TlsFeatures
from backend.parse.capture import Packet, iter_packets
from backend.parse.tls_client_hello import ja3_hash, ja3_string, parse_client_hello

_Endpoint = tuple[str, int]
_FlowKey = tuple[_Endpoint, _Endpoint, str]


@dataclass
class _OpenFlow:
    """Mutable accumulator while a flow is still receiving packets."""

    first: Packet
    initiator: _Endpoint
    contacted: _Endpoint
    last_timestamp: datetime
    packet_count: int = 0
    byte_count: int = 0
    answered: bool = False
    replied_with_data: bool = False
    opening_captured: bool = False
    confirmed_open: bool = False
    tls: TlsFeatures | None = None
    client_payload_seen: bool = False

    def add(self, packet: Packet) -> None:
        self.last_timestamp = max(self.last_timestamp, packet.timestamp)
        self.packet_count += 1
        self.byte_count += packet.size_bytes
        self.opening_captured = (self.opening_captured or packet.opens_connection
                                 or packet.accepts_connection)
        if not self._from_initiator(packet):
            self.replied_with_data = self.replied_with_data or packet.carries_data
            self.answered = (self.answered or packet.accepts_connection
                             or self.replied_with_data)
            self.confirmed_open = self.confirmed_open or packet.confirms_open_connection
        elif packet.payload and not self.client_payload_seen:
            self.client_payload_seen = True
            self.tls = _tls_features(packet.payload)

    def _from_initiator(self, packet: Packet) -> bool:
        return (packet.src_ip, packet.src_port) == self.initiator

    @property
    def already_open(self) -> bool:
        """The connection was open before the capture started."""
        return self.confirmed_open and not self.opening_captured

    def is_repeated_by(self, packet: Packet) -> bool:
        """`packet` is this flow's own opening SYN again, not a new connection."""
        return (self.first.opens_connection and self._from_initiator(packet)
                and packet.tcp_sequence == self.first.tcp_sequence)


def _tls_features(payload: bytes) -> TlsFeatures | None:
    """JA3 of the client's first payload, or None when it is not a ClientHello."""
    hello = parse_client_hello(payload)
    if hello is None:
        return None
    text = ja3_string(hello)
    return TlsFeatures(ja3=ja3_hash(text), ja3_string=text, server_name=hello.server_name)


def _flow_key(packet: Packet) -> _FlowKey:
    """Direction-independent key: both directions of a conversation share it."""
    endpoints = sorted([(packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port)])
    return endpoints[0], endpoints[1], packet.protocol


def _is_reply(packet: Packet) -> bool:
    """True when a flow's first captured packet was sent by the contacted side. Only a TCP
    packet with ACK set can be: it answers something the capture did not record."""
    if packet.accepts_connection:
        return True
    return packet.acknowledges and packet.src_port < packet.dst_port


def _begin(packet: Packet) -> _OpenFlow:
    sender, receiver = (packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port)
    initiator, contacted = ((receiver, sender) if _is_reply(packet) else (sender, receiver))
    open_flow = _OpenFlow(packet, initiator, contacted, last_timestamp=packet.timestamp)
    open_flow.add(packet)
    return open_flow


def _to_flow(open_flow: _OpenFlow) -> Flow:
    first = open_flow.first
    return Flow(
        src_ip=open_flow.initiator[0],
        dst_ip=open_flow.contacted[0],
        src_port=open_flow.initiator[1],
        dst_port=open_flow.contacted[1],
        protocol=first.protocol,
        start_time=first.timestamp,
        end_time=open_flow.last_timestamp,
        features=Features(
            packet_count=open_flow.packet_count, byte_count=open_flow.byte_count,
            answered=open_flow.answered or open_flow.already_open,
            replied_with_data=open_flow.replied_with_data,
            already_open=open_flow.already_open, tls=open_flow.tls,
        ),
    )


class FlowBuilder:
    """Accumulates packets into flows; `add` per packet, `flows` once at the end."""

    def __init__(self) -> None:
        self._open: dict[_FlowKey, _OpenFlow] = {}
        self._finished: list[Flow] = []

    def add(self, packet: Packet) -> None:
        key = _flow_key(packet)
        current = self._open.get(key)
        if (current is not None and packet.opens_connection
                and not current.is_repeated_by(packet)):
            self._finished.append(_to_flow(current))
            current = None
        if current is None:
            self._open[key] = _begin(packet)
        else:
            current.add(packet)

    def flows(self) -> list[Flow]:
        """Every flow, ordered by start time."""
        done = self._finished + [_to_flow(open_flow) for open_flow in self._open.values()]
        return sorted(done, key=lambda flow: flow.start_time)


def build_flows(packets: Iterable[Packet]) -> list[Flow]:
    builder = FlowBuilder()
    for packet in packets:
        builder.add(packet)
    return builder.flows()


def parse_flows(pcap_path: str) -> list[Flow]:
    """Parse a capture into connection `Flow`s on its own (tests, tools). The pipeline
    uses `capture_parser.parse_capture`, which builds these and the DNS flows in one read."""
    return build_flows(iter_packets(pcap_path))
