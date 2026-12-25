"""Stage 2 (DNS path) — turn decoded packets into `Flow`+`DnsFeatures`,
grouped by (src_ip, parent_domain) so the DNS-exfil detector sees accumulated
query volume per host-per-parent, not one fragment per request/response pair.

UDP/53 only for v1 — DNS tunneling/exfil is overwhelmingly UDP; TCP/53 (zone
transfers, oversized responses) is out of scope for this detector.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable, Iterator
from datetime import datetime

import dpkt

from backend.models import DnsFeatures, DnsName, Features, Flow
from backend.parse.capture import Packet, iter_packets
from backend.parse.entropy import shannon_entropy

DnsQuery = tuple[datetime, str, str, str]  # (timestamp, src_ip, dst_ip, query_name)


_DNS_HEADER_LEN = 12
_QUESTION_TAIL_LEN = 4  # QTYPE + QCLASS after each name


def _questions_lossless(payload: bytes) -> list[str]:
    """Read question names straight from the DNS wire format instead of failing.
    Fallback for names dpkt rejects because a label is not valid UTF-8 (e.g. iodine's
    Latin-1 padding). Each bad byte is kept as a lone surrogate (`surrogateescape`), so
    `name.encode("utf-8", "surrogateescape")` gives the raw label bytes back exactly;
    `_build_dns_flow` measures those bytes and shows the label with `\\xNN` escapes.

    Questions only, uncompressed only: a compression pointer or a truncated packet ends
    the read and returns the names parsed so far."""
    if len(payload) < _DNS_HEADER_LEN:
        return []
    question_count = struct.unpack("!H", payload[4:6])[0]
    names: list[str] = []
    offset = _DNS_HEADER_LEN
    for _ in range(question_count):
        labels: list[bytes] = []
        while True:
            if offset >= len(payload):
                return names
            length = payload[offset]
            offset += 1
            if length == 0:
                break
            if length & 0xC0:
                return names
            labels.append(payload[offset : offset + length])
            offset += length
        names.append(b".".join(labels).decode("utf-8", errors="surrogateescape"))
        offset += _QUESTION_TAIL_LEN
    return names


def _printable(text: str) -> str:
    """Show a name that may hold surrogate-kept bytes with `\\xNN` escapes. The surrogates
    live only inside the parser: anything stored, printed or used as a key goes through
    this first, since a lone surrogate cannot be encoded (SQLite, stdout)."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


def _query_names(payload: bytes) -> list[str]:
    """Question names in one DNS payload; [] when it is not parseable DNS at all."""
    try:
        return [question.name for question in dpkt.dns.DNS(payload).qd]
    except UnicodeDecodeError:
        return _questions_lossless(payload)
    except dpkt.dpkt.UnpackError:
        return []


def dns_queries(packet: Packet) -> list[DnsQuery]:
    """The DNS queries in one packet (UDP, destination port 53); [] otherwise.
    Malformed DNS is skipped, not raised (bulk-parse noise)."""
    if packet.protocol != "udp" or packet.dst_port != 53:
        return []
    return [(packet.timestamp, packet.src_ip, packet.dst_ip, name)
            for name in _query_names(packet.payload)]


def _iter_dns_queries(pcap_path: str) -> Iterator[DnsQuery]:
    """Every DNS query in a capture, read on its own (tests and tools)."""
    for packet in iter_packets(pcap_path):
        yield from dns_queries(packet)


# Second-level labels that country registries sell names under ("example.co.uk").
_REGISTRY_SECOND_LEVEL = frozenset({"ac", "co", "com", "edu", "gov", "net", "org"})


def _parent_label_count(labels: list[str]) -> int:
    """How many trailing labels form the registered domain: 3 under "co.uk"-style
    country suffixes, otherwise 2."""
    country_suffix = len(labels[-1]) == 2 and labels[-2] in _REGISTRY_SECOND_LEVEL
    return 3 if country_suffix else 2


def _split_domain(name: str) -> tuple[str, str]:
    """Split a DNS query name into (parent_domain, subdomain):
    "a8f3.evil.example.com" -> ("example.com", "a8f3.evil"), and
    "www.example.co.uk" -> ("example.co.uk", "www").

    A short rule, not the full public-suffix list: rarer suffixes ("github.io",
    "kawasaki.jp") are still treated as the parent domain.
    """
    name = name.rstrip(".").lower()
    labels = name.split(".")
    if len(labels) <= 2:
        return name, ""
    keep = _parent_label_count(labels)
    return ".".join(labels[-keep:]), ".".join(labels[:-keep])


def _group_dns_queries(
    records: Iterable[DnsQuery],
) -> dict[tuple[str, str], list[tuple[datetime, str, str]]]:
    """Bucket (timestamp, src_ip, dst_ip, query_name) records by (src_ip,
    parent_domain) — the unit the DNS-exfil detector reasons about: one host's
    query behavior against one parent domain."""
    groups: dict[tuple[str, str], list[tuple[datetime, str, str]]] = {}
    for timestamp, src_ip, dst_ip, qname in records:
        parent, subdomain = _split_domain(qname)
        parent = _printable(parent)
        groups.setdefault((src_ip, parent), []).append((timestamp, dst_ip, subdomain))
    return groups


def _measured_name(timestamp: datetime, subdomain: str) -> DnsName:
    """Shown with \\xNN escapes so evidence stays printable; measured on the raw bytes."""
    raw = subdomain.encode("utf-8", "surrogateescape")
    return DnsName(timestamp, _printable(subdomain), len(raw), shannon_entropy(raw))


def _build_dns_flow(
    src_ip: str, parent: str, entries: list[tuple[datetime, str, str]]
) -> Flow:
    """Turn one (src_ip, parent_domain) group into a `Flow`.

    Known modeling compromise: a "flow" here aggregates many real UDP
    query/response pairs, not one 5-tuple connection, so `src_port` is a
    sentinel (0) and `dst_ip` is taken from the first query in the group —
    neither is read by the DNS-exfil detector.
    """
    timestamps = [ts for ts, _, _ in entries]
    dst_ip = entries[0][1]
    # Apex queries (no subdomain) count as queries but carry no name to measure.
    names = tuple(_measured_name(ts, sub) for ts, _, sub in entries if sub)
    dns = DnsFeatures(parent_domain=parent, names=names, query_count=len(entries))
    return Flow(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=0,
        dst_port=53,
        protocol="udp",
        start_time=min(timestamps),
        end_time=max(timestamps),
        features=Features(packet_count=len(entries), byte_count=0, dns=dns),
    )


def build_dns_flows(queries: Iterable[DnsQuery]) -> list[Flow]:
    """One `Flow` per (src_ip, parent_domain), ready for `DnsExfilDetector.run`."""
    groups = _group_dns_queries(queries)
    return [_build_dns_flow(src_ip, parent, entries) for (src_ip, parent), entries in groups.items()]


def parse_dns_flows(pcap_path: str) -> list[Flow]:
    """A capture's DNS flows on their own (tests, tools); the pipeline uses
    `capture_parser.parse_capture`."""
    return build_dns_flows(_iter_dns_queries(pcap_path))
