"""Single source of truth for thresholds, baselines, and allowlists (CLAUDE.md:
one source of truth — no magic numbers scattered across detectors).

Detector thresholds were set on 2026-12-25 from labelled captures and scored on others
kept aside (docs/evaluation.md). Values marked PROPOSED are still untuned. Detectors
import these constants; they never hard-code numbers.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# --------------------------------------------------------------------------- #
# Detector thresholds
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class DnsExfilConfig:
    # A name is "coded" when it is this long AND this random. 3.5, not 4.2: hex (dnscat2)
    # has 16 symbols, so it can never pass 4.0 bits/char.
    benign_entropy_baseline: float = 2.8  # median of 2,461 benign names
    entropy_threshold: float = 3.5
    subdomain_length_threshold: int = 30
    # Different names under one parent domain in the busiest window. Highest benign value
    # in the tuning captures: 4 coded names; 21 names of any kind with a long one among them.
    coded_names_threshold: int = 10
    distinct_names_threshold: int = 30
    window_secs: int = 60


@dataclass(frozen=True)
class C2BeaconConfig:
    min_connections: int = 20
    # A shorter regular gap is one page load or download opening connections in a burst,
    # not a check-in that waits between calls. With two gaps, both must be this long.
    min_gap_secs: float = 0.25
    # 0.15 tolerates random jitter of about +/-20% on a fixed interval.
    max_coefficient_of_variation: float = 0.15
    # Second timing shape: a check-in that alternates two waits (0.5 s, then 2 s). Its CV is
    # high, but nearly every gap sits at one of two values. Needs more samples, because a
    # few gaps cluster by luck.
    min_connections_two_gaps: int = 100
    min_two_gap_share: float = 0.9
    # "Same" gap or size: within this fraction of the centre value.
    tolerance: float = 0.1
    # Same-size connections are the second, independent signal that raises MEDIUM to HIGH.
    min_same_size_share: float = 0.9
    # More refused or ignored ports than this on one host is a port scan, not a beacon.
    max_distinct_ports: int = 10


@dataclass(frozen=True)
class PortScanConfig:
    # Counted only over fruitless connections (port_scan._is_fruitless). Highest values from
    # ordinary hosts in the development captures: 14 ports, 7 hosts, 16 targets.
    distinct_ports_threshold: int = 20      # different ports on one host
    distinct_hosts_threshold: int = 20      # different hosts on one port
    distinct_targets_threshold: int = 50    # different host-and-port pairs in total
    # Browsers open spare web connections and never use them, so on these ports an
    # accepted but silent connection is not suspicious.
    web_ports: tuple[int, ...] = (80, 443)
    window_secs: int = 60


@dataclass(frozen=True)
class TlsClientConfig:
    # Local copy of the abuse.ch SSLBL JA3 list (scripts/fetch_sslbl.py writes it).
    # Detection never uses the network; a missing file means JA3 is skipped and
    # the case's custody log says so.
    sslbl_cache_path: str = "sample-pcaps/sslbl_ja3.cache"
    sslbl_url: str = "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"
    sslbl_max_bytes: int = 1024 * 1024  # the real list is ~8 KB; refuse anything huge
    # Listed fingerprints (both "Tofsee") that also matched clean machines in our own
    # tests (docs/evaluation.md). They still raise a finding, rated LOW.
    shared_with_clean_software: tuple[str, ...] = (
        "d7150af4514b868defb854db0f62a441",
        "1543a7c46633acf71e8401baccbd0568",
    )


# --------------------------------------------------------------------------- #
# False-positive allowlists (logic.md: human stays in the loop, but suppress noise)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Allowlists:
    # Legitimately high-entropy parent domains (CDNs / cloud) — suppress DNS-exfil FPs.
    dns_parent_domains: tuple[str, ...] = (
        "cloudfront.net",
        "akamaihd.net",
        "googleusercontent.com",
        "amazonaws.com",
    )
    # Legitimately regular timing (heartbeats / keep-alives) — suppress beacon FPs.
    beacon_dst_ips: tuple[str, ...] = ()
    # Address ranges (CIDR) of harmless discovery traffic the beacon detector skips:
    # multicast (SSDP/mDNS announce on a fixed timer, e.g. 239.255.255.250 every 120s)
    # and limited broadcast. Real C2 does not beacon to these.
    beacon_dst_cidrs: tuple[str, ...] = ("224.0.0.0/4", "255.255.255.255/32", "ff00::/8")


# --------------------------------------------------------------------------- #
# Ingest (upload boundary)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class IngestConfig:
    max_upload_bytes: int = 512 * 1024 * 1024   # PROPOSED — reject larger uploads early
    upload_chunk_bytes: int = 1024 * 1024       # streaming write size — never buffer a whole upload


# --------------------------------------------------------------------------- #
# Evidence-integrity layer
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class EvidenceConfig:
    hash_algorithm: str = "blake3"
    hash_chunk_bytes: int = 1024 * 1024     # streaming read size — never load whole pcap
    # RFC 3161 TSA + offline fallback (open risk #1 — must not hard-fail on demo wifi).
    tsa_url: str = "https://freetsa.org/tsr"
    tsa_timeout_secs: int = 5
    allow_offline_fallback: bool = True     # TSA failure -> PENDING + retry, never faked
    # Retry of PENDING seals: attempts per case, exponential backoff between them
    # (base * 2**n, capped). Ingest itself makes one attempt so uploads stay fast.
    tsa_max_reply_bytes: int = 64 * 1024     # real TSA replies are a few KB; refuse floods
    tsa_retry_attempts: int = 3
    tsa_retry_backoff_secs: float = 2.0
    tsa_retry_backoff_max_secs: float = 30.0
    # Batch circuit breaker: after this many consecutive cases find the TSA down,
    # the rest of the run is skipped (left PENDING) instead of waiting on each.
    tsa_batch_stop_after_unavailable: int = 3
    tsa_cert_path: str = "backend/evidence/certs/freetsa_tsa.crt"
    tsa_ca_path: str = "backend/evidence/certs/freetsa_cacert.pem"
    # Local persistence (git-ignored).
    evidence_store_dir: str = "evidence_store"
    db_path: str = "evidence_store/netforensics.sqlite"


# --------------------------------------------------------------------------- #
# Top-level config aggregate
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Config:
    dns_exfil: DnsExfilConfig = field(default_factory=DnsExfilConfig)
    c2_beacon: C2BeaconConfig = field(default_factory=C2BeaconConfig)
    port_scan: PortScanConfig = field(default_factory=PortScanConfig)
    tls_client: TlsClientConfig = field(default_factory=TlsClientConfig)
    allowlists: Allowlists = field(default_factory=Allowlists)
    ingest: IngestConfig = field(default_factory=IngestConfig)
    evidence: EvidenceConfig = field(default_factory=EvidenceConfig)


# Default singleton — import this. Construct a fresh Config(...) in tests to override.
CONFIG = Config()
