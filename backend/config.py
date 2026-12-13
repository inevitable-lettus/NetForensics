"""Single source of truth for thresholds, baselines, and allowlists (CLAUDE.md:
one source of truth — no magic numbers scattered across detectors).

Values marked PROPOSED are starting points to tune against real captures
(Phase 4). Values from the solution proposal (DNS entropy baselines) are kept
as-is. Detectors import these constants; they never hard-code numbers.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# --------------------------------------------------------------------------- #
# Detector thresholds
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class DnsExfilConfig:
    benign_entropy_baseline: float = 2.5    # benign subdomains sit near here
    entropy_threshold: float = 4.2          # encoded data reaches ~4.2+
    subdomain_length_threshold: int = 30    # PROPOSED — long subdomains signal tunneling
    query_rate_threshold: int = 50          # PROPOSED — queries to one parent per 60s window
    query_rate_window_secs: int = 60


@dataclass(frozen=True)
class C2BeaconConfig:
    min_connections: int = 10               # PROPOSED — need enough samples to call regularity
    max_coefficient_of_variation: float = 0.1  # PROPOSED — CV below this = robotic regularity


@dataclass(frozen=True)
class PortScanConfig:
    distinct_ports_threshold: int = 100     # PROPOSED — fan-out cutoff for one source
    distinct_hosts_threshold: int = 10      # PROPOSED
    window_secs: int = 10                   # PROPOSED — time window for fan-out


@dataclass(frozen=True)
class TlsClientConfig:
    # Local copy of the abuse.ch SSLBL JA3 list (scripts/fetch_sslbl.py writes it).
    # Detection never uses the network; a missing file means JA3 is skipped and
    # the case's custody log says so.
    sslbl_cache_path: str = "sample-pcaps/sslbl_ja3.cache"
    sslbl_url: str = "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"
    sslbl_max_bytes: int = 1024 * 1024  # the real list is ~8 KB; refuse anything huge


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
    beacon_dst_cidrs: tuple[str, ...] = ("224.0.0.0/4", "255.255.255.255/32")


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
