from __future__ import annotations

from hashlib import sha256

from backend.config import CONFIG
from backend.detectors.dns_exfil import DnsExfilDetector, _is_allowlisted
from backend.models import Severity
from backend.parse.entropy import shannon_entropy
from tests.fixtures.pcap_builder import dns_flow

_CFG = CONFIG.dns_exfil
_LONG_CDN_NAME = "d3ab1c9f8e7d6c5b4a3f2e1d0c9b8a7f6e5-assets-eu-west"


def _hex_names(count: int, length: int = 60) -> list[str]:
    """Different hex-encoded names (dnscat2's shape): 16 symbols, so under 4 bits/char."""
    return [sha256(str(i).encode()).hexdigest()[:length] for i in range(count)]


def _short_names(count: int) -> list[str]:
    return [f"host{i}" for i in range(count)]


def test_allowlist_exact_match():
    assert _is_allowlisted("cloudfront.net", ("cloudfront.net",))


def test_allowlist_subdomain_match():
    assert _is_allowlisted("d3ab1c.cloudfront.net", ("cloudfront.net",))


def test_allowlist_rejects_suffix_collision():
    assert not _is_allowlisted("evilcloudfront.net", ("cloudfront.net",))


def test_allowlist_no_match():
    assert not _is_allowlisted("evil.example.com", ("cloudfront.net",))


def test_allowlist_trailing_dot_and_case():
    assert _is_allowlisted("D3AB1C.CloudFront.Net.", ("cloudfront.net",))


def test_fires_on_high_entropy_tunnel(config):
    names = _hex_names(_CFG.coded_names_threshold)
    (finding,) = DnsExfilDetector(config).run([dns_flow("evil.example.com", names)])
    assert finding.what == "DNS parent domain evil.example.com"
    assert finding.severity == Severity.MEDIUM
    assert f"different coded-looking names {len(names)} (cutoff: at least" in finding.evidence
    assert f"{shannon_entropy(names[0]):.2f} bits/char" in finding.evidence
    assert "ordinary names about" in finding.evidence


def test_hex_names_below_four_bits_fire(config):
    names = _hex_names(_CFG.coded_names_threshold)
    assert all(_CFG.entropy_threshold <= shannon_entropy(name) < 4.0 for name in names)
    assert len(DnsExfilDetector(config).run([dns_flow("t.example.com", names)])) == 1


def test_one_coded_name_short_of_the_cutoff_is_silent(config):
    flow = dns_flow("evil.example.com", _hex_names(_CFG.coded_names_threshold - 1))
    assert DnsExfilDetector(config).run([flow]) == []


def test_coded_names_spread_beyond_the_window_are_silent(config):
    gap = _CFG.window_secs + 1
    flow = dns_flow("evil.example.com", _hex_names(_CFG.distinct_names_threshold), gap_secs=gap)
    assert DnsExfilDetector(config).run([flow]) == []


def test_silent_on_benign_dns(config):
    flow = dns_flow("google.com", ["www"], query_count=3)
    assert DnsExfilDetector(config).run([flow]) == []


def test_one_odd_long_name_repeated_is_silent(config):
    flow = dns_flow("cdn.example.com", [_LONG_CDN_NAME] * 100, gap_secs=0.1)
    assert DnsExfilDetector(config).run([flow]) == []


def test_many_short_names_under_one_parent_are_silent(config):
    flow = dns_flow("busy.example.com", _short_names(_CFG.distinct_names_threshold + 10))
    assert DnsExfilDetector(config).run([flow]) == []


def test_volume_signal_alone_is_medium(config):
    names = [*_short_names(_CFG.distinct_names_threshold), _LONG_CDN_NAME]
    (finding,) = DnsExfilDetector(config).run([dns_flow("evil.example.com", names)])
    assert finding.severity == Severity.MEDIUM
    assert finding.supporting_data["max_distinct_names"] == len(names)
    assert finding.supporting_data["max_coded_names"] < _CFG.coded_names_threshold


def test_both_signals_are_high(config):
    names = _hex_names(max(_CFG.coded_names_threshold, _CFG.distinct_names_threshold))
    (finding,) = DnsExfilDetector(config).run([dns_flow("evil.example.com", names)])
    assert finding.severity == Severity.HIGH


def test_very_long_name_is_shortened_in_the_evidence(config):
    names = _hex_names(_CFG.coded_names_threshold, length=60)
    longest = names[0] + names[1]
    flow = dns_flow("evil.example.com", [*names, longest])
    (finding,) = DnsExfilDetector(config).run([flow])
    assert f"'{longest[:60]}…'" in finding.evidence
    assert longest not in finding.evidence
    assert finding.supporting_data["longest_subdomain"] == longest  # full value is kept


def test_allowlisted_cdn_suppressed(config):
    names = _hex_names(_CFG.distinct_names_threshold)
    detector = DnsExfilDetector(config)
    assert len(detector.run([dns_flow("d3ab1c.example.net", names)])) == 1  # would fire
    assert detector.run([dns_flow("d3ab1c.cloudfront.net", names)]) == []
