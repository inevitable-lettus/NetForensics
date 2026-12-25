"""DNS-exfiltration detector — flags a host that asks for many different long, random
names under one parent domain, the way data smuggled out inside DNS queries looks.

Two signals over the busiest window (docs/logic.md §1): distinct coded-looking names
(long and random), and distinct names of any kind when at least one is long. Counting
names, not judging one name, is what separates a tunnel from a CDN's odd hostname.
Thresholds come from `Config.dns_exfil` — never hard-coded here.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from backend.config import DnsExfilConfig
from backend.detectors.base import Detector
from backend.detectors.evidence import Cutoff, Measurement, evidence_sentence, plain_number
from backend.detectors.windows import peak_distinct
from backend.models import DnsFeatures, DnsName, Finding, Flow, Severity


def _is_allowlisted(domain: str, allowlist: tuple[str, ...]) -> bool:
    """True if `domain` is, or is a subdomain of, an entry in `allowlist`.

    Suffix match anchored on a dot boundary — "evilcloudfront.net" must NOT
    match allowlist entry "cloudfront.net".
    """
    domain = domain.lower().rstrip(".")
    return any(domain == entry or domain.endswith("." + entry) for entry in allowlist)


@dataclass(frozen=True)
class _NameCounts:
    """What the rule measures for one host and one parent domain."""

    coded: int            # distinct long-and-random names, busiest window
    distinct: int         # distinct names of any kind, busiest window
    longest: DnsName


_SHOWN_NAME_CHARS = 60  # a tunnel name can run to 250 bytes; evidence shows its start


def _shortened(text: str) -> str:
    return text if len(text) <= _SHOWN_NAME_CHARS else f"{text[:_SHOWN_NAME_CHARS]}…"


def _is_coded(name: DnsName, cfg: DnsExfilConfig) -> bool:
    return (name.length >= cfg.subdomain_length_threshold
            and name.entropy >= cfg.entropy_threshold)


def _peak_names(names: Iterable[DnsName], window_secs: int) -> int:
    return peak_distinct([(name.timestamp, name.text) for name in names], window_secs)


def _count_names(dns: DnsFeatures, cfg: DnsExfilConfig) -> _NameCounts:
    return _NameCounts(
        coded=_peak_names((n for n in dns.names if _is_coded(n, cfg)), cfg.window_secs),
        distinct=_peak_names(dns.names, cfg.window_secs),
        longest=max(dns.names, key=lambda name: name.length),
    )


class DnsExfilDetector(Detector):
    name = "dns_exfil"

    def run(self, flows: Sequence[Flow]) -> list[Finding]:
        allowlist = self.config.allowlists.dns_parent_domains
        findings: list[Finding] = []
        for flow in flows:
            dns = flow.features.dns
            if dns is None or not dns.names or _is_allowlisted(dns.parent_domain, allowlist):
                continue
            finding = self._evaluate(flow.src_ip, dns, self.config.dns_exfil)
            if finding is not None:
                findings.append(finding)
        return findings

    def _evaluate(self, src_ip: str, dns: DnsFeatures, cfg: DnsExfilConfig) -> Finding | None:
        """Either signal fires; both together are HIGH. A flood of short names alone is a
        busy website, so the volume signal also needs at least one long name."""
        counts = _count_names(dns, cfg)
        coded_hit = counts.coded >= cfg.coded_names_threshold
        volume_hit = (counts.distinct >= cfg.distinct_names_threshold
                      and counts.longest.length >= cfg.subdomain_length_threshold)
        if not (coded_hit or volume_hit):
            return None
        severity = Severity.HIGH if coded_hit and volume_hit else Severity.MEDIUM
        return self._build_finding(src_ip, dns, counts, severity, cfg)

    def _build_finding(self, src_ip: str, dns: DnsFeatures, counts: _NameCounts,
                       severity: Severity, cfg: DnsExfilConfig) -> Finding:
        longest = counts.longest
        evidence = evidence_sentence(
            f"Host {src_ip}, DNS parent domain {dns.parent_domain!r}, longest subdomain "
            f"'{_shortened(longest.text)}', busiest {cfg.window_secs} s window",
            [
                Measurement("different coded-looking names", counts.coded,
                            cfg.coded_names_threshold, Cutoff.AT_LEAST,
                            counts.coded >= cfg.coded_names_threshold,
                            context=f"at least {cfg.subdomain_length_threshold} chars long and "
                                    f"{plain_number(cfg.entropy_threshold)} bits/char random; "
                                    f"ordinary names about "
                                    f"{plain_number(cfg.benign_entropy_baseline)}"),
                Measurement("different names of any kind", counts.distinct,
                            cfg.distinct_names_threshold, Cutoff.AT_LEAST,
                            counts.distinct >= cfg.distinct_names_threshold,
                            context=f"{dns.query_count} queries in the whole capture"),
                Measurement("longest subdomain length", longest.length,
                            cfg.subdomain_length_threshold, Cutoff.AT_LEAST,
                            longest.length >= cfg.subdomain_length_threshold, "chars",
                            context=f"randomness {longest.entropy:.2f} bits/char"),
            ],
            "the host kept asking for new, long names under one domain, as when data is "
            "smuggled out encoded in DNS queries; ordinary use repeats a few short names",
        )
        return Finding(
            detector=self.name,
            what=f"DNS parent domain {dns.parent_domain}",
            why=(
                "One host asked for many different long or random names under one parent "
                "domain in a short time — the signature of data encoded into DNS queries."
            ),
            supporting_data={
                "src_ip": src_ip,
                "parent_domain": dns.parent_domain,
                "max_coded_names": counts.coded,
                "coded_names_threshold": cfg.coded_names_threshold,
                "max_distinct_names": counts.distinct,
                "distinct_names_threshold": cfg.distinct_names_threshold,
                "longest_subdomain": longest.text,
                "longest_subdomain_length": longest.length,
                "subdomain_length_threshold": cfg.subdomain_length_threshold,
                "longest_subdomain_entropy": round(longest.entropy, 2),
                "entropy_threshold": cfg.entropy_threshold,
                "benign_entropy_baseline": cfg.benign_entropy_baseline,
                "query_count": dns.query_count,
                "window_secs": cfg.window_secs,
            },
            evidence=evidence,
            severity=severity,
        )
