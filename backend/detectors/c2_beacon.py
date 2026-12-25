"""C2-beaconing detector — flags host/destination pairs whose connection timing
is too mechanically regular to be human-driven (docs/logic.md §2).

Two timing shapes count as regular: one steady gap (low coefficient of variation), or two
repeating gaps (nearly every gap sits at one of two values). Same-size connections are
the second signal that raises MEDIUM to HIGH. Left out before any statistics: allowlisted
destinations, connections arriving from the internet (a beacon calls out), and pairs that
walk many ports (that is a scan). Thresholds come from `Config.c2_beacon`.
"""

from __future__ import annotations

import bisect
import ipaddress
import logging
import statistics
from collections.abc import Sequence
from dataclasses import dataclass

from backend.config import Allowlists, C2BeaconConfig
from backend.detectors.base import Detector
from backend.detectors.evidence import Cutoff, Measurement, evidence_sentence
from backend.models import Finding, Flow, Severity

logger = logging.getLogger(__name__)

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _group_by_src_dst(flows: Sequence[Flow]) -> dict[tuple[str, str], list[Flow]]:
    """Bucket flows by (src_ip, dst_ip) — every connection between one host pair
    lands in the same group, regardless of destination port."""
    groups: dict[tuple[str, str], list[Flow]] = {}
    for flow in flows:
        groups.setdefault((flow.src_ip, flow.dst_ip), []).append(flow)
    return groups


def _inter_arrival_times(flows: list[Flow]) -> list[float]:
    """Gaps in seconds between consecutive connections, in chronological order.
    N flows produce N-1 gaps; 0 or 1 flow yields []."""
    timestamps = sorted(flow.start_time for flow in flows)
    return [
        (later - earlier).total_seconds()
        for earlier, later in zip(timestamps, timestamps[1:])
    ]


def _coefficient_of_variation(iats: Sequence[float]) -> float | None:
    """Ratio of sample stdev to mean — near 0 means robotically regular timing.

    None means "not computable / not meaningful": fewer than 2 gaps (sample
    stdev needs n-1 >= 1), or a zero mean (all connections at the same
    timestamp — a resolution artifact, not a real signal)."""
    if len(iats) < 2:
        return None
    mean = statistics.mean(iats)
    if mean == 0:
        return None
    return statistics.stdev(iats) / mean


def _densest_band(ordered: Sequence[float], tolerance: float) -> tuple[int, int]:
    """Slice [start, end) of the sorted values holding the most values that all lie
    within +/-`tolerance` of one centre."""
    widest = (1 + tolerance) / (1 - tolerance)
    best = (0, 0)
    for start, low in enumerate(ordered):
        end = bisect.bisect_right(ordered, low * widest)
        if end - start > best[1] - best[0]:
            best = (start, end)
    return best


@dataclass(frozen=True)
class _TwoGaps:
    """The two commonest gap lengths and the share of all gaps that sit at either."""

    share: float
    centres: tuple[float, ...]


def _two_commonest_gaps(iats: Sequence[float], tolerance: float) -> _TwoGaps:
    remaining = sorted(iats)
    covered = 0
    centres: list[float] = []
    for _ in range(2):
        if not remaining:
            break
        start, end = _densest_band(remaining, tolerance)
        covered += end - start
        centres.append(statistics.median(remaining[start:end]))
        del remaining[start:end]
    return _TwoGaps(share=covered / len(iats) if iats else 0.0, centres=tuple(sorted(centres)))


def _same_size_share(flows: Sequence[Flow], tolerance: float) -> float:
    """Share of connections whose byte count is within `tolerance` of the median one."""
    sizes = [flow.features.byte_count for flow in flows]
    middle = statistics.median(sizes)
    return sum(abs(size - middle) <= tolerance * middle for size in sizes) / len(sizes)


def _comes_from_the_internet(src_ip: str, dst_ip: str) -> bool:
    """A public address connecting to a private one. That is somebody knocking on this
    network (password guessing bots keep perfect time), not a host in it calling home."""
    try:
        return (ipaddress.ip_address(src_ip).is_global
                and not ipaddress.ip_address(dst_ip).is_global)
    except ValueError:
        return False


def _walks_ports(flows: Sequence[Flow], cfg: C2BeaconConfig) -> bool:
    """Many ports refused or ignored on one host. Answered ports do not count, so a beacon
    that rotates ports on a live server is still examined."""
    refused = {flow.dst_port for flow in flows if not flow.features.answered}
    return len(refused) > cfg.max_distinct_ports


def _is_allowlisted(dst_ip: str, allowlists: Allowlists, networks: Sequence[_Network]) -> bool:
    """True if the destination is an exact allowlisted IP or inside an allowlisted range.
    An address that does not parse is never allowlisted."""
    if dst_ip in allowlists.beacon_dst_ips:
        return True
    try:
        address = ipaddress.ip_address(dst_ip)
    except ValueError:
        return False
    return any(address in network for network in networks)


class C2BeaconDetector(Detector):
    name = "c2_beacon"

    def run(self, flows: Sequence[Flow]) -> list[Finding]:
        cfg = self.config.c2_beacon
        allowlists = self.config.allowlists
        # Parsed once; a malformed CIDR in config raises here, loudly, not mid-analysis.
        networks = [ipaddress.ip_network(cidr) for cidr in allowlists.beacon_dst_cidrs]
        findings: list[Finding] = []
        for (src_ip, dst_ip), group in _group_by_src_dst(flows).items():
            if _is_allowlisted(dst_ip, allowlists, networks):
                logger.info("c2_beacon: skipped %s -> %s (allowlisted destination)", src_ip, dst_ip)
                continue
            if _comes_from_the_internet(src_ip, dst_ip) or _walks_ports(group, cfg):
                continue
            finding = self._evaluate(src_ip, dst_ip, group, cfg)
            if finding is not None:
                findings.append(finding)
        return findings

    def _evaluate(
        self, src_ip: str, dst_ip: str, group: list[Flow], cfg: C2BeaconConfig
    ) -> Finding | None:
        """Enough connections is required before regularity means anything; then the
        timing must match one of the two regular shapes."""
        if len(group) < cfg.min_connections:
            return None
        iats = _inter_arrival_times(group)
        cv = _coefficient_of_variation(iats)
        if cv is None:
            return None
        same_size = _same_size_share(group, cfg.tolerance)
        if cv <= cfg.max_coefficient_of_variation:
            if statistics.mean(iats) < cfg.min_gap_secs:
                return None
            timing = self._steady_measurements(len(group), iats, cv, cfg)
            data = {"timing_shape": "one steady gap"}
        else:
            gaps = _two_commonest_gaps(iats, cfg.tolerance)
            if (len(group) < cfg.min_connections_two_gaps or gaps.share < cfg.min_two_gap_share
                    or min(gaps.centres) < cfg.min_gap_secs):
                return None
            timing = self._two_gap_measurements(len(group), gaps, cfg)
            data = {"timing_shape": "two repeating gaps", "two_gap_share": round(gaps.share, 4),
                    "two_gap_share_threshold": cfg.min_two_gap_share,
                    "common_gaps_secs": ", ".join(f"{gap:.2f}" for gap in gaps.centres)}
        data |= self._timing_data(iats, cv, cfg)
        return self._build_finding(src_ip, dst_ip, len(group), timing, data, same_size, cfg)

    @staticmethod
    def _steady_measurements(count: int, iats: list[float], cv: float,
                             cfg: C2BeaconConfig) -> list[Measurement]:
        return [
            Measurement("connections", count, cfg.min_connections, Cutoff.AT_LEAST, True),
            Measurement("coefficient of variation of the gaps", cv,
                        cfg.max_coefficient_of_variation, Cutoff.AT_MOST, True, decimals=3,
                        context=f"mean gap {statistics.mean(iats):.1f} s, "
                                f"spread ±{statistics.stdev(iats):.1f} s"),
        ]

    @staticmethod
    def _two_gap_measurements(count: int, gaps: _TwoGaps,
                              cfg: C2BeaconConfig) -> list[Measurement]:
        centres = " or ".join(f"{gap:.2f} s" for gap in gaps.centres)
        return [
            Measurement("connections", count, cfg.min_connections_two_gaps, Cutoff.AT_LEAST, True),
            Measurement("share of gaps at one of two lengths", gaps.share * 100,
                        cfg.min_two_gap_share * 100, Cutoff.AT_LEAST, True, "%", 1,
                        context=f"about {centres}"),
        ]

    @staticmethod
    def _timing_data(iats: list[float], cv: float, cfg: C2BeaconConfig) -> dict[str, object]:
        return {
            "mean_interval_secs": round(statistics.mean(iats), 2),
            "stdev_interval_secs": round(statistics.stdev(iats), 2),
            "coefficient_of_variation": round(cv, 4),
            "cv_threshold": cfg.max_coefficient_of_variation,
        }

    def _build_finding(self, src_ip: str, dst_ip: str, count: int, timing: list[Measurement],
                       timing_data: dict[str, object], same_size: float,
                       cfg: C2BeaconConfig) -> Finding:
        sizes_match = same_size >= cfg.min_same_size_share
        evidence = evidence_sentence(
            f"Host {src_ip} to {dst_ip}",
            [*timing, Measurement("connections of the same size", same_size * 100,
                                  cfg.min_same_size_share * 100, Cutoff.AT_LEAST, sizes_match,
                                  "%", 1, "raises the severity to HIGH when met")],
            "the connections go out at machine-regular intervals, as an automated check-in "
            "(C2 beacon) does; people browsing are irregular. Legitimate software that polls "
            "a server looks the same, so check who owns the destination",
        )
        return Finding(
            detector=self.name,
            what=f"{src_ip} -> {dst_ip}",
            why=(
                "Connection timing is far more regular than human-driven traffic — "
                "consistent with an automated check-in/beacon."
            ),
            supporting_data={
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "connection_count": count,
                "min_connections": cfg.min_connections,
                **timing_data,
                "same_size_share": round(same_size, 4),
                "same_size_share_threshold": cfg.min_same_size_share,
            },
            evidence=evidence,
            severity=Severity.HIGH if sizes_match else Severity.MEDIUM,
        )
