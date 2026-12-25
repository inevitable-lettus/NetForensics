from __future__ import annotations

import math
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from backend.config import Allowlists, CONFIG, Config
from backend.detectors.c2_beacon import (
    C2BeaconDetector,
    _coefficient_of_variation,
    _group_by_src_dst,
    _inter_arrival_times,
)
from backend.models import Features, Flow, Severity

_CFG = CONFIG.c2_beacon
_HUMAN_GAPS = [5, 120, 300, 45, 600, 12, 90, 200, 15, 88]


def _offsets(gaps: list[float], count: int) -> list[float]:
    """`count` connection times, cycling through `gaps`."""
    offsets = [0.0]
    for i in range(count - 1):
        offsets.append(offsets[-1] + gaps[i % len(gaps)])
    return offsets


def _paced(gaps: list[float], count: int, src: str = "10.0.0.5", dst: str = "203.0.113.9",
           sizes: tuple[int, ...] = (100,)) -> list[Flow]:
    return [_flow(src, dst, off, size=sizes[i % len(sizes)])
            for i, off in enumerate(_offsets(gaps, count))]


_JITTERED = [60, 61, 58, 62, 60, 61, 57, 62, 60]  # about a minute, small jitter


def _flow(src_ip: str, dst_ip: str, offset_secs: float, dst_port: int = 443,
          size: int = 100) -> Flow:
    ts = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ts = ts.fromtimestamp(ts.timestamp() + offset_secs, tz=timezone.utc)
    return Flow(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=44000,
        dst_port=dst_port,
        protocol="tcp",
        start_time=ts,
        end_time=ts,
        features=Features(packet_count=1, byte_count=size),
    )


def test_groups_by_src_dst_pair():
    flows = [
        _flow("10.0.0.5", "203.0.113.9", 0),
        _flow("10.0.0.5", "203.0.113.9", 60),
        _flow("10.0.0.5", "198.51.100.2", 0),
        _flow("10.0.0.6", "203.0.113.9", 0),
    ]
    groups = _group_by_src_dst(flows)
    assert set(groups.keys()) == {
        ("10.0.0.5", "203.0.113.9"),
        ("10.0.0.5", "198.51.100.2"),
        ("10.0.0.6", "203.0.113.9"),
    }
    assert len(groups[("10.0.0.5", "203.0.113.9")]) == 2


def test_ignores_destination_port_when_grouping():
    # Same src/dst IPs, different dst_port — must land in the same group.
    a = _flow("10.0.0.5", "203.0.113.9", 0, dst_port=443)
    b = _flow("10.0.0.5", "203.0.113.9", 60, dst_port=8443)
    groups = _group_by_src_dst([a, b])
    assert len(groups[("10.0.0.5", "203.0.113.9")]) == 2


def test_empty_input_returns_empty_dict():
    assert _group_by_src_dst([]) == {}


def test_inter_arrival_times_sorts_before_diffing():
    # Deliberately out of chronological order.
    flows = [
        _flow("10.0.0.5", "203.0.113.9", 60),
        _flow("10.0.0.5", "203.0.113.9", 0),
        _flow("10.0.0.5", "203.0.113.9", 121),
    ]
    assert _inter_arrival_times(flows) == [60.0, 61.0]


def test_inter_arrival_times_needs_at_least_two_flows():
    assert _inter_arrival_times([]) == []
    assert _inter_arrival_times([_flow("10.0.0.5", "203.0.113.9", 0)]) == []


def test_coefficient_of_variation_regular_beacon():
    # Ten connections ~60s apart with small jitter — the worked example.
    offsets = [0, 60, 121, 179, 241, 301, 362, 419, 481, 541]
    flows = [_flow("10.0.0.5", "203.0.113.9", off) for off in offsets]
    iats = _inter_arrival_times(flows)
    cv = _coefficient_of_variation(iats)
    assert cv is not None
    assert math.isclose(cv, 0.0281, abs_tol=0.001)


def test_coefficient_of_variation_irregular_human_traffic():
    # Bursty, human-like gaps — CV should sit well above the beacon cutoff.
    iats = [5.0, 120.0, 300.0, 45.0, 600.0, 12.0, 90.0]
    cv = _coefficient_of_variation(iats)
    assert cv is not None
    assert cv > 1.0


def test_coefficient_of_variation_needs_at_least_two_gaps():
    assert _coefficient_of_variation([]) is None
    assert _coefficient_of_variation([60.0]) is None


def test_coefficient_of_variation_zero_mean_is_not_meaningful():
    assert _coefficient_of_variation([0.0, 0.0, 0.0]) is None


def test_detector_fires_on_regular_beacon():
    findings = C2BeaconDetector(CONFIG).run(_paced(_JITTERED, _CFG.min_connections))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.detector == "c2_beacon"
    assert finding.what == "10.0.0.5 -> 203.0.113.9"
    assert finding.severity == Severity.HIGH  # steady timing and same-size connections
    assert finding.supporting_data["connection_count"] == _CFG.min_connections
    assert "coefficient of variation of the gaps" in finding.evidence


def test_varied_sizes_are_medium():
    flows = _paced(_JITTERED, _CFG.min_connections, sizes=(100, 500, 2000))
    (finding,) = C2BeaconDetector(CONFIG).run(flows)
    assert finding.severity == Severity.MEDIUM
    assert "not met; raises the severity to HIGH when met" in finding.evidence


def test_detector_does_not_fire_on_irregular_human_traffic():
    flows = _paced(_HUMAN_GAPS, _CFG.min_connections_two_gaps + 1)
    assert C2BeaconDetector(CONFIG).run(flows) == []


def test_detector_requires_min_connections():
    # Perfectly regular, but one connection short.
    assert C2BeaconDetector(CONFIG).run(_paced([60], _CFG.min_connections - 1)) == []
    assert len(C2BeaconDetector(CONFIG).run(_paced([60], _CFG.min_connections))) == 1


def test_detector_suppresses_allowlisted_destination():
    cfg = Config(allowlists=Allowlists(beacon_dst_ips=("203.0.113.9",)))
    assert C2BeaconDetector(cfg).run(_paced(_JITTERED, _CFG.min_connections)) == []


def test_detector_evaluates_groups_independently():
    flows = _paced(_JITTERED, _CFG.min_connections)
    flows += _paced(_HUMAN_GAPS, _CFG.min_connections, dst="198.51.100.2")
    findings = C2BeaconDetector(CONFIG).run(flows)
    assert len(findings) == 1
    assert findings[0].what == "10.0.0.5 -> 203.0.113.9"


def test_two_repeating_gaps_fire():
    (finding,) = C2BeaconDetector(CONFIG).run(_paced([0.5, 2.0], _CFG.min_connections_two_gaps))
    assert finding.supporting_data["timing_shape"] == "two repeating gaps"
    assert finding.supporting_data["coefficient_of_variation"] > _CFG.max_coefficient_of_variation
    assert "share of gaps at one of two lengths 100.0 %" in finding.evidence
    assert "about 0.50 s or 2.00 s" in finding.evidence


def test_two_gaps_need_more_connections_than_one_steady_gap():
    flows = _paced([0.5, 2.0], _CFG.min_connections_two_gaps - 1)
    assert C2BeaconDetector(CONFIG).run(flows) == []


@pytest.mark.parametrize("fractions", [(0.5,), (0.2, 8)], ids=["steady", "two-gaps"])
def test_gap_shorter_than_the_minimum_is_a_burst_not_a_beacon(fractions):
    gaps = [fraction * _CFG.min_gap_secs for fraction in fractions]
    flows = _paced(gaps, _CFG.min_connections_two_gaps + 1)
    assert C2BeaconDetector(CONFIG).run(flows) == []


def test_page_load_bursts_with_a_long_pause_are_not_a_beacon():
    # 20 connections 0.1 s apart, 30 s of reading, repeat: two gap lengths, but one is a burst.
    flows = _paced([0.1] * 19 + [30], _CFG.min_connections_two_gaps + 21)
    assert C2BeaconDetector(CONFIG).run(flows) == []


def test_connections_from_the_internet_are_not_beacons():
    # Real public addresses: documentation ranges do not count as global.
    detector = C2BeaconDetector(CONFIG)
    assert detector.run(_paced([60], 30, src="8.8.8.8", dst="192.168.1.2")) == []
    assert len(detector.run(_paced([60], 30, src="192.168.1.2", dst="8.8.8.8"))) == 1


def test_evenly_paced_scan_over_many_ports_is_not_a_beacon():
    flows = [_flow("10.0.0.5", "203.0.113.9", i * 5, dst_port=1000 + i)
             for i in range(_CFG.min_connections * 2)]
    assert C2BeaconDetector(CONFIG).run(flows) == []


def test_beacon_rotating_ports_on_a_live_server_still_fires():
    flows = [_flow("10.0.0.5", "203.0.113.9", i * 60, dst_port=8000 + i)
             for i in range(_CFG.min_connections)]
    flows = [replace(f, features=replace(f.features, answered=True)) for f in flows]
    assert len(C2BeaconDetector(CONFIG).run(flows)) == 1


def _even_flows(dst_ip: str, gap_secs: float = 120, count: int = _CFG.min_connections + 2) -> list[Flow]:
    return [_flow("192.168.1.2", dst_ip, i * gap_secs) for i in range(count)]


def test_ssdp_multicast_every_120s_is_not_flagged():
    # ctu-185-1: 192.168.1.2 -> 239.255.255.250, 22 connections, 120s apart, CV 0.
    assert C2BeaconDetector(CONFIG).run(_even_flows("239.255.255.250")) == []


def test_same_timing_to_a_normal_address_still_fires():
    findings = C2BeaconDetector(CONFIG).run(_even_flows("203.0.113.9"))
    assert [finding.what for finding in findings] == ["192.168.1.2 -> 203.0.113.9"]


def test_ipv6_multicast_is_not_flagged():
    flows = _paced([60], _CFG.min_connections, src="fe80::1", dst="ff02::1:3")
    assert C2BeaconDetector(CONFIG).run(flows) == []


def test_limited_broadcast_is_not_flagged():
    assert C2BeaconDetector(CONFIG).run(_even_flows("255.255.255.255")) == []


def test_cidr_allowlist_is_configurable():
    cfg = Config(allowlists=Allowlists(beacon_dst_cidrs=("203.0.113.0/24",)))
    assert C2BeaconDetector(cfg).run(_even_flows("203.0.113.9")) == []
    # Defaults are replaced, not merged: multicast is no longer skipped under this config.
    assert len(C2BeaconDetector(cfg).run(_even_flows("239.255.255.250"))) == 1


def test_range_edge_just_outside_multicast_fires():
    # 223.255.255.255 is the address just below 224.0.0.0/4.
    assert len(C2BeaconDetector(CONFIG).run(_even_flows("223.255.255.255"))) == 1


def test_malformed_cidr_in_config_fails_loudly():
    cfg = Config(allowlists=Allowlists(beacon_dst_cidrs=("not-a-network",)))
    with pytest.raises(ValueError):
        C2BeaconDetector(cfg).run(_even_flows("203.0.113.9"))
