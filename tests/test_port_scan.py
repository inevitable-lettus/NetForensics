from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import dpkt
import pytest

from backend.config import CONFIG
from backend.detectors.port_scan import PortScanDetector, _group_by_src
from backend.models import Features, Flow, Severity
from backend.parse.flow_parser import parse_flows
from tests.fixtures.packets import tcp_frame, write_timed_pcap


def _flow(
    src_ip: str, dst_ip: str, dst_port: int, offset_secs: float, protocol: str = "tcp",
    answered: bool = False, replied: bool = False,
) -> Flow:
    ts = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=offset_secs)
    return Flow(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=44000,
        dst_port=dst_port,
        protocol=protocol,
        start_time=ts,
        end_time=ts,
        features=Features(packet_count=1, byte_count=100, answered=answered,
                          replied_with_data=replied),
    )


def test_groups_by_src_ip_only():
    flows = [
        _flow("10.0.0.5", "203.0.113.9", 80, 0),
        _flow("10.0.0.5", "198.51.100.2", 443, 1),
        _flow("10.0.0.6", "203.0.113.9", 80, 0),
    ]
    groups = _group_by_src(flows)
    assert set(groups.keys()) == {"10.0.0.5", "10.0.0.6"}
    assert len(groups["10.0.0.5"]) == 2


def test_group_by_src_empty_input():
    assert _group_by_src([]) == {}


_CFG = CONFIG.port_scan


def _vertical(ports: int, gap_secs: float = 0.05, src: str = "10.0.0.5") -> list[Flow]:
    return [_flow(src, "203.0.113.9", 1000 + i, i * gap_secs) for i in range(ports)]


def _horizontal(hosts: int, port: int = 80, answered: bool = False) -> list[Flow]:
    return [_flow("10.0.0.5", f"203.0.113.{i + 1}", port, i * 0.2, answered=answered)
            for i in range(hosts)]


def test_detector_fires_medium_on_vertical_scan():
    findings = PortScanDetector(CONFIG).run(_vertical(105))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.detector == "port_scan"
    assert finding.what == "Source 10.0.0.5"
    assert finding.severity == Severity.MEDIUM
    assert finding.supporting_data["max_ports_on_one_host"] == 105
    assert finding.supporting_data["max_hosts_on_one_port"] == 1
    assert "different ports tried on one host 105" in finding.evidence


def test_detector_fires_medium_on_horizontal_scan():
    (finding,) = PortScanDetector(CONFIG).run(_horizontal(_CFG.distinct_hosts_threshold))
    assert finding.severity == Severity.MEDIUM
    assert finding.supporting_data["max_hosts_on_one_port"] == _CFG.distinct_hosts_threshold
    assert finding.supporting_data["max_ports_on_one_host"] == 1


def test_one_short_of_either_cutoff_is_silent():
    detector = PortScanDetector(CONFIG)
    assert detector.run(_vertical(_CFG.distinct_ports_threshold - 1)) == []
    assert detector.run(_horizontal(_CFG.distinct_hosts_threshold - 1)) == []
    assert len(detector.run(_vertical(_CFG.distinct_ports_threshold))) == 1


def test_detector_fires_high_when_both_axes_corroborate():
    flows = _vertical(_CFG.distinct_ports_threshold) + _horizontal(_CFG.distinct_hosts_threshold)
    (finding,) = PortScanDetector(CONFIG).run(flows)
    assert finding.severity == Severity.HIGH


def test_answered_connections_to_many_hosts_are_browsing_not_a_scan():
    assert PortScanDetector(CONFIG).run(_horizontal(100, port=443, answered=True)) == []
    (finding,) = PortScanDetector(CONFIG).run(_horizontal(100, port=443))
    assert finding.supporting_data["max_hosts_on_one_port"] == 100
    assert "connections refused, ignored or left unused" in finding.evidence


def test_sweep_of_open_but_unused_ports_fires_except_on_web_ports():
    # Every host accepts and nothing is said: a sweep on 445, a browser's spare sockets on 443.
    assert len(PortScanDetector(CONFIG).run(_horizontal(100, port=445, answered=True))) == 1
    assert PortScanDetector(CONFIG).run(_horizontal(100, port=443, answered=True)) == []


def test_hosts_that_reply_with_data_are_never_a_scan():
    flows = [_flow("10.0.0.5", f"203.0.113.{i + 1}", 445, i * 0.2, answered=True, replied=True)
             for i in range(100)]
    assert PortScanDetector(CONFIG).run(flows) == []


def test_mixed_scan_fires_on_total_targets_alone():
    # 10 ports on each of 10 hosts: under both single cutoffs, 100 targets in total.
    flows = [_flow("10.0.0.5", f"203.0.113.{host}", 1000 + port, host + port * 0.05)
             for host in range(10) for port in range(10)]
    (finding,) = PortScanDetector(CONFIG).run(flows)
    assert finding.severity == Severity.MEDIUM
    assert finding.supporting_data["max_distinct_targets"] == 100


def test_slow_scan_of_one_port_per_second_fires():
    (finding,) = PortScanDetector(CONFIG).run(_vertical(120, gap_secs=1.0))
    # An event exactly window_secs old is still inside the window.
    assert finding.supporting_data["max_ports_on_one_host"] == _CFG.window_secs + 1


@pytest.mark.parametrize("group", ["239.1.1.{}", "ff02::{:x}"])
def test_multicast_destinations_are_ignored(group: str):
    flows = [_flow("10.0.0.5", group.format(i + 1), 5353, i * 0.1, "udp")
             for i in range(_CFG.distinct_hosts_threshold * 2)]
    assert PortScanDetector(CONFIG).run(flows) == []


def test_detector_does_not_fire_on_normal_traffic():
    flows = [
        _flow("10.0.0.5", "203.0.113.9", 443, 0),
        _flow("10.0.0.5", "203.0.113.9", 443, 1),
        _flow("10.0.0.5", "198.51.100.2", 80, 2),
    ]
    findings = PortScanDetector(CONFIG).run(flows)
    assert findings == []


def test_detector_ignores_fanout_spread_outside_the_window():
    # 150 distinct ports to one host, one per half window -> at most 3 inside any window.
    # Proves the sliding window is enforced, not a whole-capture distinct-port count.
    findings = PortScanDetector(CONFIG).run(_vertical(150, gap_secs=_CFG.window_secs / 2))
    assert findings == []


def test_detector_evaluates_sources_independently():
    normal = [
        _flow("10.0.0.7", "203.0.113.9", 443, 0),
        _flow("10.0.0.7", "198.51.100.2", 80, 1),
    ]
    findings = PortScanDetector(CONFIG).run(_vertical(105) + normal)
    assert len(findings) == 1
    assert findings[0].what == "Source 10.0.0.5"


def _probe_and_reply(tmp_path: Path, port: int, reply_flags: int) -> list[Flow]:
    """30 hosts on one port: an ACK from 10.0.0.5, then the host's answer. No SYN in sight."""
    packets = []
    for host in range(1, 31):
        address, start = f"203.0.113.{host}", 1_700_000_000.0 + host
        packets.append((start, tcp_frame("10.0.0.5", address, 40000 + host, port)))
        packets.append((start + 0.1, tcp_frame(address, "10.0.0.5", port, 40000 + host, reply_flags)))
    return parse_flows(str(write_timed_pcap(tmp_path / "a.pcap", packets)))


@pytest.mark.parametrize("port", [443, 993])
def test_idle_connections_open_before_the_capture_are_not_a_scan(tmp_path: Path, port: int):
    keep_alives = _probe_and_reply(tmp_path, port, dpkt.tcp.TH_ACK)
    assert PortScanDetector(CONFIG).run(keep_alives) == []


def test_ack_scan_still_fires_because_a_host_without_the_connection_resets_it(tmp_path: Path):
    ack_scan = _probe_and_reply(tmp_path, 443, dpkt.tcp.TH_RST)
    (finding,) = PortScanDetector(CONFIG).run(ack_scan)
    assert finding.supporting_data["max_hosts_on_one_port"] == 30
