"""Port-scan / reconnaissance detector — flags a source that tries many ports on one
host, or one port on many hosts, within a short window without holding a conversation
(docs/logic.md §3).

Counting only fruitless connections is what separates a scan from browsing: one web
page can reach 100 hosts on port 443 in seconds, but those servers accept and reply.
Thresholds come from `Config.port_scan` — never hard-coded here.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Hashable, Sequence
from dataclasses import dataclass

from backend.config import PortScanConfig
from backend.detectors.base import Detector
from backend.detectors.evidence import Cutoff, Measurement, evidence_sentence
from backend.detectors.windows import peak_distinct
from backend.models import Finding, Flow, Severity


def _group_by_src(flows: Sequence[Flow]) -> dict[str, list[Flow]]:
    """Bucket flows by src_ip only — a scan is defined by one source fanning
    out across many destinations, so destination is never part of the key."""
    groups: dict[str, list[Flow]] = {}
    for flow in flows:
        groups.setdefault(flow.src_ip, []).append(flow)
    return groups


def _is_fruitless(flow: Flow, web_ports: Sequence[int]) -> bool:
    """The attempt was refused or ignored, or was accepted and then nothing was said (a
    probe that only wanted to know whether the port is open). Multicast never counts:
    nobody is expected to answer it. Nor does a connection that was open before the capture
    started: it is not an attempt, and what was said earlier was not recorded."""
    if flow.features.already_open:
        return False
    if ipaddress.ip_address(flow.dst_ip).is_multicast:
        return False
    if not flow.features.answered:
        return True
    return not flow.features.replied_with_data and flow.dst_port not in web_ports


@dataclass(frozen=True)
class _Fanout:
    """Peak distinct count, and the one host or port it was reached on."""

    count: int = 0
    target: str | int = ""


def _widest(flows: Sequence[Flow], target: Callable[[Flow], str | int],
            counted: Callable[[Flow], Hashable], window_secs: int) -> _Fanout:
    """Group by `target`, take each group's peak distinct `counted` in any window, and
    return the largest."""
    groups: dict[str | int, list[Flow]] = {}
    for flow in flows:
        groups.setdefault(target(flow), []).append(flow)
    fanouts = (_Fanout(peak_distinct([(f.start_time, counted(f)) for f in group], window_secs), key)
               for key, group in groups.items())
    return max(fanouts, key=lambda fanout: fanout.count, default=_Fanout())


class PortScanDetector(Detector):
    name = "port_scan"

    def run(self, flows: Sequence[Flow]) -> list[Finding]:
        cfg = self.config.port_scan
        fruitless = [flow for flow in flows if _is_fruitless(flow, cfg.web_ports)]
        findings: list[Finding] = []
        for src_ip, group in _group_by_src(fruitless).items():
            finding = self._evaluate(src_ip, group, cfg)
            if finding is not None:
                findings.append(finding)
        return findings

    def _evaluate(self, src_ip: str, group: list[Flow], cfg: PortScanConfig) -> Finding | None:
        """Any one count is enough to fire: a vertical scan stays on one host, a horizontal
        scan on one port, and a mixed scan spreads over both. Many ports on a host together
        with many hosts on a port raise the finding to HIGH."""
        ports = _widest(group, lambda f: f.dst_ip, lambda f: f.dst_port, cfg.window_secs)
        hosts = _widest(group, lambda f: f.dst_port, lambda f: f.dst_ip, cfg.window_secs)
        targets = peak_distinct([(f.start_time, (f.dst_ip, f.dst_port)) for f in group],
                                cfg.window_secs)
        ports_hit = ports.count >= cfg.distinct_ports_threshold
        hosts_hit = hosts.count >= cfg.distinct_hosts_threshold
        targets_hit = targets >= cfg.distinct_targets_threshold
        if not (ports_hit or hosts_hit or targets_hit):
            return None
        measurements = [
            Measurement("different ports tried on one host", ports.count,
                        cfg.distinct_ports_threshold, Cutoff.AT_LEAST, ports_hit,
                        context=f"host {ports.target}"),
            Measurement("different hosts tried on one port", hosts.count,
                        cfg.distinct_hosts_threshold, Cutoff.AT_LEAST, hosts_hit,
                        context=f"port {hosts.target}"),
            Measurement("different host-and-port targets in total", targets,
                        cfg.distinct_targets_threshold, Cutoff.AT_LEAST, targets_hit),
        ]
        data = {
            "src_ip": src_ip,
            "fruitless_connections": len(group),
            "max_ports_on_one_host": ports.count,
            "host_with_most_ports": ports.target,
            "distinct_ports_threshold": cfg.distinct_ports_threshold,
            "max_hosts_on_one_port": hosts.count,
            "port_with_most_hosts": hosts.target,
            "distinct_hosts_threshold": cfg.distinct_hosts_threshold,
            "max_distinct_targets": targets,
            "distinct_targets_threshold": cfg.distinct_targets_threshold,
            "window_secs": cfg.window_secs,
        }
        severity = Severity.HIGH if ports_hit and hosts_hit else Severity.MEDIUM
        return self._build_finding(src_ip, measurements, data, severity)

    def _build_finding(self, src_ip: str, measurements: list[Measurement],
                       data: dict[str, object], severity: Severity) -> Finding:
        evidence = evidence_sentence(
            f"Source {src_ip}, connections refused, ignored or left unused, busiest "
            f"{data['window_secs']} s window",
            measurements,
            "one source knocked on many ports or machines in a short time without holding a "
            "conversation, as a port scan (probing for open services) does; ordinary browsing "
            "also reaches many machines, but they accept and reply",
        )
        return Finding(
            detector=self.name,
            what=f"Source {src_ip}",
            why=(
                "Fruitless connections fan out across far more ports or hosts than normal "
                "use produces in this short a window — the signature of active reconnaissance."
            ),
            supporting_data=data,
            evidence=evidence,
            severity=severity,
        )
