"""JA3 fingerprinting detector — flags TLS clients whose handshake fingerprint is on
the abuse.ch SSLBL JA3 blocklist (docs/logic.md §4, dev-notes §13).

Signal: an exact match of the flow's JA3 MD5 against a published list of malware
fingerprints. One finding per (source, fingerprint). Severity is MEDIUM: a match is a
lead, not proof (programs can share a fingerprint, the list is old). It is LOW for the
few listed fingerprints that also matched clean machines in our own tests. The evidence
line says which list, how old, and its SHA-256.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from backend.config import Config
from backend.detectors.base import Detector
from backend.detectors.evidence import Cutoff, Measurement, evidence_sentence
from backend.models import Finding, Flow, Severity
from backend.parse.sslbl import Ja3Blocklist

_MAX_LISTED_DESTINATIONS = 10  # supporting data stays readable on a busy client


def _group_matches(flows: Sequence[Flow], blocklist: Ja3Blocklist) -> dict[tuple[str, str], list[Flow]]:
    """Flows whose JA3 is listed, bucketed by (src_ip, ja3)."""
    groups: dict[tuple[str, str], list[Flow]] = {}
    for flow in flows:
        tls = flow.features.tls
        if tls is None or tls.ja3 is None or blocklist.reason(tls.ja3) is None:
            continue
        groups.setdefault((flow.src_ip, tls.ja3), []).append(flow)
    return groups


def _meaning(reason: str, shared: bool) -> str:
    caveat = ("clean machines matched this same fingerprint in this tool's own tests, so on "
              "its own it says little" if shared
              else "this is a lead to check, not proof, since other programs can share a fingerprint")
    return (f"the program opening these encrypted connections introduced itself exactly "
            f"like software the list ties to {reason}; {caveat}")


def _destinations(group: list[Flow]) -> list[str]:
    seen: list[str] = []
    for flow in group:
        name = flow.features.tls.server_name if flow.features.tls else None
        label = f"{flow.dst_ip}:{flow.dst_port}" + (f" ({name})" if name else "")
        if label not in seen:
            seen.append(label)
    return seen[:_MAX_LISTED_DESTINATIONS]


class Ja3Detector(Detector):
    name = "ja3"

    def __init__(self, config: Config, blocklist: Ja3Blocklist | None) -> None:
        super().__init__(config)
        self.blocklist = blocklist

    def run(self, flows: Sequence[Flow]) -> list[Finding]:
        """No blocklist means nothing can match: the pipeline records that the check
        was skipped, so an empty result is never mistaken for a clean one."""
        if self.blocklist is None:
            return []
        return [self._build_finding(src_ip, ja3, group)
                for (src_ip, ja3), group in _group_matches(flows, self.blocklist).items()]

    def _build_finding(self, src_ip: str, ja3: str, group: list[Flow]) -> Finding:
        blocklist = self.blocklist
        reason = blocklist.reason(ja3)
        updated = blocklist.last_updated or "unknown"
        destinations = _destinations(group)
        shared = ja3 in self.config.tls_client.shared_with_clean_software
        evidence = evidence_sentence(
            f"TLS client {src_ip}, JA3 {ja3}",
            [Measurement(
                "connections with this fingerprint", len(group), 1, Cutoff.AT_LEAST, True,
                context=(f"on JA3 blocklist {Path(blocklist.source).name} as '{reason}', "
                         f"list last updated {updated}, list SHA-256 {blocklist.sha256}"),
            )],
            _meaning(reason, shared),
        )
        return Finding(
            detector=self.name,
            what=f"TLS client {src_ip} with JA3 {ja3}",
            why=(f"Its TLS handshake fingerprint matches a JA3 blocklist entry (abuse.ch "
                 f"SSLBL format) for {reason}. Malware clients rarely vary their handshake, so a listed "
                 f"fingerprint points at the program, without decrypting anything."),
            supporting_data={
                "src_ip": src_ip,
                "ja3": ja3,
                "ja3_string": group[0].features.tls.ja3_string,
                "listing_reason": reason,
                "connection_count": len(group),
                "destinations": ", ".join(destinations),
                "blocklist_source": blocklist.source,
                "blocklist_sha256": blocklist.sha256,
                "blocklist_last_updated": updated,
            },
            evidence=evidence,
            severity=Severity.LOW if shared else Severity.MEDIUM,
        )
