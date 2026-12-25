from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from backend.config import CONFIG
from backend.detectors.ja3 import Ja3Detector
from backend.models import Severity
from backend.parse.sslbl import BlocklistFormatError, load_blocklist, parse_blocklist
from backend.pipeline import analyze_pcap
from tests.fixtures.packets import client_hello, syn_frame, tcp_payload_frame, write_timed_pcap
from tests.fixtures.pcap_builder import tls_flow

LISTED = "d513a2c384da97e772fef72dfe6d8276"  # the dev-notes worked example
CSV = f"""################################################################
# abuse.ch Suricata JA3 Fingerprint Blacklist (CSV)               #
# Last updated: 2021-08-03 14:33:44 UTC                           #
################################################################
#
# ja3_md5,Firstseen,Lastseen,Listingreason
{LISTED},2017-07-14 18:08:15,2019-07-27 20:42:54,Dridex
8991a387e4cc841740f25d6f5139f92d,2017-07-14 19:02:03,2019-07-28 00:34:38,Adware
# END (2) entries
"""


def _blocklist():
    return parse_blocklist(CSV, "test.csv", "f" * 64)


def test_blocklist_reads_entries_and_last_updated():
    blocklist = _blocklist()
    assert blocklist.reason(LISTED) == "Dridex"
    assert len(blocklist.entries) == 2
    assert blocklist.last_updated == "2021-08-03 14:33:44 UTC"


def test_blocklist_rejects_a_malformed_line():
    with pytest.raises(BlocklistFormatError, match="line 2"):
        parse_blocklist("# header\nnot,a,valid,row\n", "x", "0" * 64)


def test_missing_blocklist_file_is_none(tmp_path: Path):
    assert load_blocklist(tmp_path / "absent.csv") is None


def test_load_blocklist_hashes_the_file(tmp_path: Path):
    path = tmp_path / "list.csv"
    path.write_text(CSV)
    import hashlib
    assert load_blocklist(path).sha256 == hashlib.sha256(CSV.encode()).hexdigest()


def test_listed_fingerprint_fires_with_evidence():
    flows = [tls_flow(LISTED, "c2.example"), tls_flow(LISTED, "c2.example")]
    findings = Ja3Detector(CONFIG, _blocklist()).run(flows)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity is Severity.MEDIUM and finding.detector == "ja3"
    assert finding.supporting_data["connection_count"] == 2
    assert finding.evidence.startswith(
        f"TLS client 10.0.0.5, JA3 {LISTED}: connections with this fingerprint 2 "
        "(cutoff: at least 1, met; on JA3 blocklist test.csv as 'Dridex', list last updated "
        f"2021-08-03 14:33:44 UTC, list SHA-256 {'f' * 64})")
    assert "not proof" in finding.evidence


@pytest.mark.parametrize("ja3", CONFIG.tls_client.shared_with_clean_software)
def test_fingerprint_shared_with_clean_software_is_low(ja3: str):
    blocklist = parse_blocklist(CSV.replace(LISTED, ja3).replace("Dridex", "Tofsee"), "t.csv", "f" * 64)
    [finding] = Ja3Detector(CONFIG, blocklist).run([tls_flow(ja3)])
    assert finding.severity is Severity.LOW
    assert "as 'Tofsee'" in finding.evidence
    assert "clean machines matched this same fingerprint" in finding.evidence


def test_shared_fingerprint_missing_from_the_list_does_not_fire():
    shared = CONFIG.tls_client.shared_with_clean_software[0]
    assert Ja3Detector(CONFIG, _blocklist()).run([tls_flow(shared)]) == []


def test_unlisted_fingerprint_does_not_fire():
    assert Ja3Detector(CONFIG, _blocklist()).run([tls_flow("0" * 32)]) == []


def test_flows_without_tls_are_ignored():
    from tests.fixtures.pcap_builder import make_flow
    assert Ja3Detector(CONFIG, _blocklist()).run([make_flow()]) == []


def test_no_blocklist_means_no_findings():
    assert Ja3Detector(CONFIG, None).run([tls_flow(LISTED)]) == []


def _tls_pcap(tmp_path: Path, hello: bytes) -> Path:
    client, server = "10.0.0.5", "198.51.100.9"
    packets = [
        (1_700_000_000.0, syn_frame(client, server, 50000, 443)),
        (1_700_000_000.1, tcp_payload_frame(client, server, 50000, 443, hello)),
    ]
    return write_timed_pcap(tmp_path / "tls.pcap", packets)


def test_end_to_end_pcap_to_ja3_finding(tmp_path: Path):
    record = analyze_pcap("a" * 32, str(_tls_pcap(tmp_path, client_hello())), CONFIG, _blocklist())
    assert [f.detector for f in record.findings] == ["ja3"]
    assert "198.51.100.9:443 (example.com)" in record.findings[0].supporting_data["destinations"]


def test_server_payload_is_not_fingerprinted(tmp_path: Path):
    client, server = "10.0.0.5", "198.51.100.9"
    packets = [
        (1_700_000_000.0, syn_frame(client, server, 50000, 443)),
        (1_700_000_000.1, tcp_payload_frame(server, client, 443, 50000, client_hello())),
    ]
    pcap = write_timed_pcap(tmp_path / "tls.pcap", packets)
    assert analyze_pcap("a" * 32, str(pcap), CONFIG, _blocklist()).findings == ()


def test_intake_records_the_blocklist_in_custody(tmp_path: Path):
    from backend.config import EvidenceConfig, TlsClientConfig
    from backend.db.storage import Storage
    from backend.intake import seal_and_store, stage_and_validate

    listing = tmp_path / "list.csv"
    listing.write_text(CSV)
    store = tmp_path / "store"
    config = replace(CONFIG, tls_client=TlsClientConfig(sslbl_cache_path=str(listing)),
                     evidence=EvidenceConfig(evidence_store_dir=str(store),
                                             db_path=str(store / "nf.sqlite")))
    storage = Storage.open(config.evidence)
    data = _tls_pcap(tmp_path, client_hello()).read_bytes()
    chunks = iter([data, b""])
    staged = stage_and_validate(storage, "b" * 32, "tls.pcap", lambda: next(chunks), config)
    record = seal_and_store(storage, "b" * 32, staged, config)
    assert [f.detector for f in record.findings] == ["ja3"]
    analyze = [e for e in storage.custody.entries("b" * 32) if e.event_type == "analyze"][0]
    assert analyze.payload["ja3_blocklist"]["entries"] == 2
    assert "JA3 checked against 2 SSLBL entries" in analyze.detail


def test_intake_without_blocklist_says_ja3_was_skipped(tmp_path: Path):
    from backend.config import EvidenceConfig, TlsClientConfig
    from backend.db.storage import Storage
    from backend.intake import seal_and_store, stage_and_validate

    store = tmp_path / "store"
    config = replace(CONFIG, tls_client=TlsClientConfig(sslbl_cache_path=str(tmp_path / "no")),
                     evidence=EvidenceConfig(evidence_store_dir=str(store),
                                             db_path=str(store / "nf.sqlite")))
    storage = Storage.open(config.evidence)
    chunks = iter([_tls_pcap(tmp_path, client_hello()).read_bytes(), b""])
    staged = stage_and_validate(storage, "c" * 32, "tls.pcap", lambda: next(chunks), config)
    seal_and_store(storage, "c" * 32, staged, config)
    analyze = [e for e in storage.custody.entries("c" * 32) if e.event_type == "analyze"][0]
    assert "JA3 not checked" in analyze.detail and analyze.payload["ja3_blocklist"] is None
