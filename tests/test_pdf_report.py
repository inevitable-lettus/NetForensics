from __future__ import annotations

import io
import re
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from pypdf import PdfReader

from backend.evidence.custody import CustodyEvent, build_entry
from backend.models import (
    CaseRecord,
    ChainAnchor,
    CheckResult,
    CustodyEntry,
    Finding,
    SealRecord,
    Severity,
    TimestampStatus,
    Verdict,
    VerificationReport,
)
from backend.report.pdf import ReportContext, build_case_pdf

CASE = "a" * 32
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
INTACT = VerificationReport(Verdict.INTACT, (
    CheckResult("pcap_digests", True, "BLAKE3 and SHA-256 match the seal."),
))
ALTERED = VerificationReport(Verdict.ALTERED, (
    CheckResult("pcap_digests", False, "BLAKE3 sealed ab, measured ff."),
    CheckResult("rfc3161_timestamp", None, "Timestamp still PENDING."),
))


def _seal(**changes) -> SealRecord:
    fields = dict(pcap_filename="a<b>.pcap", pcap_size_bytes=10, hash_algorithm="blake3",
                  pcap_hash="ab" * 32, sha256_hash="cd" * 32, received_at=T0)
    return SealRecord(**(fields | changes))


def _chain(length: int) -> tuple[CustodyEntry, ...]:
    entries: list[CustodyEntry] = []
    for i in range(length):
        event = CustodyEvent(CASE, "ingest" if i == 0 else "verify", f"event {i}", {})
        entries.append(build_entry(_seal(), entries[-1] if entries else None, event,
                                   T0 + timedelta(seconds=i)))
    return tuple(entries)


def _pdf_text(record: CaseRecord, context: ReportContext) -> str:
    pdf = build_case_pdf(record, context)
    assert pdf.startswith(b"%PDF")
    return "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages)


def _record(findings: tuple[Finding, ...] = (), seal: SealRecord | None = None) -> CaseRecord:
    return CaseRecord(CASE, seal or _seal(), findings, 5)


def _flat(text: str) -> str:
    """Wrapped table cells split long strings over lines; join them back."""
    return re.sub(r"\s+", "", text)


def test_pdf_is_valid_with_findings_and_markup_chars_escaped():
    finding = Finding(
        detector="c2_beacon", what="a -> b", why="regular <timing> & such",
        supporting_data={"cv": 0.03}, evidence="Host a contacted b every ~60s",
        severity=Severity.MEDIUM,
    )
    text = _pdf_text(_record((finding,)), ReportContext(T0))
    assert "regular <timing> & such" in text and "Findings (1)" in text


def test_pdf_builds_for_zero_findings_without_verification_or_custody():
    text = _pdf_text(_record(), ReportContext(T0))
    assert "No detector fired" in text
    assert "Verification could not be run" in text
    assert "No custody entries are recorded" in text


def test_intact_case_shows_verdict_every_entry_and_full_chain_head():
    chain = _chain(5)
    text = _pdf_text(_record(), ReportContext(T0, INTACT, chain))
    assert "INTACT" in text and "PASS" in text
    assert "Entries 5" in text
    for entry in chain:
        assert f"event {entry.index}" in text
    assert chain[-1].entry_hash in _flat(text)


def test_altered_case_shows_failing_check_evidence():
    text = _pdf_text(_record(), ReportContext(T0, ALTERED, _chain(2)))
    assert "ALTERED" in text and "FAIL" in text and "NOT RUN" in text
    assert "BLAKE3 sealed ab, measured ff." in text


def test_long_custody_log_paginates_and_keeps_the_head_whole():
    chain = _chain(220)
    pdf = build_case_pdf(_record(), ReportContext(T0, INTACT, chain))
    reader = PdfReader(io.BytesIO(pdf))
    assert len(reader.pages) > 3
    text = "\n".join(page.extract_text() for page in reader.pages)
    assert "event 219" in text and chain[-1].entry_hash in _flat(text)
    # repeatRows=1: the custody header reappears on continuation pages
    assert sum("Prev hash" in page.extract_text() for page in reader.pages) > 1


def test_pending_timestamp_is_stated_honestly():
    text = _pdf_text(_record(), ReportContext(T0))
    assert "PENDING" in text and "no trusted timestamp has been obtained" in text


def test_granted_timestamp_names_tsa_and_token():
    seal = _seal(timestamp_status=TimestampStatus.GRANTED, rfc3161_token=b"x" * 40,
                 tsa_url="https://freetsa.org/tsr", timestamp_gen_time=T0)
    text = _pdf_text(_record(seal=seal), ReportContext(T0))
    text = " ".join(text.split())
    assert "GRANTED by https://freetsa.org/tsr" in text and "40-byte token stored" in text


def test_latest_anchor_is_listed():
    anchor = ChainAnchor(CASE, 4, "e" * 64, T0)
    text = _pdf_text(_record(), ReportContext(T0, INTACT, _chain(5), (anchor,)))
    assert "entry 4, PENDING" in text


def test_report_never_claims_court_admissibility():
    text = _pdf_text(_record(), ReportContext(T0, INTACT, _chain(3))).lower()
    assert "court-admissible" not in text and "court admissible" not in text
    assert "designed toward admissibility" in text


def test_a_value_longer_than_a_page_does_not_break_the_report():
    """A hostile TLS server name can be over a thousand characters long."""
    finding = Finding("ja3", "TLS client 10.0.0.5", "listed",
                      {"destinations": ", ".join("a" * 1300 for _ in range(10))}, "evidence")
    assert "evidence" in _pdf_text(_record((finding,)), ReportContext(T0))


def test_report_says_when_the_capture_was_incomplete():
    record = replace(_record(), capture_note="The capture file is incomplete.")
    assert "The capture file is incomplete." in _pdf_text(record, ReportContext(T0))
