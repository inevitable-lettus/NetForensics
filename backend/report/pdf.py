"""Stage 4 — render a case to the forensic PDF: seal, findings, integrity
verification and the chain of custody. Reads only stored records and a
`VerificationReport` computed by the caller; it never re-parses or re-hashes the pcap.

Wording rule (risk #3): the report calls the evidence tamper-evident, designed toward
admissibility. It never claims admissibility itself.
"""

from __future__ import annotations

import io
from dataclasses import dataclass, field
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.models import (
    CaseRecord,
    ChainAnchor,
    CheckResult,
    CustodyEntry,
    Finding,
    SealRecord,
    TimestampStatus,
    VerificationReport,
)

_STYLES = getSampleStyleSheet()
_MONO = ParagraphStyle("mono", parent=_STYLES["BodyText"], fontName="Courier", fontSize=8)
_CELL = ParagraphStyle("cell", parent=_STYLES["BodyText"], fontSize=9, leading=11)
_SMALL_MONO = ParagraphStyle("small_mono", parent=_MONO, fontSize=7, leading=9)
_TABLE_STYLE = TableStyle(
    [
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BACKGROUND", (0, 0), (0, -1), colors.whitesmoke),
    ]
)
_HEADER_ROW_STYLE = TableStyle(
    [
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BACKGROUND", (0, 0), (-1, 0), colors.whitesmoke),
    ]
)
_CHECK_STATE = {True: "PASS", False: "FAIL", None: "NOT RUN"}
_SHORT_HASH = 16  # hex chars shown per hash in the custody table; the head is printed in full


@dataclass(frozen=True)
class ReportContext:
    """What the report shows beyond the `CaseRecord`. `verification` is None when the
    caller could not run verification; the report then says so instead of guessing."""

    generated_at: datetime
    verification: VerificationReport | None = None
    custody: tuple[CustodyEntry, ...] = ()
    anchors: tuple[ChainAnchor, ...] = field(default_factory=tuple)


def _text(value: object, style: ParagraphStyle = _CELL) -> Paragraph:
    return Paragraph(escape(str(value)), style)


def _key_value_table(rows: list[tuple[str, object]], mono_keys: frozenset[str] = frozenset()) -> Table:
    data = [
        [_text(key), _text(value, _MONO if key in mono_keys else _CELL)] for key, value in rows
    ]
    table = Table(data, colWidths=[42 * mm, 128 * mm], splitInRow=1)
    table.setStyle(_TABLE_STYLE)
    return table


def _timestamp_line(seal: SealRecord) -> str:
    if seal.timestamp_status is not TimestampStatus.GRANTED:
        return "PENDING — no trusted timestamp has been obtained for this evidence yet"
    token = f"{len(seal.rfc3161_token)}-byte token stored" if seal.rfc3161_token else "no token"
    return f"GRANTED by {seal.tsa_url} (TSA clock {seal.timestamp_gen_time}; {token})"


def _seal_section(seal: SealRecord) -> list:
    rows = [
        ("Filename", seal.pcap_filename),
        ("Size (bytes)", seal.pcap_size_bytes),
        ("BLAKE3", seal.pcap_hash),
        ("SHA-256", seal.sha256_hash),
        ("Received at (UTC)", seal.received_at.isoformat()),
        ("RFC 3161 timestamp", _timestamp_line(seal)),
    ]
    return [
        Paragraph("Evidence seal", _STYLES["Heading2"]),
        _key_value_table(rows, mono_keys=frozenset({"BLAKE3", "SHA-256"})),
    ]


def _finding_section(number: int, finding: Finding) -> list:
    title = f"{number}. [{finding.severity.value.upper()}] {finding.detector} — {finding.what}"
    measurements = [(key, value) for key, value in finding.supporting_data.items()]
    return [
        Spacer(1, 6 * mm),
        Paragraph(escape(title), _STYLES["Heading3"]),
        _key_value_table([("Evidence", finding.evidence), ("Why", finding.why)]),
        Spacer(1, 2 * mm),
        _key_value_table(measurements),
    ]


def _check_row(check: CheckResult) -> list[Paragraph]:
    return [_text(check.name), _text(_CHECK_STATE[check.passed]), _text(check.evidence)]


def _verification_section(context: ReportContext) -> list:
    heading = Paragraph("Integrity verification", _STYLES["Heading2"])
    report = context.verification
    if report is None:
        note = "Verification could not be run when this report was generated."
        return [heading, Paragraph(note, _STYLES["BodyText"])]
    summary = _key_value_table([
        ("Verdict", report.verdict.value.upper()),
        ("Checked at (UTC)", context.generated_at.isoformat(timespec="seconds")),
    ])
    header = [_text("Check"), _text("Result"), _text("Evidence")]
    checks = Table([header, *(_check_row(check) for check in report.checks)],
                   colWidths=[34 * mm, 20 * mm, 116 * mm], repeatRows=1, splitInRow=1)
    checks.setStyle(_HEADER_ROW_STYLE)
    return [heading, summary, Spacer(1, 2 * mm), checks]


def _custody_row(entry: CustodyEntry) -> list[Paragraph]:
    return [
        _text(entry.index),
        _text(entry.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"), _SMALL_MONO),
        _text(entry.event_type),
        _text(entry.detail),
        _text(entry.entry_hash[:_SHORT_HASH], _SMALL_MONO),
        _text(entry.prev_hash[:_SHORT_HASH], _SMALL_MONO),
    ]


def _anchor_line(anchor: ChainAnchor) -> str:
    when = (f"TSA clock {anchor.timestamp_gen_time}"
            if anchor.timestamp_status is TimestampStatus.GRANTED else "no TSA token yet")
    return (f"entry {anchor.head_index}, {anchor.timestamp_status.value.upper()} "
            f"({when}), taken {anchor.anchored_at.isoformat(timespec='seconds')}")


def _custody_summary(context: ReportContext) -> Table:
    head = context.custody[-1]
    rows: list[tuple[str, object]] = [
        ("Entries", len(context.custody)),
        ("Chain head (entry hash)", head.entry_hash),
    ]
    if context.anchors:
        rows.append(("Latest anchor", _anchor_line(context.anchors[-1])))
    return _key_value_table(rows, mono_keys=frozenset({"Chain head (entry hash)"}))


def _custody_section(context: ReportContext) -> list:
    heading = Paragraph("Chain of custody", _STYLES["Heading2"])
    if not context.custody:
        return [heading, Paragraph("No custody entries are recorded for this case.",
                                   _STYLES["BodyText"])]
    intro = Paragraph(
        "Each entry embeds the hash of the entry before it, so a changed or removed "
        f"entry breaks every later link. Hashes are shortened to {_SHORT_HASH} "
        "characters here; the chain head is printed in full.", _STYLES["BodyText"])
    header = [_text(name) for name in ("#", "UTC time", "Event", "Detail", "Entry hash", "Prev hash")]
    table = Table([header, *(_custody_row(entry) for entry in context.custody)],
                  colWidths=[9 * mm, 33 * mm, 18 * mm, 52 * mm, 29 * mm, 29 * mm], repeatRows=1, splitInRow=1)
    table.setStyle(_HEADER_ROW_STYLE)
    return [heading, intro, Spacer(1, 2 * mm), _custody_summary(context), Spacer(1, 2 * mm), table]


def _findings_section(findings: tuple[Finding, ...]) -> list:
    story: list = [Paragraph(f"Findings ({len(findings)})", _STYLES["Heading2"])]
    if not findings:
        story.append(Paragraph("No detector fired on this capture.", _STYLES["BodyText"]))
    for number, finding in enumerate(findings, start=1):
        story.extend(_finding_section(number, finding))
    return story


_FRAMING = ("This report is generated from the sealed record. The evidence is "
            "tamper-evident: any change to the capture or its custody chain is detected "
            "by the verification below. It is designed toward admissibility; whether it "
            "is admitted is for the court.")


def build_case_pdf(record: CaseRecord, context: ReportContext) -> bytes:
    """Return the forensic report for `record` as PDF bytes."""
    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer, pagesize=A4, title=f"NetForensics case {record.case_id}",
        leftMargin=20 * mm, rightMargin=20 * mm, topMargin=18 * mm, bottomMargin=18 * mm,
    )
    overview = _key_value_table([
        ("Case ID", record.case_id), ("Flows analysed", record.flow_count),
        *([("Not analysed", record.capture_note)] if record.capture_note else []),
        ("Report generated (UTC)", context.generated_at.isoformat(timespec="seconds")),
    ])
    story: list = [
        Paragraph("NetForensics — Forensic Report", _STYLES["Title"]),
        Paragraph(_FRAMING, _STYLES["BodyText"]), Spacer(1, 3 * mm), overview,
        Spacer(1, 4 * mm), *_seal_section(record.seal),
        Spacer(1, 6 * mm), *_verification_section(context),
        Spacer(1, 6 * mm), *_findings_section(record.findings),
        Spacer(1, 6 * mm), *_custody_section(context),
    ]
    document.build(story)
    return buffer.getvalue()
