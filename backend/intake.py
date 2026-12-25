"""Case intake — the one path a pcap takes from "offered" to "stored case", shared by
the API and the CLI so both seal, store and timestamp evidence the same way.

    stage_and_validate : stream the bytes into staging, check it is a real capture
    seal_and_store     : seal + analyse, commit the blob, save the case with its first
                         custody entries, one TSA try, anchor the chain
    append_custody     : chain events onto a case, then anchor the new head
    record_grant       : chain the fact that a PENDING seal got its timestamp

Interface concerns (HTTP status codes, CLI exit codes, printing) stay with the
callers; this module only raises the typed errors they translate.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path

from backend.config import Config
from backend.db.interfaces import CaseRepository, CustodyAppendError
from backend.db.storage import Storage
from backend.evidence.anchor import anchor_event, take_anchor
from backend.evidence.custody import CustodyEvent, build_entry
from backend.evidence.findings_record import (
    ANALYZE_EVENT,
    DIGEST_KEY,
    findings_digest,
    findings_summary,
)
from backend.evidence.timestamp import grant_event
from backend.evidence.tsa_client import Timestamper, retry_pending
from backend.ingest.pcap_validation import validate_pcap_file
from backend.models import CaseRecord, CustodyEntry, SealRecord, TimestampStatus
from backend.parse.sslbl import Ja3Blocklist, load_blocklist
from backend.pipeline import analyze_pcap

logger = logging.getLogger(__name__)
_APPEND_ATTEMPTS = 5


def stage_and_validate(
    storage: Storage, case_id: str, filename: str, read_chunk: Callable[[], bytes],
    config: Config,
) -> Path:
    """Stage an upload and refuse it unless it is a capture. Raises `ValueError` when
    it is over the size limit, or `InvalidCaptureError` (a `ValueError`) when it is
    not a pcap. A refused or interrupted upload never leaves staged bytes behind."""
    try:
        staged = storage.evidence.stage_upload(
            case_id, filename, read_chunk, config.ingest.max_upload_bytes
        )
        validate_pcap_file(staged)
    except BaseException:
        storage.evidence.discard_staged(case_id)
        raise
    return staged


def seal_and_store(
    storage: Storage, case_id: str, staged: Path, config: Config,
    timestamper: Timestamper | None = None,
) -> CaseRecord:
    """Seal and analyse the staged capture, move it to its content address, save the
    case together with its first custody entries, then try once to timestamp and anchor
    it. The seal is taken on the staged bytes; the commit is a hard link, so they never
    change. Once the case is saved, nothing later can fail the intake.
    Raises `StoredEvidenceCorruptError` if identical evidence is already stored but
    no longer matches its hash."""
    try:
        blocklist = load_blocklist(config.tls_client.sslbl_cache_path)
        record = analyze_pcap(case_id, str(staged), config, blocklist)
    except BaseException:
        storage.evidence.discard_staged(case_id)
        raise
    storage.evidence.commit(staged, record.seal.sha256_hash)
    storage.cases.save(record, _chained(record.seal, None, _intake_events(record, blocklist, config)))
    granted = _try_timestamp_once(storage.cases, case_id, timestamper, config)
    try:
        append_custody(storage, granted.seal, case_id, _grant_events(granted), timestamper, config)
    except (sqlite3.Error, OSError, ValueError):
        logger.exception("Anchoring case %s failed; verify will say it was never anchored.", case_id)
    return granted


def _try_timestamp_once(
    cases: CaseRepository, case_id: str, timestamper: Timestamper | None, config: Config
) -> CaseRecord:
    """One attempt at intake so a caller never waits through backoff. Any failure
    leaves the seal PENDING for `retry_all_pending`; it never fails the intake."""
    if timestamper is not None:
        try:
            retry_pending(case_id, cases, timestamper, config, attempts=1)
        except Exception:  # noqa: BLE001 — the case is already safely stored as PENDING
            logger.exception("Timestamping case %s failed; seal left PENDING.", case_id)
    return cases.load(case_id)


def _grant_events(record: CaseRecord) -> list[CustodyEvent]:
    if record.seal.timestamp_status is not TimestampStatus.GRANTED:
        return []
    return [grant_event(record.case_id, record.seal)]


def record_grant(storage: Storage, case_id: str, timestamper: Timestamper | None,
                 config: Config) -> None:
    """Chain and anchor the token a retry just stored. If another process appends to the
    chain at the same moment, try again on the new head."""
    record = storage.cases.load(case_id)
    for attempt in range(_APPEND_ATTEMPTS):
        try:
            append_custody(storage, record.seal, case_id, _grant_events(record), timestamper, config)
            return
        except CustodyAppendError:
            if attempt == _APPEND_ATTEMPTS - 1:
                raise


def _chained(seal: SealRecord, head: CustodyEntry | None,
             events: Sequence[CustodyEvent]) -> list[CustodyEntry]:
    entries: list[CustodyEntry] = []
    for event in events:
        head = build_entry(seal, head, event, datetime.now(timezone.utc))
        entries.append(head)
    return entries


def append_custody(
    storage: Storage, seal: SealRecord, case_id: str, events: Sequence[CustodyEvent],
    timestamper: Timestamper | None, config: Config,
) -> None:
    """Chain `events` after the stored head, then anchor the new head (one TSA try;
    PENDING if it fails) and record the anchor as a custody event of its own."""
    head = storage.custody.head(case_id)
    for entry in _chained(seal, head, events):
        storage.custody.append(entry)
        head = entry
    if head is None:
        raise ValueError(f"case {case_id} has no custody entry to anchor")
    anchor = take_anchor(head, datetime.now(timezone.utc), timestamper, config.evidence.tsa_url)
    storage.anchors.append(anchor)
    storage.custody.append(build_entry(seal, head, anchor_event(anchor), datetime.now(timezone.utc)))


def _blocklist_record(blocklist: Ja3Blocklist | None, config: Config) -> tuple[str, dict | None]:
    """How the JA3 check ran, for the analyze event: which list (by SHA-256), or that
    it was skipped, so an empty JA3 result is never read as a clean one."""
    if blocklist is None:
        path = config.tls_client.sslbl_cache_path
        return f" JA3 not checked: no blocklist at {path}.", None
    return (f" JA3 checked against {len(blocklist.entries)} SSLBL entries "
            f"(list updated {blocklist.last_updated or 'unknown'}).",
            {"source": blocklist.source, "sha256": blocklist.sha256,
             "last_updated": blocklist.last_updated, "entries": len(blocklist.entries)})


def _intake_events(record: CaseRecord, blocklist: Ja3Blocklist | None,
                   config: Config) -> list[CustodyEvent]:
    seal = record.seal
    ja3_note, ja3_list = _blocklist_record(blocklist, config)
    return [
        CustodyEvent(record.case_id, "ingest",
                     f"Received and sealed {seal.pcap_filename} ({seal.pcap_size_bytes} bytes).",
                     {"pcap_hash": seal.pcap_hash, "sha256_hash": seal.sha256_hash,
                      "pcap_size_bytes": seal.pcap_size_bytes}),
        CustodyEvent(record.case_id, ANALYZE_EVENT,
                     f"Analysed: {record.flow_count} flows, {len(record.findings)} findings."
                     + ja3_note + (f" {record.capture_note}" if record.capture_note else ""),
                     {"flow_count": record.flow_count, "ja3_blocklist": ja3_list,
                      "capture_note": record.capture_note,
                      "findings": findings_summary(record),
                      DIGEST_KEY: findings_digest(record)}),
    ]
