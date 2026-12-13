"""Building a stored case's forensic PDF — the one path shared by the API and the CLI.

Verification runs read-only here: generating a report never appends to the custody
chain, so downloading the report twice cannot change what it reports.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone

from backend.case_verification import verify_stored
from backend.config import Config
from backend.db.storage import Storage
from backend.evidence.timestamp import TokenVerifier
from backend.report.pdf import ReportContext, build_case_pdf


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def build_stored_case_pdf(storage: Storage, case_id: str, config: Config,
                          verify_token: TokenVerifier | None = None,
                          clock: Callable[[], datetime] = _utc_now) -> bytes:
    """Load the case, verify it read-only and render the report. Raises
    CaseNotFoundError for an unknown case."""
    record = storage.cases.load(case_id)
    context = ReportContext(
        generated_at=clock(),
        verification=verify_stored(storage, case_id, config, verify_token),
        custody=storage.custody.entries(case_id),
        anchors=storage.anchors.anchors(case_id),
    )
    return build_case_pdf(record, context)
