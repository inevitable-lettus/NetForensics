"""Bind a case's findings to its custody chain.

The chain and the seal protect the capture, but the findings are what a report prints.
Their digest is written into the `analyze` custody entry, so editing, removing or planting
a finding (or changing the flow count or the capture note) in the database shows up when
the case is verified.

    digest = tagged SHA-256 (see custody.py) over canonical JSON of
             {"capture_note", "findings": [every Finding field], "flow_count"}
    Floats are written as "float:<shortest decimal text>", because canonical JSON has none.
"""

from __future__ import annotations

import json
from collections.abc import Sequence

from backend.evidence.custody import tagged_hash
from backend.models import CaseRecord, CheckResult, CustodyEntry, Finding

CHECK_NAME = "findings_record"
ANALYZE_EVENT = "analyze"
DIGEST_KEY = "findings_sha256"
FINDINGS_TAG = "netforensics/findings/v1"


def _without_floats(value: object) -> object:
    if isinstance(value, float):
        return f"float:{value!r}"
    if isinstance(value, dict):
        return {key: _without_floats(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_without_floats(item) for item in value]
    return value


def _body(finding: Finding) -> dict[str, object]:
    stored_form = json.loads(json.dumps(finding.supporting_data))  # as the database returns it
    return {"detector": finding.detector, "what": finding.what, "why": finding.why,
            "supporting_data": _without_floats(stored_form), "evidence": finding.evidence,
            "severity": finding.severity.value}


def findings_digest(record: CaseRecord) -> str:
    return tagged_hash(FINDINGS_TAG, {
        "capture_note": record.capture_note,
        "findings": [_body(finding) for finding in record.findings],
        "flow_count": record.flow_count,
    })


def findings_summary(record: CaseRecord) -> list[dict[str, str]]:
    """The short, readable list the `analyze` entry carries next to the digest."""
    return [{"detector": f.detector, "severity": f.severity.value, "what": f.what}
            for f in record.findings]


def check_findings(record: CaseRecord, entries: Sequence[CustodyEntry]) -> CheckResult:
    """Do the stored findings still match what the chain recorded at analysis time?"""
    analysed = next((entry for entry in entries if entry.event_type == ANALYZE_EVENT), None)
    if analysed is None:
        return CheckResult(CHECK_NAME, False, "The custody log has no analyze entry, so the "
                           "findings cannot be tied to this case.")
    if DIGEST_KEY not in analysed.payload:
        return _check_summary(record, analysed)
    recorded, measured = analysed.payload[DIGEST_KEY], findings_digest(record)
    if recorded != measured:
        return CheckResult(CHECK_NAME, False, f"The stored findings were changed after the "
                           f"analysis: they hash to {measured}, but custody entry "
                           f"{analysed.index} recorded {recorded}.")
    return CheckResult(CHECK_NAME, True, f"The {len(record.findings)} stored finding(s) and the "
                       f"flow count hash to {measured}, as custody entry {analysed.index} "
                       "recorded at analysis time.")


def _check_summary(record: CaseRecord, analysed: CustodyEntry) -> CheckResult:
    """Cases stored before the digest existed recorded only a summary. It can prove a
    change, but it cannot prove that the evidence text is untouched."""
    same = (analysed.payload.get("findings") == findings_summary(record)
            and analysed.payload.get("flow_count") == record.flow_count)
    if not same:
        return CheckResult(CHECK_NAME, False, "The stored findings differ from the summary in "
                           f"custody entry {analysed.index}: they were changed after the analysis.")
    return CheckResult(CHECK_NAME, None, "This case was stored before findings were hashed into "
                       "the custody chain. Their detector, severity and subject match the chain, "
                       "but their evidence text cannot be checked.")
