"""One place that builds the concrete stores from config, so the API and the CLI
open storage the same way and depend only on the `interfaces` contracts."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from backend.config import EvidenceConfig
from backend.db.anchor_log import SqliteAnchorLog
from backend.db.case_repository import SqliteCaseRepository
from backend.db.case_snapshot import read_snapshot
from backend.db.custody_log import SqliteCustodyLog
from backend.db.evidence_store import ContentAddressedEvidenceStore
from backend.db.interfaces import (
    AnchorLog,
    CaseRepository,
    CaseSnapshot,
    CustodyLog,
    EvidenceStore,
)


@dataclass(frozen=True)
class Storage:
    cases: CaseRepository
    custody: CustodyLog
    anchors: AnchorLog
    evidence: EvidenceStore
    snapshot: Callable[[str], CaseSnapshot]

    @classmethod
    def open(cls, config: EvidenceConfig) -> Storage:
        db_path = Path(config.db_path)
        return cls(
            cases=SqliteCaseRepository(db_path),
            custody=SqliteCustodyLog(db_path),
            anchors=SqliteAnchorLog(db_path),
            snapshot=partial(read_snapshot, db_path),
            evidence=ContentAddressedEvidenceStore(Path(config.evidence_store_dir)),
        )
