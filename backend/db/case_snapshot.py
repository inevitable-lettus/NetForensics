"""Read everything recorded about one case at one moment.

Verification compares the custody chain with the anchors and the findings. Read one after
another, they can straddle another process's write and look like tampering, so all of them
are read inside a single SQLite read transaction."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from backend.db import sqlite_db
from backend.db.anchor_log import read_anchors
from backend.db.case_repository import read_case
from backend.db.custody_log import read_entries
from backend.db.interfaces import (
    UNREADABLE_ROW,
    CaseSnapshot,
    DamagedRecordError,
    validate_case_id,
)

T = TypeVar("T")


def _readable(what: str, case_id: str, read: Callable[[], T]) -> T:
    try:
        return read()
    except UNREADABLE_ROW as error:
        raise DamagedRecordError(case_id, what, error) from error


def read_snapshot(db_path: Path, case_id: str) -> CaseSnapshot:
    """Raises CaseNotFoundError, or DamagedRecordError when a stored row makes no sense."""
    validate_case_id(case_id)
    with sqlite_db.connect(db_path) as connection:
        connection.execute("BEGIN")
        return _read_all(connection, case_id)


def _read_all(connection: sqlite3.Connection, case_id: str) -> CaseSnapshot:
    return CaseSnapshot(
        record=_readable("case", case_id, lambda: read_case(connection, case_id)),
        entries=_readable("custody", case_id, lambda: read_entries(connection, case_id)),
        anchors=_readable("anchor", case_id, lambda: read_anchors(connection, case_id)),
    )
