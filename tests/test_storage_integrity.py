"""What the store must hold to when it is busy, shared between processes, or edited."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.case_verification import record_verification, verify_stored
from backend.config import CONFIG, EvidenceConfig
from backend.db import sqlite_db
from backend.db.interfaces import CustodyAppendError
from backend.db.storage import Storage
from backend.evidence.custody import CustodyEvent, build_entry
from backend.intake import record_grant
from backend.models import CaseRecord, Verdict
from backend.pipeline import analyze_pcap
from tests.fixtures.packets import syn_frame, write_timed_pcap

CASE = "a" * 32
GEN = datetime(2026, 12, 25, tzinfo=timezone.utc)


def _open(root: Path) -> Storage:
    return Storage.open(EvidenceConfig(evidence_store_dir=str(root), db_path=str(root / "nf.sqlite")))


def _pcap(tmp_path: Path) -> Path:
    packets = [(1_700_000_000.0 + i * 60, syn_frame("10.0.0.5", "203.0.113.7", 40000 + i, 443))
               for i in range(CONFIG.c2_beacon.min_connections)]
    return write_timed_pcap(tmp_path / "beacon.pcap", packets)


def _client(storage: Storage) -> TestClient:
    return TestClient(create_app(storage, timestamper=lambda _sha: (b"token", GEN),
                                 verify_token=lambda _token, _sha: GEN),
                      raise_server_exceptions=False)


def _upload(client: TestClient, tmp_path: Path) -> str:
    reply = client.post("/api/cases", files={"file": ("b.pcap", _pcap(tmp_path).read_bytes())})
    assert reply.status_code == 201, reply.text
    return reply.json()["case_id"]


def _edit(root: Path, *statements: str) -> None:
    """Edit the database file the way someone with write access could."""
    with sqlite3.connect(root / "nf.sqlite") as database:
        triggers = database.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")
        for (name,) in triggers.fetchall():
            database.execute(f"DROP TRIGGER {name}")
        for statement in statements:
            database.execute(statement)


def _record(tmp_path: Path) -> CaseRecord:
    return analyze_pcap(CASE, str(_pcap(tmp_path)))


def test_a_case_is_never_stored_without_its_custody_entries(tmp_path: Path):
    storage, record = _open(tmp_path), _record(tmp_path)
    entry = build_entry(record.seal, None, CustodyEvent(CASE, "ingest", "x"), GEN)
    with pytest.raises(CustodyAppendError):
        storage.cases.save(record, [entry, entry])  # the second cannot be stored
    with pytest.raises(LookupError):
        storage.cases.load(CASE)
    storage.cases.save(record, [entry])
    assert storage.custody.entries(CASE) == (entry,)


def test_a_failed_anchor_does_not_lose_the_upload(tmp_path: Path, monkeypatch):
    storage = _open(tmp_path / "store")

    def locked(_anchor):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(storage.anchors, "append", locked)
    client = _client(storage)
    case_id = _upload(client, tmp_path)
    assert verify_stored(storage, case_id, CONFIG, lambda _t, _s: GEN).verdict is Verdict.INCOMPLETE


def test_many_uploads_at_once_are_all_stored_whole(tmp_path: Path):
    storage = _open(tmp_path / "store")
    client, content = _client(storage), _pcap(tmp_path).read_bytes()
    with ThreadPoolExecutor(max_workers=12) as pool:
        replies = list(pool.map(
            lambda _: client.post("/api/cases", files={"file": ("b.pcap", content)}), range(24)))
    assert [reply.status_code for reply in replies] == [201] * 24
    for reply in replies:
        report = verify_stored(storage, reply.json()["case_id"], CONFIG, lambda _t, _s: GEN)
        assert report.verdict is Verdict.INTACT


def test_a_write_during_verification_is_not_read_as_tampering(tmp_path: Path, monkeypatch):
    """Another process verifies the case between our read of the chain and of the anchors."""
    storage = _open(tmp_path / "store")
    case_id = _upload(_client(storage), tmp_path)
    import backend.db.case_snapshot as snapshot_module
    real, other = snapshot_module.read_entries, _open(tmp_path / "store")

    def read_then_race(connection, case):
        entries = real(connection, case)
        if not raced:
            raced.append(True)
            with ThreadPoolExecutor(1) as pool:
                pool.submit(_verify_elsewhere, other, case).exception(timeout=0.5)
        return entries

    raced: list[bool] = []
    monkeypatch.setattr(sqlite_db, "_BUSY_TIMEOUT_SECS", 0.1)
    monkeypatch.setattr(snapshot_module, "read_entries", read_then_race)
    assert verify_stored(storage, case_id, CONFIG, lambda _t, _s: GEN).verdict is Verdict.INTACT


def _verify_elsewhere(storage: Storage, case_id: str) -> None:
    report = verify_stored(storage, case_id, CONFIG, lambda _t, _s: GEN)
    record_verification(storage, case_id, report, lambda _s: (b"token", GEN), CONFIG)


@pytest.mark.parametrize("statement", [
    "UPDATE seals SET sha256_hash = upper(sha256_hash)",
    "UPDATE seals SET received_at = 'x'",
    "UPDATE custody_entries SET timestamp = 'x' WHERE idx = 0",
    "UPDATE custody_entries SET payload_json = '{' WHERE idx = 0",
    "UPDATE findings SET severity = 'x'",
    "DELETE FROM seals",
    "UPDATE findings SET evidence = CAST(x'ff' AS TEXT)",
    "UPDATE findings SET supporting_data_json = '[1]'",
    "UPDATE custody_entries SET detail = CAST(x'ff' AS TEXT) WHERE idx = 1",
    pytest.param("UPDATE custody_entries SET payload_json = '" + "[" * 100_000 + "' WHERE idx = 1",
                 id="deeply nested payload"),
])
def test_unreadable_rows_are_altered_not_a_crash(tmp_path: Path, statement: str):
    storage = _open(tmp_path / "store")
    client = _client(storage)
    case_id = _upload(client, tmp_path)
    _edit(tmp_path / "store", statement)
    reply = client.post(f"/api/cases/{case_id}/verify")
    assert reply.status_code == 200 and reply.json()["verdict"] == "altered"
    assert client.get(f"/api/cases/{case_id}").status_code in (200, 409)
    assert client.get(f"/api/cases/{case_id}/report.pdf").status_code in (200, 409)


def test_planted_findings_are_caught(tmp_path: Path):
    storage = _open(tmp_path / "store")
    client = _client(storage)
    case_id = _upload(client, tmp_path)
    _edit(tmp_path / "store", "UPDATE findings SET evidence = 'nothing to see'")
    report = client.post(f"/api/cases/{case_id}/verify").json()
    failed = [check["name"] for check in report["checks"] if check["passed"] is False]
    assert report["verdict"] == "altered" and failed == ["findings_record"]


def test_tamper_test_on_an_emptied_file_is_409(tmp_path: Path):
    storage = _open(tmp_path / "store")
    client = _client(storage)
    case_id = _upload(client, tmp_path)
    blob = storage.evidence.path_for(storage.cases.load(case_id).seal.sha256_hash)
    blob.chmod(0o644)
    blob.write_bytes(b"")
    assert client.post(f"/api/cases/{case_id}/tamper-test").status_code == 409


def test_a_database_from_before_capture_notes_is_upgraded(tmp_path: Path):
    path = tmp_path / "nf.sqlite"
    with sqlite3.connect(path) as database:
        database.execute("CREATE TABLE cases (case_id TEXT PRIMARY KEY, flow_count INTEGER NOT NULL,"
                         " created_at TEXT NOT NULL)")
    storage, record = _open(tmp_path), _record(tmp_path)
    storage.cases.save(record)
    assert storage.cases.load(CASE) == record


def test_a_grant_is_chained_even_when_another_writer_moves_the_head(tmp_path: Path, monkeypatch):
    storage = _open(tmp_path / "store")
    case_id = _upload(_client(storage), tmp_path)
    real_append, refused = storage.custody.append, []

    def refuse_once(entry):
        if not refused:
            refused.append(entry)
            raise CustodyAppendError("another writer took this slot")
        real_append(entry)

    monkeypatch.setattr(storage.custody, "append", refuse_once)
    before = len(storage.custody.entries(case_id))
    record_grant(storage, case_id, None, CONFIG)
    events = [entry.event_type for entry in storage.custody.entries(case_id)][before:]
    assert events == ["timestamp", "anchor"]
