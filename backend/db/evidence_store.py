"""Content-addressed, write-once evidence store for uploaded pcaps.

Layout under the store root:
    staging/<case_id>/<filename>     upload in progress (not yet sealed)
    blobs/<sha256 hex>               committed evidence, read-only (0o444)

Committing re-hashes the staged file with the shared `hash_file` and refuses it if
the SHA-256 does not match the name it is being stored under. It is then hard-linked
into place on the same filesystem, so the sealed bytes are never rewritten. Identical
evidence uploaded twice maps to one blob, and an existing blob is never overwritten.
SHA-256 names the blob because it is the digest the RFC 3161 token covers, so a
blob can be checked against its timestamp with stock tools (`openssl ts -verify`).
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Callable
from pathlib import Path

from backend.db.interfaces import EvidenceMismatchError, validate_case_id
from backend.evidence.seal import hash_file
from backend.printable import printable

_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_READ_ONLY = 0o444
_MAX_NAME_BYTES = 255  # the limit of common filesystems
_MAX_SUFFIX_CHARS = 16


class EvidenceNotFoundError(LookupError):
    """No committed evidence exists under the requested digest."""


class StoredEvidenceCorruptError(EvidenceMismatchError):
    """An already-stored blob no longer hashes to its own name."""


def _require_intact(blob: Path) -> None:
    """Dedupe must not vouch for a blob it has not checked: re-hash the existing copy
    and refuse loudly if it was altered, rather than silently keeping it."""
    actual = hash_file(str(blob)).sha256_hex
    if actual != blob.name:
        raise StoredEvidenceCorruptError(
            f"Stored evidence {blob.name} now hashes to {actual}: the stored copy was "
            "altered. It is left in place for investigation."
        )


def _storable_name(filename: str) -> str:
    """The upload's own name, made safe to use and record: the basename only (it cannot
    escape the staging directory), odd characters escaped, and cut to fit the filesystem."""
    name = printable(Path(filename).name)
    if name in ("", ".", ".."):
        return "upload.pcap"
    suffix = Path(name).suffix if len(Path(name).suffix) <= _MAX_SUFFIX_CHARS else ""
    kept_bytes = _MAX_NAME_BYTES - len(suffix.encode())
    stem = name.removesuffix(suffix).encode()[:kept_bytes].decode(errors="ignore")
    return stem + suffix


class ContentAddressedEvidenceStore:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.staging = root / "staging"
        self.blobs = root / "blobs"

    def stage_upload(
        self, case_id: str, filename: str, read_chunk: Callable[[], bytes], max_bytes: int
    ) -> Path:
        """Stream an upload into staging. Raises `ValueError` if it exceeds
        `max_bytes`; the caller cleans up via `discard_staged`."""
        directory = self.staging / validate_case_id(case_id)
        directory.mkdir(parents=True, exist_ok=False)
        destination = directory / _storable_name(filename)
        written = 0
        with destination.open("wb") as out:
            while chunk := read_chunk():
                written += len(chunk)
                if written > max_bytes:
                    raise ValueError(f"Upload exceeds the {max_bytes}-byte limit.")
                out.write(chunk)
        return destination

    def commit(self, staged_path: Path, sha256_hex: str) -> Path:
        """Move a sealed upload to its content address and make it read-only. If the
        same evidence is already stored, the staged copy is dropped. The staging
        directory is removed either way, including when the bytes are refused."""
        if not staged_path.resolve().is_relative_to(self.staging.resolve()):
            raise ValueError(f"{staged_path} is not a staged upload.")
        try:
            destination = self._blob_path(sha256_hex)
            actual = hash_file(str(staged_path)).sha256_hex
            if actual != sha256_hex:
                raise EvidenceMismatchError(
                    f"Staged bytes hash to SHA-256 {actual}, not the claimed {sha256_hex}."
                )
            destination.parent.mkdir(parents=True, exist_ok=True)
            self._link_once(staged_path, destination)
        finally:
            shutil.rmtree(staged_path.parent, ignore_errors=True)
        return destination

    @staticmethod
    def _link_once(staged_path: Path, destination: Path) -> None:
        """Hard-link the staged file into place. `os.link` refuses an existing
        target atomically, so two concurrent commits of the same evidence can never
        overwrite a stored blob; the loser keeps the existing one after re-hashing it."""
        try:
            os.link(staged_path, destination)
        except FileExistsError:
            _require_intact(destination)
            return
        destination.chmod(_READ_ONLY)

    def discard_staged(self, case_id: str) -> None:
        """Remove an upload that never got sealed (failed validation / oversize)."""
        shutil.rmtree(self.staging / validate_case_id(case_id), ignore_errors=True)

    def path_for(self, sha256_hex: str) -> Path:
        path = self._blob_path(sha256_hex)
        if not path.is_file():
            raise EvidenceNotFoundError(sha256_hex)
        return path

    def _blob_path(self, sha256_hex: str) -> Path:
        if not _SHA256_HEX.fullmatch(sha256_hex):
            raise ValueError(f"Not a SHA-256 hex digest: {sha256_hex!r}")
        return self.blobs / sha256_hex
