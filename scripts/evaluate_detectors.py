"""Score the detectors on the real CIC-IDS2018 host captures listed in
docs/evaluation/cic-ids2018-manifest.tsv (results: docs/evaluation.md).

Each capture is one file inside a 40-60 GB zip on the dataset's public S3 bucket. This
reads just that file by HTTP range, checks its SHA-256, analyses it and deletes it. About
100 MB and 10 s per capture.

Run from the repo root:  python scripts/evaluate_detectors.py final_benign [--limit 5]
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.models import Finding  # noqa: E402
from backend.pipeline import analyze_pcap  # noqa: E402

MANIFEST = ROOT / "docs" / "evaluation" / "cic-ids2018-manifest.tsv"
BUCKET = "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/"
PREFIX = "Original Network Traffic and Log data"
CHUNK = 8 * 1024 * 1024


@dataclass(frozen=True)
class Capture:
    split: str
    day: str
    member: str
    sha256: str


class RemoteFile(io.RawIOBase):
    """Read-only, seekable view of a URL, so `zipfile` can open it without a download."""

    def __init__(self, url: str) -> None:
        self._url = url
        self._position = 0
        request = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(request, timeout=60) as response:
            self._size = int(response.headers["Content-Length"])

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._position, io.SEEK_END: self._size}[whence]
        self._position = base + offset
        return self._position

    def readinto(self, buffer: memoryview) -> int:
        end = min(self._position + len(buffer), self._size)
        if end <= self._position:
            return 0
        header = {"Range": f"bytes={self._position}-{end - 1}"}
        request = urllib.request.Request(self._url, headers=header)
        with urllib.request.urlopen(request, timeout=120) as response:
            data = response.read()
        buffer[: len(data)] = data
        self._position += len(data)
        return len(data)


def load_manifest(split: str) -> list[Capture]:
    with open(MANIFEST, newline="") as handle:
        rows = [Capture(**row) for row in csv.DictReader(handle, delimiter="\t")]
    return [capture for capture in rows if capture.split == split]


def download(capture: Capture, target: Path) -> None:
    url = BUCKET + urllib.parse.quote(f"{PREFIX}/{capture.day}/pcap.zip")
    digest = hashlib.sha256()
    archive = zipfile.ZipFile(io.BufferedReader(RemoteFile(url), CHUNK))
    with archive, archive.open(capture.member) as source, open(target, "wb") as sink:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
            sink.write(chunk)
    if digest.hexdigest() != capture.sha256:
        raise ValueError(f"{capture.member}: SHA-256 mismatch, refusing to analyse")


def findings_for(capture: Capture) -> tuple[Finding, ...]:
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "capture.pcap"
        download(capture, path)
        return analyze_pcap("0" * 32, str(path)).findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("split", choices=["tune_benign", "held_benign", "final_benign",
                                          "tune_mal", "held_mal"])
    parser.add_argument("--limit", type=int, help="only the first N captures")
    args = parser.parse_args()
    captures = load_manifest(args.split)[: args.limit]
    totals: Counter[str] = Counter()
    for capture in captures:
        findings = findings_for(capture)
        totals.update(finding.detector for finding in findings)
        print(f"{capture.day} {Path(capture.member).name}: {len(findings)} finding(s)")
        for finding in findings:
            print(f"  [{finding.severity.value.upper()}] {finding.detector}: {finding.evidence}")
    print(f"{len(captures)} captures: {dict(totals) or 'no findings'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
