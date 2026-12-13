"""Load the abuse.ch SSLBL JA3 blocklist (a local CSV file) into a lookup table.

The detector never touches the network or the disk: the pipeline loads the list
here and hands it in. The list's own SHA-256 and "Last updated" line travel with
every finding, so a reader can tell exactly which list a match came from.

File shape (as published, comments start with '#'):

    # Last updated: 2021-08-03 14:33:44 UTC
    # ja3_md5,Firstseen,Lastseen,Listingreason
    b386946a5a44d1ddcc843bc75336dfce,2017-07-14 18:08:15,2019-07-27 20:42:54,Dridex
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

_MD5 = re.compile(r"[0-9a-f]{32}")
_UPDATED = re.compile(r"#\s*Last updated:\s*(.+?)\s*#?\s*$")


class BlocklistFormatError(ValueError):
    """The file is not an SSLBL JA3 CSV; the message names the first bad line."""


@dataclass(frozen=True)
class Ja3Blocklist:
    """JA3 MD5 -> listing reason (malware family), plus where the list came from."""

    entries: dict[str, str]
    source: str
    sha256: str
    last_updated: str | None

    def reason(self, ja3: str) -> str | None:
        return self.entries.get(ja3)


def _parse_line(number: int, line: str) -> tuple[str, str]:
    fields = [field.strip() for field in line.split(",")]
    if len(fields) < 4 or not _MD5.fullmatch(fields[0].lower()):
        raise BlocklistFormatError(f"line {number} is not 'ja3_md5,Firstseen,Lastseen,"
                                   f"Listingreason': {line[:80]!r}")
    return fields[0].lower(), ",".join(fields[3:]) or "unspecified"


def parse_blocklist(text: str, source: str, sha256: str) -> Ja3Blocklist:
    """Parse the CSV text. Raises BlocklistFormatError on a malformed data line."""
    entries: dict[str, str] = {}
    last_updated = None
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if line.startswith("#"):
            match = _UPDATED.match(line)
            last_updated = match.group(1) if match else last_updated
            continue
        if line:
            ja3, reason = _parse_line(number, line)
            entries[ja3] = reason
    return Ja3Blocklist(entries, source, sha256, last_updated)


def load_blocklist(path: str | Path) -> Ja3Blocklist | None:
    """Read the list from disk; None when the file does not exist (JA3 matching is
    then skipped and the case records that it was)."""
    path = Path(path)
    if not path.is_file():
        return None
    data = path.read_bytes()
    text = data.decode("utf-8", errors="replace")
    return parse_blocklist(text, str(path), hashlib.sha256(data).hexdigest())
