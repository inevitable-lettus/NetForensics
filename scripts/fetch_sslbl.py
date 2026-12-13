"""Download the abuse.ch SSLBL JA3 blocklist into the local cache the JA3 detector reads
(`Config.tls_client.sslbl_cache_path`). Detection itself never uses the network.

    python scripts/fetch_sslbl.py              # writes sample-pcaps/sslbl_ja3.cache
    python scripts/fetch_sslbl.py --output F   # somewhere else

The file is checked (every data line parsed) before it replaces the old copy, so a
broken download never leaves a half-written list. The list's terms of use are at
https://sslbl.abuse.ch/blacklist/ . Note its header: it was last updated 2021-08-03.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.config import CONFIG  # noqa: E402
from backend.parse.sslbl import parse_blocklist  # noqa: E402


def download(url: str, max_bytes: int) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{url} sent more than {max_bytes} bytes; refusing it.")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=ROOT / CONFIG.tls_client.sslbl_cache_path)
    args = parser.parse_args(argv)
    cfg = CONFIG.tls_client
    data = download(cfg.sslbl_url, cfg.sslbl_max_bytes)
    sha256 = hashlib.sha256(data).hexdigest()
    listing = parse_blocklist(data.decode("utf-8", errors="replace"), cfg.sslbl_url, sha256)
    if not listing.entries:
        print("error: the download holds no JA3 entries; old copy kept.", file=sys.stderr)
        return 1
    args.output.parent.mkdir(parents=True, exist_ok=True)
    partial = args.output.with_suffix(args.output.suffix + ".part")
    partial.write_bytes(data)
    partial.replace(args.output)
    print(f"wrote {args.output}: {len(listing.entries)} entries, last updated "
          f"{listing.last_updated or 'unknown'}, SHA-256 {sha256}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
