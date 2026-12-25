# Configuration

All thresholds and settings live in one place, `backend/config.py`. Detectors import them;
none is hard-coded elsewhere. There are no command-line flags or environment variables to
change them: a finding must be reproducible from the capture and the program alone. To use
different values, edit the file (it is a frozen dataclass) and keep the change with the case
notes.

The detector values were set on 2026-12-25 from labelled captures; measured results are in
`docs/evaluation.md`. Values marked *proposed* are still untuned.

## DNS exfiltration

| Setting | Default | Meaning |
|---|---|---|
| `benign_entropy_baseline` | 2.8 | Median of ordinary names; quoted in evidence. |
| `entropy_threshold` | 3.5 | Bits per character for a "coded" name. |
| `subdomain_length_threshold` | 30 | Characters for a "coded" name. |
| `coded_names_threshold` | 10 | Different coded names in one window. |
| `distinct_names_threshold` | 30 | Different names of any kind in one window (needs one long name). |
| `window_secs` | 60 | Sliding window length. |

## C2 beaconing

| Setting | Default | Meaning |
|---|---|---|
| `min_connections` | 20 | Connections needed to judge regularity. |
| `min_gap_secs` | 0.25 | Shorter regular gaps are bursts. |
| `max_coefficient_of_variation` | 0.15 | At or below this, the gap is steady. |
| `min_connections_two_gaps` | 100 | Connections needed for the two-gap shape. |
| `min_two_gap_share` | 0.9 | Share of gaps at one of two lengths. |
| `tolerance` | 0.1 | "Same" gap or size: within this fraction. |
| `min_same_size_share` | 0.9 | Same-size share that raises MEDIUM to HIGH. |
| `max_distinct_ports` | 10 | A pair using more ports is not judged as a beacon. |

## Port scan

| Setting | Default | Meaning |
|---|---|---|
| `distinct_ports_threshold` | 20 | Fruitless connections: different ports on one host. |
| `distinct_hosts_threshold` | 20 | Fruitless connections: different hosts on one port. |
| `distinct_targets_threshold` | 50 | Fruitless connections: different host-and-port pairs. |
| `web_ports` | 80, 443 | Ports where an accepted but unused connection is ignored. |
| `window_secs` | 60 | Sliding window length. |

## JA3 fingerprinting

| Setting | Default | Meaning |
|---|---|---|
| `shared_with_clean_software` | two Tofsee entries | Listed fingerprints that clean machines also match. A finding for one is rated LOW. |

## Allowlists

| Setting | Default | Effect |
|---|---|---|
| `dns_parent_domains` | `cloudfront.net`, `akamaihd.net`, `googleusercontent.com`, `amazonaws.com` | DNS findings for these parents (and their subdomains) are suppressed. |
| `beacon_dst_ips` | none | Beacon findings to these destinations are suppressed. |
| `beacon_dst_cidrs` | `224.0.0.0/4`, `255.255.255.255/32`, `ff00::/8` | Multicast and broadcast destinations are skipped by the beacon detector. |

## Ingest

| Setting | Default | Meaning |
|---|---|---|
| `max_upload_bytes` | 512 MiB (*proposed*) | Larger captures are refused. |
| `upload_chunk_bytes` | 1 MiB | Streaming size; a capture is never buffered whole. |

## Evidence layer

| Setting | Default | Meaning |
|---|---|---|
| `hash_algorithm` | `blake3` | Primary seal hash (SHA-256 is always computed too). |
| `hash_chunk_bytes` | 1 MiB | Streaming read size. |
| `tsa_url` | `https://freetsa.org/tsr` | The timestamp authority. |
| `tsa_timeout_secs` | 5 | One total deadline per attempt. |
| `allow_offline_fallback` | true | An unreachable authority gives `PENDING`, never a failure and never a fake. |
| `tsa_max_reply_bytes` | 64 KiB | Larger replies are refused. |
| `tsa_retry_attempts` | 3 | Attempts per case in `retry-timestamps`. |
| `tsa_retry_backoff_secs` / `_max_secs` | 2.0 / 30.0 | Exponential backoff base and cap. |
| `tsa_batch_stop_after_unavailable` | 3 | Cases in a row that find the authority down before a retry run stops. |
| `tsa_cert_path`, `tsa_ca_path` | `backend/evidence/certs/...` | The pinned authority certificate and its CA. |
| `evidence_store_dir` | `evidence_store` | Default store location (`--store` overrides). |
| `db_path` | `evidence_store/netforensics.sqlite` | The database inside the store. |
