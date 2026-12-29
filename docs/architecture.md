# Architecture

System *structure* for NetForensics: the pipeline, the stack, how data flows, the
repo layout, and external-dependency risks. For detector formulas and
evidence-layer mechanics see [`logic.md`](logic.md). For current build state see
[`handoff.md`](handoff.md).

## Four-stage pipeline

```
.pcap  ──▶  Stage 1: Ingest & Seal   [EVIDENCE INTEGRITY]
            Stage 2: Parse to Flows
            Stage 3: Run Explainable Detectors
            Stage 4: Build the Case File  [EVIDENCE INTEGRITY]  ──▶  forensic PDF
```

Stages **1 and 4 are the evidence-integrity differentiator**. Stages 2–3 are
table-stakes traffic analysis. Every stage's output must be explainable and, where it
concerns evidence, independently verifiable.

| Stage | Does | Output |
|---|---|---|
| 1 — Ingest & Seal | Hash the pcap (BLAKE3 + SHA-256) + request an RFC 3161 trusted timestamp **before any analysis**. The digital evidence-bag seal. | Seal record (both hashes, size, timestamp, received-at) |
| 2 — Parse to Flows | Decompose capture into connection flows with extracted features. | Flows w/ features (counts, timing, DNS fields, TLS handshake params) |
| 3 — Run Detectors | Four transparent detectors, each emitting a finding + its triggering evidence. | Findings w/ evidence |
| 4 — Build Case File | Store findings, chain and anchor the custody log (the findings are hashed into it); verify on request; export forensic PDF. | Custody log + PDF report |

## Stack

| Layer | Technology |
|---|---|
| Packet parsing | **dpkt** for packet decoding; our own pcap/pcapng file reader (`parse/capture_file.py`) and TLS ClientHello parser |
| Backend | **Python**, **FastAPI** |
| Detection / stats | Python standard library (Shannon entropy, timing statistics) |
| TLS fingerprinting | **JA3** fingerprint generation; **abuse.ch SSLBL** blocklist as threat-intel source |
| Evidence integrity | **BLAKE3** and **SHA-256** hashing, **RFC 3161** trusted timestamping (FreeTSA, pinned certificate), hash-chained custody log |
| Storage | **SQLite** |
| Report generation | **ReportLab** (forensic PDF) |
| Frontend | **React**, TypeScript, Vite |
| Test data | Synthetic captures, plus CTU, CIC-IDS2018 and published DNS-tunnel captures ([`evaluation.md`](evaluation.md)) |

**Why dpkt only:** one streaming pass is fast enough, and nothing outside pip is needed. An
earlier plan used PyShark (Wireshark's dissectors) for TLS; the ClientHello parser made it
unnecessary. The cost: we cannot claim Wireshark's parsing correctness, only our own tests.
`pyshark`, `numpy` and `scipy` are still listed in `requirements.txt` but unused (#54).

## Data flow

```
pcap file
  └─▶ [Stage 1] BLAKE3 + SHA-256, RFC 3161 timestamp ──▶ seal record (SQLite)
        └─▶ [Stage 2] one dpkt pass ──▶ flows + DNS and TLS features
              └─▶ [Stage 3] 4 detectors ──▶ findings + evidence
                    └─▶ [Stage 4] append-only custody log ──▶ forensic PDF
```

Integrity verification re-hashes the stored pcap and compares against the seal record;
a mismatch makes the verdict ALTERED (all six checks: [`logic.md`](logic.md)).

## Repo layout

```
NetForensics/
├── CLAUDE.md
├── docs/                  handoff · architecture · logic · evaluation · dev-notes · demo-script · plan · archive/
├── backend/
│   ├── intake.py          stage, validate, seal, store: shared by the API and the CLI
│   ├── case_verification.py, case_report.py   verify and report flows shared by the API and the CLI
│   ├── ingest/            upload validation (pcap magic/format checks)
│   ├── parse/             Stage 2 — capture file reader, dpkt packet decoding, flows
│   ├── detectors/         Stage 3 — one module per detector (dns_exfil, c2_beacon, port_scan, ja3)
│   ├── evidence/          Stage 1 — seal (BLAKE3 + SHA-256); custody log, RFC 3161 timestamps, verification, anchoring
│   ├── report/            Stage 4 — PDF generation
│   ├── db/                storage contracts (interfaces.py) + SQLite append-only cases/seals/findings/custody + content-addressed pcap store (blobs/<sha256>)
│   ├── cli.py             command line: seal / analyze / verify / report / tamper-demo / retry-timestamps
│   ├── api/               FastAPI routes: create case, get case, verify, tamper test, report PDF
│   └── pipeline.py        orchestrator: seal first, then parse and detect
├── frontend/              React + Vite + TypeScript UI
├── user-docs/             user documentation site (MkDocs)
├── scripts/               sample captures, SSLBL fetch, evaluation, docs checks
├── tests/
└── sample-pcaps/          sample captures: generated or downloaded, never committed
```

Detector modules share a common interface so new detectors plug in without touching the
evidentiary core (Hard Rule 4).

## External dependencies & risks

| Dependency | Risk | How it is handled |
|---|---|---|
| **RFC 3161 TSA** (freetsa.org) | Needs internet, and the free service can be down. | The seal stays `PENDING` and `retry-timestamps` retries; a timestamp is never faked. The TSA certificate is pinned, so a renewal needs a new pin. |
| **abuse.ch SSLBL JA3 list** | Last updated 2021-08-03; some entries match clean software. | Fetched to a local file, never at detection time. The custody log records which list was used, or that JA3 was not checked. |
| **Encrypted traffic (TLS/DoH)** | Payloads cannot be read. | Metadata only (timing, plaintext DNS names, handshake fingerprints), stated as a limit. |
