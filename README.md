# NetForensics

Explainable packet forensics with a tamper-evident record. Give it a `.pcap` or `.pcapng`: it
seals the file first (BLAKE3 + SHA-256 and an RFC 3161 trusted timestamp), runs four
rule-based detectors, and keeps every step in a hash-chained custody log. Anyone can re-check
the case later and see whether the evidence was altered.

![A sealed capture and its C2 beacon finding on the web page](docs/screenshots/ui-2-findings.jpg)

Flip one bit of a sealed capture and verification catches it (offline run, shortened):

```
$ python -m backend.cli --offline tamper-demo sample-pcaps/synthetic-dns-exfil.pcap
Flipped one bit of byte 7812 of the stored copy.

check                before      after
pcap_digests         PASS        FAIL
custody_chain        PASS        PASS
seal_binding         PASS        PASS
findings_record      PASS        PASS
rfc3161_timestamp    NOT RUN     NOT RUN
chain_head_anchor    NOT RUN     NOT RUN
verdict              INCOMPLETE  ALTERED
```

`INCOMPLETE` means nothing failed, but no trusted timestamp has been granted yet. Online, the
first verdict is `INTACT`.

This is a personal project for learning the security concepts properly. **The evidence layer is
the point, not the detection:** Zeek and Suricata already detect these patterns well, but they
do not seal the evidence or let a third party check it.

## How well does it detect?

Measured on real captures. The full tables, data sources and caveats are in
[`docs/evaluation.md`](docs/evaluation.md).

| Test | Result |
|---|---|
| Malware captures with a behaviour finding (CTU, many families) | **17 of 31. The other 14 raise nothing.** |
| False alarms on ordinary hosts, final untouched set (CIC-IDS2018, one working day each) | 0 of 66 hosts |
| False alarms on normal captures from a second lab (CTU) | 0 of 12 |
| One botnet's check-in | 10 of 10 infected hosts |
| nmap scans run in a lab | 17 of 18 |
| DNS tunnels run in a lab / published samples | 15 of 15 / 4 of 5 |
| JA3 matches on clean machines | **5 of 12 CTU captures and 11 of 188 CIC hosts** |

"Behaviour" means every detector except JA3. How to read these:

- **A clean result does not mean a clean machine.** The tool looks for four patterns, and much
  malware shows none of them.
- **17 of 31 is not an independent score.** It was 12 until a parser bug, found by looking at
  these same captures, was fixed. No rule or cutoff changed.
- **0 of 66 is not zero.** At that sample size the true rate could still be about 1 host in 20.
  Scripts did the browsing on those hosts, so a real office will differ.
- **10 of 10 is one botnet on one day**, not ten independent tests.
- **JA3 is the weakest detector.** Its blocklist stopped in 2021. Two entries cause nearly all
  the clean matches, so those two are rated LOW.

Known blind spots: beacons with more than about ±25% random delay, slow scans and slow DNS
tunnels. A known bug: 20 or more connections to one port that were already open and idle when
the capture started can be reported as a port scan. More in
[known limitations](user-docs/help/known-limitations.md).

## What it detects

| Detector | What it measures | Example evidence (from the sample captures, shortened) |
|---|---|---|
| **DNS exfiltration** | Different long, random-looking names under one domain in a minute | *"different coded-looking names 120 (cutoff: at least 10, met; …); different names of any kind 120 (cutoff: at least 30, met; …)"* |
| **C2 beaconing** | How regular the gaps between connections to one host are | *"connections 20 (cutoff: at least 20, met); coefficient of variation of the gaps 0.012 (cutoff: at most 0.15, met; …)"* |
| **Port scan** | Ports and hosts tried in a minute without a conversation | *"different ports tried on one host 200 (cutoff: at least 20, met; …)"* |
| **JA3 fingerprint** | TLS handshake fingerprint matched against a local copy of the abuse.ch SSLBL list | *"connections with this fingerprint 5 (cutoff: at least 1, met; on JA3 blocklist … as 'SYNTHETIC-DEMO', …)"* |

Every finding says what was flagged, why it is suspicious, and the measured value next to its
cutoff. There is no confidence score and no ML model: "the model flagged it" does not survive a
follow-up question, and a number next to its cutoff does.

## How the evidence layer works

```
capture ──▶ BLAKE3 + SHA-256, RFC 3161 timestamp   (sealed before any analysis)
        ──▶ parse to flows ──▶ run detectors       (findings with their evidence)
        ──▶ hash-chained custody log, head signed by the timestamp authority
        ──▶ verify at any time ──▶ PDF report
```

`verify` always runs six checks and gives one verdict:

| Check | Question |
|---|---|
| `pcap_digests` | Does the stored file still match both sealed hashes and its size? |
| `custody_chain` | Does every custody entry re-hash and link to the one before? |
| `seal_binding` | Does the chain belong to this seal? |
| `findings_record` | Are the stored findings the ones recorded at analysis time? |
| `rfc3161_timestamp` | Is the authority's signature over the sealed hash valid? |
| `chain_head_anchor` | Have any custody entries been cut from the end? |

Any failure gives `ALTERED`. A timestamp still pending gives `INCOMPLETE`. Otherwise the case is
`INTACT`.

**What it cannot do:** someone with write access to the database could cut custody entries
together with their anchors, and only a copy of the anchor kept elsewhere would show it. The
output is tamper-evident and designed toward admissibility; it does not claim any court will
accept it.

## Status

All four detectors, the evidence layer, the command line, the API, the web page and the PDF
report are built and tested (over 500 automated tests, run in CI on Python 3.11 and 3.13). It
has had one round of evaluation and tuning on real captures. There is no packaged release yet.

It is a **local, single-user tool**. The API has no login, so do not expose it to a network. It
reads capture files only: no live capture, no TCP reassembly, no decryption.

Current work and open risks are in [`docs/handoff.md`](docs/handoff.md).

## Getting started

Requires Python 3.11+ (and Node.js for the web page). No system packages are needed. Run
everything from the repo root.

```bash
# one-time setup
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# write the synthetic sample captures (no network needed)
python scripts/make_synthetic_pcaps.py

# see it work
python -m backend.cli tamper-demo sample-pcaps/synthetic-dns-exfil.pcap

# run the test suite
python -m pytest -q
```

[`docs/demo-script.md`](docs/demo-script.md) walks through sealing, analysis, verification and
the tamper test, with the output to expect.

Command line (no server needed):

```bash
python -m backend.cli seal capture.pcap          # seal and store; prints the case id and both hashes
python -m backend.cli analyze capture.pcap       # same, plus each finding with its evidence
python -m backend.cli verify <case-id>           # INTACT, ALTERED or INCOMPLETE, check by check
python -m backend.cli report <case-id>           # write the PDF report
python -m backend.cli tamper-demo capture.pcap   # sealed copy, flip one bit, watch verify catch it
python -m backend.cli retry-timestamps           # retry seals still waiting for a timestamp
```

Options go before the command: `--offline` never contacts the timestamp authority, and
`--store DIR` uses another store than `evidence_store/`. `verify` exits with 0 for INTACT, 1 for
ALTERED or an error, and 2 for INCOMPLETE.

JA3 matching needs the blocklist. Run `python scripts/fetch_sslbl.py` once; without it, JA3 is
skipped and the custody log says so.

API and web page:

```bash
uvicorn backend.api.app:app --reload          # API on :8000; cases stored under evidence_store/
cd frontend && npm install && npm run dev     # page on :5173, proxies /api to :8000
                                              # (NF_API_URL=http://127.0.0.1:PORT for another port)
```

## Project layout

```
backend/
├── models.py, config.py   shared data shapes; every threshold in one place
├── pipeline.py, intake.py seal first, then parse, detect and store
├── cli.py                 command line
├── api/                   FastAPI routes
├── ingest/, parse/        upload validation; capture file to flows
├── detectors/             one module per detector, one shared interface
├── evidence/              seal, custody chain, timestamps, anchoring, verification
├── db/                    append-only SQLite store, content-addressed capture store
└── report/                PDF report
frontend/                  React + TypeScript web page
docs/                      design, evaluation and project notes
user-docs/                 user documentation site (MkDocs)
tests/                     test suite with crafted captures
scripts/                   sample captures, blocklist fetch, evaluation, docs checks
sample-pcaps/              sample captures (generated or downloaded, never committed)
```

## Docs

- [User documentation](user-docs/index.md): install, command guide, concepts, reference, help. Build it with
  `pip install -r user-docs/requirements.txt && mkdocs build --strict`
- [Evaluation](docs/evaluation.md): false alarms, detection and misses on real captures
- [Detector and evidence rules](docs/logic.md): exact formulas, cutoffs and checks
- [Architecture](docs/architecture.md): pipeline, stack, data flow
- [Dev notes](docs/dev-notes.md): plain-language explanations with worked examples
- [Build plan](docs/plan.md) and [current state](docs/handoff.md)

## License

[MIT](LICENSE)
