# Handoff history (archive)

> **Historical, not maintained.** This is the body of `docs/handoff.md` as it stood on
> 2026-12-29, before it was cut down to current state. Test counts, thresholds, collaboration
> rules and "next" steps below are from their own dates. For where things stand now, read
> [`../handoff.md`](../handoff.md).

Contents: finished checklists, the resolved risks (numbers are still cited in code comments),
the earlier collaboration models, and every session-log entry up to 2026-12-29. When
`handoff.md` grows past its last five log entries, move the oldest to the top of the session
log here.

---

## Current phase (as of 2026-12-29)

**Phase 3 — evidence-integrity layer and user documentation site built (2026-11-09).** Seal (dual
hash) → RFC 3161 timestamp (PENDING + retry offline) → hash-chained custody → verify with
chain-head anchoring, persisted append-only in SQLite and driven by the CLI
(`seal`, `analyze`, `verify`, `tamper-demo`, `retry-timestamps`). All four detectors
done (DNS exfil, C2 beacon, port scan, JA3). The web page (`frontend/`) covers upload, findings, verification and the tamper test (#5). Test suite green
(**544 passed**). Walkthrough: [`demo-script.md`](../demo-script.md). Plan:
[`plan.md`](../plan.md) "Phase 3 — step plan". Forensic PDF with verification and custody done (#6, 2026-12-13). JA3 detector built (2026-12-13). Parser cleanup done (single pass, pcapng, IPv6). Detector evaluation and tuning done 2026-12-25 ([`evaluation.md`](../evaluation.md)). Parser and evidence-layer bug fixes done 2026-12-25 (cut-off captures, retried connections, findings bound to the chain). Next: Phase C improvements.

## Done so far

- Solution document (`NetForensics_Solution_Document.docx`) and flow diagram
  (`NetForensics_Flow_Diagram.pdf`) authored.
- Context docs created: `CLAUDE.md`, `docs/architecture.md`, `docs/logic.md`,
  `docs/handoff.md` (this file). — 2026-06-21
- Build roadmap created: [`../plan.md`](../plan.md) — phased, with `[CORE]`/`[INDEP]`
  ownership tags. — 2026-06-23
- **Phase 0 scaffold** — repo layout, shared models, detector interface, config,
  test harness, dep-check. — 2026-06-25
- **DNS-exfil detector** (`backend/detectors/dns_exfil.py`) — `_is_allowlisted`,
  `_query_rate`, `_longest_subdomain`, `DnsExfilDetector.run/_evaluate/_build_finding`.
  10 tests in `tests/test_dns_exfil.py`. — 2026-08-25
- **`backend/parse/entropy.py`** (`shannon_entropy`) — now covered by
  `tests/test_entropy.py` (5 cases: empty string, uniform-repeat zero, 1-bit/2-bit
  known values, random-like > low-entropy sanity check). — 2026-08-27
- **`backend/parse/dns_parser.py`** (plumbing, Claude-direct per pairing-mode split) —
  `_iter_dns_queries`, `_split_domain`, `_group_dns_queries`, `_build_dns_flow`,
  `parse_dns_flows()`. Full DNS pcap → `Flow`/`DnsFeatures` pipeline, output
  type-matches `DnsExfilDetector.run` directly. 15 tests in `tests/test_dns_parser.py`.
- **C2-beaconing detector** (`backend/detectors/c2_beacon.py`, core logic, pairing
  mode) — `_group_by_src_dst` (buckets by (src_ip, dst_ip), port ignored),
  `_inter_arrival_times` (sorts timestamps, diffs consecutive pairs),
  `_coefficient_of_variation` (sample stdev / mean; `None` on <2 gaps or zero-mean —
  both structurally guarded, not exception-caught), `C2BeaconDetector.run/_evaluate/
  _build_finding`. 14 tests in `tests/test_c2_beacon.py`, including a hand-verified
  worked example (CV ≈ 0.0281 for a 10-connection ~60s beacon) and a human-irregular
  contrast case (CV > 1). Open call flagged for review: `severity` is always `MEDIUM`
  — no second signal to corroborate against for a HIGH tier without inventing an
  unconfigured cutoff (see `docs/logic.md` §2). — 2026-08-29
- **Port-scan detector** (`backend/detectors/port_scan.py`) — groups by `src_ip`,
  O(n) two-pointer sliding window for peak distinct ports/hosts per `window_secs`.
  Tests in `tests/test_port_scan.py`. Committed `4b533b6`.
- Full suite: **92 passed** (as of 2026-09-21).

## Next up (Phase 1 — Vertical slice)

Per [`../plan.md`](../plan.md) file/phase order; ownership tags superseded — see
"Collaboration model" above: Phase 3 steps 3-5 are built by Jim, one PR per step with
a teaching explanation, human review before merge; plumbing is written directly.

- [x] BLAKE3 seal function (pcap → `SealRecord`) — `backend/evidence/seal.py`.
      Smoke-tested manually (temp file → correct `SealRecord`, all fields populated).
- [x] `tests/test_seal.py` — deterministic-hash + one-byte-flip-changes-hash cases.
      Untracked, not yet committed.
- [x] `backend/parse/entropy.py` — `shannon_entropy(text) -> float`, bits/char via
      `Counter` + `-Σp·log2(p)`. Untracked, not yet committed. No unit test yet.
- [x] **DNS-exfil detector (`backend/detectors/dns_exfil.py`) — drafted, pending
      user review.** Built piece-by-piece per pairing mode: `_is_allowlisted` →
      `_query_rate` → `run`/`_evaluate`/`_build_finding`. 10 tests pass. Open call
      flagged for review: severity is `HIGH` only when *both* length and rate
      corroborate entropy, `MEDIUM` if just one — confirm that split is wanted.
- [x] `backend/parse/entropy.py` unit tests (`tests/test_entropy.py`, 5 cases).
- [x] dpkt bulk parse → DNS flows (`backend/parse/dns_parser.py`) — `parse_dns_flows()`
      end-to-end: `_iter_dns_queries` → `_group_dns_queries` → `_build_dns_flow`.
      Feeds `DnsExfilDetector.run` directly (`list[Flow]`). 15 tests total.
- [x] **C2-beaconing detector (`backend/detectors/c2_beacon.py`) — drafted, pending
      user review.** Built piece-by-piece per pairing mode with full line-by-line
      explain-before-write at every step. 14 tests pass. Open call flagged: always
      `MEDIUM` severity (no second corroborating signal) — confirm or supply a named
      second-axis config field if a HIGH tier is wanted.
- [x] Port-scan detector (fan-out: distinct ports/hosts per source in a window).
- [x] JA3 fingerprinting (hash + SSLBL match) — built 2026-12-13, dpkt only.
- [x] Upload endpoint (`backend/api/app.py`, `/api/cases`), pipeline orchestrator
      (`backend/pipeline.py`), generic flow parser (`backend/parse/flow_parser.py`),
      upload validation (`backend/ingest/pcap_validation.py`), interim JSON-per-case
      store (`backend/db/case_store.py` — replaced by SQLite in Phase 3 step 6, PR #13),
      minimal PDF (`backend/report/pdf.py`), React+TS page (`frontend/`). Verified in
      browser. Review deferred to end-of-project (see collaboration note below).

### Phase 3 — evidence layer (NEXT UP, in progress)

- [x] Step 1 — shared shapes + config (`SealRecord` dual hash + timestamp status,
      `CustodyEntry.case_id`, `CheckResult`/`VerificationReport`).
- [x] Step 2 `[CORE]` streaming dual-hash seal (BLAKE3 + SHA-256, one pass) —
      `hash_file` → `FileDigests` (shared with verify), `seal_pcap` → PENDING seal.
- [x] Step 3 `[CORE]` hash-chained custody (`backend/evidence/custody.py`, issue #10) —
      built directly by Jim per the 2026-10-20 human decision; merged (#19).
- [x] Step 4 `[CORE]` RFC 3161 timestamp request/verify (`timestamp.py`, `tsa_client.py`,
      issue #11): request builder, pinned-certificate reply check, PENDING and retry.
- [x] Step 5 `[CORE]` case verification + chain-head anchoring (`verify.py`, `anchor.py`,
      issue #12, PR #39).
- [x] Step 6 SQLite append-only store + content-addressed evidence store
      (`backend/db/`, issue #2, PR #13): `interfaces.py` (Protocols `CaseRepository`,
      `CustodyLog`, `EvidenceStore` — what the core plugs into), `sqlite_db.py`
      (schema + triggers), `case_repository.py` + `case_rows.py`, `custody_log.py`
      (positional append check only — hash links are core's job), `evidence_store.py`
      (`staging/<case>/` → `blobs/<sha256>`, read-only), `storage.py` factory.
      Replaces the interim JSON `case_store.py`.
- [x] Step 7 CLI incl. `verify` and `tamper-demo` (issue #4, PRs #23 and #40) in
      `backend/cli.py`, sharing `backend/intake.py` with the API.
- [x] Step 8 docs (README status, logic.md mechanism, risks #1/#5 resolved, CLAUDE.md
      commands, `demo-script.md`; issue #8).

### Phase 0 — done

- [x] Repo scaffold per [`architecture.md`](../architecture.md) layout.
- [x] Shared data models defined once: `Flow`/`Features`, `Finding`, `SealRecord`,
      `CustodyEntry` (`backend/models.py`).
- [x] Detector base interface `Detector.run(flows) -> list[Finding]`
      (`backend/detectors/base.py`).
- [x] Config module — single source of truth (`backend/config.py`, `CONFIG` singleton).
- [x] Test harness + dependency-free pcap/flow fixtures; `requirements.txt`,
      `scripts/check_deps.py` (tshark availability check).
- [x] Filled the **Commands** section in [`../CLAUDE.md`](../../CLAUDE.md).

## Roadmap snapshot

Authoritative roadmap is [`../plan.md`](../plan.md). Phases: 0 Foundation & contracts →
1 Vertical slice (upload→seal→DNS-exfil→PDF) → 2 Parsing depth & remaining detectors →
3 Evidence-integrity layer (the differentiator) → 4 Report, polish & demo.

## Collaboration model — updated 2026-10-20

Human decision, 2026-10-20: Phase 3 steps 3-5 (custody chain, RFC 3161 timestamp, case
verification) are built by Jim directly, one PR per step, each with a teaching
explanation in the PR. The human reviews before merge. This replaces the per-piece
pairing loop for those steps. The decision does not cover other core logic (JA3
detector, threshold tuning, evidence-string wording); the pairing model below still
applies there until the human says otherwise. Full wording in
[`../CLAUDE.md`](../../CLAUDE.md) "Collaboration model".

## Collaboration model — 2026-08-21 (pairing mode, historical for steps 3-5)

Superseded the 2026-07-16 "user writes everything solo" model (kept below for
history). New split, per [`../CLAUDE.md`](../../CLAUDE.md) "Collaboration model":

- **Plumbing** (FastAPI, SQLite, React, PDF export) — Claude writes directly, user
  reviews the diff. No walkthrough.
- **Core logic** (four detectors + evidence-integrity layer) — pairing/teaching mode.
  Claude drafts one function/module at a time, briefly explains the approach *before*
  writing, stops for review after each piece, never chains core files without a
  checkpoint. If the user asks "why X not Y," answer by teaching trade-offs/failure
  modes. Call out subtleties (hash collisions, timestamp forgery, FP rates) explicitly.
  No unprompted full-detector dumps. If the user goes quiet at a checkpoint, ping
  rather than assume approval and continue.

This is a personal project, no deadline — the point is learning the concepts, not
just shipping. Supersedes the `[CORE]`/`[INDEP]` tags in [`plan.md`](../plan.md) as the
*working* model (those tags now map to: `[CORE]` = pairing/teaching mode, `[INDEP]` =
Claude writes directly); plan.md's phase/file order still holds.

<details>
<summary>Previous model — 2026-07-16 (historical)</summary>

User is learning Python and wanted to write **every part of the codebase themselves**,
not just `[CORE]` items — including the `[INDEP]` plumbing plan.md assigned to Claude
solo. Loop was: Claude explains the concept + what's supposed to happen (plain
language, no code) → user researches + writes it → user asks for help only if stuck.
</details>

## Open decisions / risks to resolve

| # | Issue | Why it matters | Status |
|---|---|---|---|
| 1 | **RFC 3161 TSA choice + offline fallback** | A live TSA needs internet and can fail, which would kill the headline feature. Pick a TSA (e.g. freeTSA.org) and cache/fallback so it never hard-fails. | RESOLVED (#11): `config.py` uses freetsa.org with a pinned certificate; offline keeps the seal `PENDING` and `retry-timestamps` retries, never faked. |
| 2 | **Curate sample pcaps so all 4 detectors fire** | A walkthrough where TLS/SSLBL shows zero hits is weak. Hand-pick captures from malware-traffic-analysis.net per detector. | OPEN |
| 3 | **"Court-admissible" wording** | Overclaiming invites a brutal "prove it" question. Reframe toward "evidentiary integrity / tamper-evident, designed toward admissibility." Prove tamper-evidence live instead. | CLOSED 2026-10-22 (decision F, option 1, step 1): "court-admissible" replaced by "tamper-evident, designed toward admissibility" in CLAUDE.md, logic.md and plan.md. Step 2 (one fixed evidence-sentence template) is core code, still to do. |
| 4 | **tshark on the dev machine** | PyShark needs tshark installed; verify on the actual machine. Keep dpkt path independent. | OPEN. Verified 2026-10-20: tshark MISSING on this Mac (`which tshark` empty); pyshark is pip-installed in `.venv`. No code under `backend/` or `tests/` imports pyshark, so all 92 tests pass without tshark; only `scripts/check_deps.py` warns. The PyShark path is not built yet (Phase 2 TLS/JA3 work), so tshark becomes a hard need only when JA3 parsing lands. `brew install wireshark` then. |
| 5 | **Custody-log tamper-evidence mechanism** | Decide hash-chained entries (each references prior). Must be genuine, not cosmetic. | BUILT (#10): SHA-256 hash chain, genesis bound to the seal; tail truncation left to anchoring (#12). |
| 6 | **Entropy threshold vs subdomain length** | Shannon entropy per character is capped at log2(length), so `entropy_threshold` 4.2 can only fire on subdomains of 19+ characters. Short encoded labels never reach it. | RESOLVED 2026-12-25: cutoff 3.5 plus a count of different names; hex tunnels (max 4.0) are now caught. |
| 7 | **Detector threshold values untuned** | `subdomain_length` 30, `query_rate` 50 per 60s, C2 `min_connections` 10 and max CV 0.1, port-scan 100 ports / 10 hosts / 10s are all marked PROPOSED in `backend/config.py`. Only the 2.5 / 4.2 entropy baselines come from the source proposal. | RESOLVED 2026-12-25: rules reworked and cutoffs set from real captures, see [`evaluation.md`](../evaluation.md). |
| 8 | **Cross-detector overlap** | A perfectly paced synthetic scan has near-zero CV and also trips the C2 beacon detector. Real behaviour of the rule, but it can confuse demo pcaps. | RESOLVED 2026-12-25: a pair with more than 10 refused or ignored ports is left to the port-scan detector. |
| 9 | **Adaptive C2 evades CV check** | Operator-tunable jitter can push CV above 0.1 on purpose. Limit is now about ±25% jitter; same-size connections raise severity to HIGH. | ACCEPTED limitation; stated in `logic.md` section 2. |
| 10 | **Parser coverage and cost** | `flow_parser` handled Ethernet/IPv4 only and DNS + flows were two passes. | RESOLVED 2026-12-13: one read (`parse/capture.py` + `capture_parser.py`), pcap and pcapng, Ethernet/SLL/raw IP, IPv4 and IPv6. Still no UDP idle timeout. |
| 11 | **Interim JSON case store** | `CaseStore` keeps one JSON file per case until the SQLite append-only store (Phase 3 step 6); no tamper-evidence there yet. | RESOLVED by step 6 (PR #13): SQLite append-only tables + triggers; tamper-evidence itself comes from the custody chain (#10) + anchoring (#12). |
| 12 | **Stale README status** | README listed the upload API, orchestrator, PDF and frontend as unbuilt and said 60 tests; suite is 92. | RESOLVED (#8): README status, layout and run instructions match `main`. |
| 13 | **Evaluation breadth** | 14 of 31 CTU malware captures raise no behaviour finding; two shared JA3 entries match clean hosts (rated LOW since 2026-12-25). All evaluation splits have now been seen, so any threshold change needs fresh captures. | OPEN |
| 14 | **Idle connections can look like a port scan** | 20 or more connections to one port, already open and idle when the capture started, raised a false `port_scan`. | RESOLVED 2026-12-29: `flow_parser` marks them `already_open` and the port-scan detector leaves them out. |

## Session log

- **2026-12-29** — **Independent review of PR #62.** Fixed: a malformed IPv6 packet failed the
  whole upload; zero-filled file tails and packets without a timestamp were skipped silently;
  undecodable text or deeply nested JSON in the database crashed verification; one failed custody
  write stopped `retry-timestamps` recording the others. Open: connections already idle when a
  capture starts can raise a false port-scan finding (needs a parser inference change, then a
  fresh evaluation). Suite **544 passed**.
- **2026-12-25 (cont.)** — **Bug fixes after the evaluation.** Parser: `parse/capture_file.py`
  replaces dpkt's file readers (cut-off, damaged, nanosecond and multi-interface files; the
  case carries `capture_note`); a SYN retry stays in its flow; replies seen first no longer
  reverse a flow; flow sizes use the network length. CTU malware with a finding 12 -> 17 of 31,
  normal false alarms 1 -> 0 of 12, no finding changed on 204 CIC captures; no cutoff touched.
  Evidence: `findings_record` check (findings hashed into the `analyze` entry), `timestamp`
  custody entry on every grant, case and first entries stored in one transaction, verification
  reads one snapshot, unreadable rows are ALTERED. Web page: stale verdicts and late replies.
  Left alone on purpose: the three "lost" port scans are not scans; reverse IPv6 lookups
  (`ip6.arpa`) can fire `dns_exfil` (known limitation).
- **2026-12-25** — **Detector evaluation and tuning.** 204 real CIC-IDS2018 host captures plus
  lab nmap and DNS-tunnel runs. Findings on 66 untouched ordinary hosts: 1,092 before, 0
  after; the botnet was found on 0 of 10 hosts before, 10 of 10 after. Changes: C2 ignores inbound
  connections, accepts two repeating gaps, HIGH on same-size connections; port scan counts
  only fruitless connections; DNS counts different names per minute; `co.uk`-style parents
  fixed. New: `detectors/windows.py`, `scripts/evaluate_detectors.py`, `docs/evaluation.md`.
  Human decision: the two shared JA3 entries are rated LOW, with the reason in the evidence.
- **2026-12-13 (cont.)** — **Parser cleanup.** `parse/capture.py` reads pcap or pcapng once
  and decodes Ethernet/VLAN, Linux cooked and raw IP, IPv4 and IPv6, TCP/UDP into one
  `Packet` shape; `capture_parser.parse_capture` builds connection and DNS flows from that
  single pass (pipeline uses it). Upload validation accepts pcapng and names unsupported
  link types. Risk #10 resolved.
- **2026-12-13 (cont.)** — **JA3 detector.** `tls_client_hello.py` (ClientHello parse,
  GREASE drop, JA3 string + MD5), flow parser attaches `TlsFeatures` from the initiator's
  first TCP payload, `sslbl.py` loads the local SSLBL CSV (SHA-256 + "Last updated"),
  `detectors/ja3.py` (MEDIUM, one finding per src+JA3). Analyze custody event records the
  list or "JA3 not checked". CLI `--ja3-blocklist`, `scripts/fetch_sslbl.py`, synthetic
  JA3 pcap + labelled demo list. Live list confirmed: 97 entries, updated 2021-08-03.
  Stale sample README entries (iodine crash) fixed.
- **2026-12-13** — **Issue #6 forensic PDF.** `backend/case_report.py` (shared by API and
  the new CLI `report` command) verifies read-only and passes `ReportContext` to
  `backend/report/pdf.py`: verification section, custody table (repeating header, short
  hashes, full head, latest anchor), honest timestamp wording, admissibility framing.
  Decision: report generation appends nothing to the chain. pypdf added as a test dep.
  **Collaboration change (Garv, 2026-12-13):** finish development first, Claude builds
  directly including core logic; pairing/teaching loop on hold. JA3: build as specced
  with dpkt.
- **2026-10-22** — Docs only (Toby). Human approved every recommendation in dev-notes
  section "Open questions" (A-I); recorded as a short decisions log (section 14).
  Shortened `docs/dev-notes.md` from 1035 to about 565 lines, same facts and worked
  examples. Closed risk #3 (wording, step 1). Added the brevity rule to the CLAUDE.md
  Dev notes rule. No code changes.
- **2026-10-20 (cont.)** — **Issue #10 custody hash chain (core, PR #19)**: `custody.py` —
  `canonical_json`, `utc_text`, `genesis_prev_hash`, `compute_entry_hash`, `build_entry`
  (clock injected, `CustodyEvent` input), `find_chain_break` → first broken index +
  reason, `verify_chain` → `CheckResult`. Golden vectors reproducible with `printf | shasum`.
  Decisions: SHA-256 (chain head usable as an RFC 3161 imprint); algorithm and domain
  tags pinned in code (not config), payload depth cap 32, floats/tuples/bytes refused,
  no Unicode normalisation, empty log = break, seal timestamp fields excluded from
  genesis. Not wired into the API yet (small follow-up on the SQLite store).
- **2026-10-20 (cont.)** — **Issue #3 TSA transport + retry (plumbing, PR #14)**:
  `backend/evidence/tsa_client.py` — `request_timestamp` (POST DER query, typed
  `TsaUnavailableError` on timeout/DNS/refused/non-200/empty body, no retries),
  `retry_pending` / `retry_all_pending` driving an injected timestamper
  `(sha256_hex) -> (token, gen_time)` (the core hook from #11) with capped exponential
  backoff (`EvidenceConfig.tsa_retry_*`). `create_app(timestamper=...)` makes ONE
  attempt at ingest; any failure leaves PENDING and never fails the upload.
  `CaseRepository.pending_timestamp_case_ids()` added. httpx moved to runtime deps.
  After Pam's review: total reply deadline + 64 KiB cap, lost race → ALREADY_GRANTED,
  empty token → ERROR, attempts ≥ 1, batch circuit breaker. Suite **158 passed**. The token is stored, not verified — that is #11/#12.
- **2026-10-20 (cont.)** — **Phase 3 step 6 (plumbing, issue #2, PR #13) built** ahead
  of core steps 3-5, so the core has a storage contract to plug into. SQLite
  (`evidence.db_path`): `cases`, `seals` (every `SealRecord` field, token as BLOB),
  `findings`, `custody_entries` (PK `(case_id, idx)`). Triggers abort UPDATE/DELETE on
  cases, findings and custody, and DELETE on seals; a seal UPDATE is allowed only as
  one PENDING → GRANTED with token, gen time and TSA url set and every other column
  unchanged (`CaseRepository.record_timestamp`, for the TSA retry). Honest limit:
  triggers stop app mistakes, not someone editing the .sqlite file — the hash chain
  + anchoring (#10/#12) is what detects that. `CustodyLog.append` enforces only
  "index = next slot" inside `BEGIN IMMEDIATE`; it never checks `prev_hash`, so a
  broken link is stored and left for verify to expose. Uploads stream to
  `evidence_store/staging/<case_id>/`, are sealed there, then `commit` re-hashes with
  `hash_file`, refuses bytes whose SHA-256 ≠ the claimed name, and hard-links them to
  `evidence_store/blobs/<sha256>` (0o444, never overwritten, same bytes dedupe). JSON
  case store removed, no shim: old `evidence_store/cases/` dev data is no longer read.
  Schema is created lazily on first connect, so importing the API creates no files.
  Suite **118 passed**. Not wired yet: the API appends no custody entries (needs #10);
  nothing calls `record_timestamp` yet (TSA client, #3).
- **2026-10-20** — Docs refresh (PR #1). README, architecture and handoff brought in
  line with the code (92 tests; API, pipeline, PDF, frontend built). Phase 3 plan
  reconstructed in `plan.md` (original plan file lost). Risks table updated (1, 4, 5)
  and extended (6-12). **Collaboration decision:** steps 3-5 built by Jim directly, one
  PR per step with a teaching explanation, human review before merge; replaces
  per-piece pairing for those steps. Docs only, no code touched.
- **2026-09-21** — **Phase B (plumbing) complete.** Committed Phase 3 steps 1-2
  (`be37241`, no co-author line per user). Added: `flow_parser.py` (bidirectional flows,
  initiator-oriented so a scanned host's replies never look like a scanner; new SYN on a
  live 5-tuple starts a new flow; Ethernet/IPv4 TCP/UDP only — no pcapng/IPv6/UDP idle
  timeout), `pcap_validation.py` (rejects non-pcap and pcapng with a specific message),
  `pipeline.analyze_pcap` (seals **first**, then parse + detect; findings sorted by
  severity), `CaseStore` (strict 32-hex case-id pattern blocks path traversal; upload
  filename reduced to basename; streamed with size cap → 413; failed uploads discarded),
  serialization module (one to/from-JSON path for store and API), ReportLab PDF (reads the
  record only), FastAPI app factory (`/api/cases` POST/GET, `/report.pdf`), `CaseRecord`
  model, `IngestConfig`, Vite+React+TS frontend. 28 new tests, suite **92 passed**. Ran the
  stack live: uploaded a crafted beacon pcap via the UI → sealed, `PENDING` timestamp,
  C2 finding rendered; garbage upload → 400 shown in UI. Decisions: severity calls for
  DNS-exfil (HIGH = both corroborate) and C2 (always MEDIUM) **confirmed as-is**;
  interim persistence = JSON per case; frontend = Vite+React+TS. Collaboration: user
  will do code review **at the end**, not per-piece — Phase B was written straight
  through as plumbing; CLAUDE.md pairing rules for core logic NOT yet changed (asked,
  unanswered). Observations to carry: (a) a perfectly-paced synthetic scan also trips the
  C2 detector (evenly spaced connections → CV≈0) — real behaviour of the rule, worth
  weighing when curating sample pcaps; (b) DNS and generic parses are two dpkt passes
  over the pcap (dns_parser predates flow_parser) — fold into one pass if large captures
  matter; (c) `flow_parser` leaves `Features.inter_arrival_times` empty (detectors
  compute timing from flow start times); (d) starlette warns httpx is deprecated for
  TestClient (`httpx2`) — cosmetic. Next: Phase 3 step 3 (custody chain).
- **2026-08-29** — Built `backend/detectors/c2_beacon.py` end-to-end in pairing mode,
  full teaching sequence: plain-language concept explanation first (C2, beaconing,
  IAT, jitter, CV, sample-size problem — with a worked numeric example and a
  human-traffic contrast), then per-function line-by-line explain-before-write at
  each of four checkpoints: `_group_by_src_dst` → `_inter_arrival_times` +
  `_coefficient_of_variation` → `run`/`_evaluate`/`_build_finding`. Two design calls
  made explicit rather than decided silently: group key is `(src_ip, dst_ip)` only
  (port ignored, so port-rotating beacons are still caught), and a zero-mean IAT
  group is skipped as "not computable" rather than guessed at. 14 tests added
  (`tests/test_c2_beacon.py`), including hand-verified expected values for the CV
  formula itself (not just circular self-checks). Full suite: **51 passed**. Updated
  `docs/logic.md` §2 to match the now-decided mechanism (was previously "proposed /
  to confirm" at a vaguer level) — threshold *values* (10, 0.1) still marked
  proposed/untuned, but the formula, grouping key, and edge-case handling are now
  fixed. Open item carried forward: `severity` always `MEDIUM`, flagged for review —
  no second corroborating signal exists for this detector the way DNS-exfil has
  entropy+length/rate. Nothing committed this session. Next: port-scan or JA3
  detector, or start the upload/orchestrator plumbing to drive the DNS slice
  end-to-end from a real file.
- **2026-08-27 (cont.)** — Finished `backend/parse/dns_parser.py`: added `dst_ip` to
  `_iter_dns_queries`'s yield (needed for `Flow.dst_ip`, was missing before), then
  `_group_dns_queries` (buckets records by (src_ip, parent_domain)) and
  `_build_dns_flow` (one group → one `Flow`, with `DnsFeatures.max_subdomain_entropy`/
  `max_subdomain_length` computed via `shannon_entropy`, apex queries — empty-string
  subdomain — excluded from entropy/length but still counted in `query_count`), and
  `parse_dns_flows()` composing all three. Documented two deliberate sentinels:
  `Flow.src_port=0` and `dst_ip` = first query's resolver in the group — neither is
  read by `DnsExfilDetector`, since a DNS "flow" here is an aggregate across many real
  query/response pairs, not one 5-tuple connection. Verified `parse_dns_flows()`'s
  `list[Flow]` output type-matches `DnsExfilDetector.run` directly — **vertical slice
  (pcap → DNS parse → DNS-exfil finding) is wired end-to-end**, just not yet driven by
  a real orchestrator/CLI. Added 6 new tests to `tests/test_dns_parser.py` (grouping,
  flow-building, apex-only edge case, full end-to-end). Full suite: **37 passed**. User
  committed+pushed the prior state (entropy test + parser helpers) before this piece.
  Next: upload endpoint + pipeline orchestrator to drive this from a real pcap, or
  start the C2 beaconing detector. Open item carried forward: confirm DNS-exfil
  HIGH-severity split (both signals vs. either) before moving on.
- **2026-08-27** — Closed testing gap flagged 2026-08-25: `backend/parse/entropy.py`
  had no unit test — added `tests/test_entropy.py` (empty string, uniform-repeat,
  known 1-bit/2-bit values, random-like-vs-benign sanity check). Also cleaned trailing
  dead blank lines in `entropy.py`. Confirmed `backend/parse/dns_parser.py` (untracked)
  is further along than this file previously recorded: `_iter_dns_queries` +
  `_split_domain` drafted and covered by 9 tests, but the grouping step that turns
  parsed queries into `Flow`/`DnsFeatures` (per (src_ip, parent_domain), per the
  module docstring) is not written yet — parser doesn't feed the DNS-exfil detector
  end-to-end. Full suite now **33 passed**. Nothing committed this session — `dns_exfil.py`,
  `dns_parser.py`, `test_dns_exfil.py`, `test_dns_parser.py`, `test_entropy.py` all
  still untracked. Open item carried forward: confirm DNS-exfil HIGH-severity split
  (both signals vs. either) before moving on. Next: finish `dns_parser.py` grouping
  function, then commit the DNS-exfil vertical slice as a unit.
- **2026-08-25** — Drafted `backend/detectors/dns_exfil.py` end-to-end in pairing mode:
  `_is_allowlisted` (dot-anchored suffix match, checkpoint+tested), `_query_rate`
  (normalizes count to per-window rate, zero-duration guard, checkpoint+tested), then
  `DnsExfilDetector.run`/`_evaluate`/`_build_finding` (entropy required + length-or-rate
  corroboration, HIGH only when both corroborate). 10 tests added
  (`tests/test_dns_exfil.py`); full suite 20 passed. Mid-session the user changed the
  teaching-mode workflow: explain code **line by line before writing it**, not a brief
  approach summary beforehand with detail after — `CLAUDE.md` "Collaboration model"
  updated to require this going forward (applies to remaining core-logic pieces: the
  parser is plumbing/Claude-direct, but the C2/port-scan/JA3 detectors and the
  evidence-integrity layer are core logic and fall under the new rule). Open item:
  confirm the HIGH-severity split (both signals vs. either) before moving on.
- **2026-08-21** — Collaboration model changed to **pairing mode** (see
  [`../CLAUDE.md`](../../CLAUDE.md) "Collaboration model" and updated section above):
  Claude writes plumbing directly; core logic (detectors, evidence layer) goes back to
  Claude drafting one piece at a time with a brief explain-first + review checkpoint,
  replacing the 2026-07-16 "user writes everything solo" model. Updated all four
  context docs to match, incl. renaming the 4th detector "malicious TLS client" →
  "JA3 fingerprinting" throughout (mechanism unchanged — JA3 hash vs. abuse.ch SSLBL).
  Also reconciled this file with actual untracked repo state: `tests/test_seal.py` and
  `backend/parse/entropy.py` exist but aren't committed yet; `docs/notes/` untracked.
  No detector code written this session.
- **2026-08-20** — Session was explain-only, no application code written. Walked the
  full concept + Python-syntax set needed for the DNS-exfil detector (ABC subclassing,
  guard clauses, `None` handling on `Features.dns`, allowlist suffix-matching with
  dot-anchoring, query-rate normalisation via `total_seconds()`, signal combination,
  f-string evidence construction, `Finding` keyword construction, helper decomposition,
  test shape). Captured as durable notes: [`notes/dns-exfil-detector.md`](dns-exfil-detector.md).
  Noted two things worth carrying forward: (a) `dns_parser.py` is NOT a blocker — the
  detector consumes `Flow`+`DnsFeatures` and is fully testable today against
  `tests/fixtures/pcap_builder.py::dns_flow`; (b) entropy math caps per-char Shannon at
  `log2(len)`, so the 4.2 threshold implicitly requires subdomain length >= 19 — may need
  tuning against real captures. Next: user writes `backend/detectors/dns_exfil.py` +
  `tests/test_dns_exfil.py`, then `tests/test_seal.py` still outstanding.

- **2026-07-16 (cont.)** — `backend/evidence/seal.py` `seal_pcap()` written by user,
  reviewed line-by-line (fixed: `f.read()` vs `...` placeholder, filename via
  `os.path.basename`, dropped a confused `int.to_bytes`/`int()` round-trip for the size
  field, removed dead unreachable code). Smoke-tested — works correctly. Next: write
  `tests/test_seal.py`, then move to dpkt DNS parsing.
- **2026-07-16** — Decided collaboration model: user writes all code solo (learning
  Python), Claude's role narrows to explaining concepts + scaffolding tests, not
  co-authoring implementations. Walked full Phase 1–4 file-by-file build order (see
  plan.md phases). Starting Phase 1 step 1: `backend/evidence/seal.py`
  (BLAKE3 seal function) — concept explained, user writing it solo. No code written
  this session yet.
- **2026-06-25** — **Phase 0 scaffold shipped** (all `[INDEP]`). Created
  `backend/{ingest,parse,detectors,evidence,report,db,api}`, `frontend/`,
  `sample-pcaps/`, `tests/`, `scripts/`. Shared models in `backend/models.py`
  (`Flow`/`Features`/`DnsFeatures`/`TlsFeatures`, `Finding`+`Severity`, `SealRecord`,
  `CustodyEntry`). Detector contract `backend/detectors/base.py`. Single-source config
  `backend/config.py` (`CONFIG`). Dependency-free fixtures (`tests/fixtures/pcap_builder.py`:
  libpcap byte writer + flow builders). Contract tests green — **8 passed**.
  `requirements.txt` + `pyproject.toml` (pytest config) + `scripts/check_deps.py`.
  Verified: full `requirements.txt` installs on Python 3.14.3 in `.venv/`. tshark
  confirmed MISSING (risk #4). Filled CLAUDE.md Commands. Repo on `main`, NOT committed —
  awaiting user. Next: Phase 1 vertical slice.
- **2026-06-23** — Created [`../plan.md`](../plan.md): phased build roadmap with
  `[CORE]`/`[INDEP]` ownership tags. Strategy locked: user owns all algorithmic code
  (parsing, detectors, evidence logic) with "Claude scaffolds stub+test → user
  implements"; Claude builds plumbing solo; vertical-slice-first build order. Added
  coding-standards section to `CLAUDE.md`. No application code yet. Next: Phase 0
  scaffold & contracts.
- **2026-06-21** — Created the four context docs (`CLAUDE.md` + `docs/{architecture,logic,handoff}.md`),
  extracting content from the solution doc and flow diagram. Defined strict per-doc roles
  to prevent drift. No code written. Next: Phase 0 scaffold.
