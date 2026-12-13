# Core Logic

The *business rules* of NetForensics: how the evidence-integrity layer works and exactly
what each detector measures, its threshold, and the human-readable evidence it must
emit. For system structure see [`architecture.md`](architecture.md).

> Thresholds marked **(proposed / to confirm)** are starting values to tune against real
> pcaps. Values stated in the source proposal (e.g. entropy baselines) are kept as-is.

## Explainability contract (applies to every finding)

Every detector finding MUST carry three things:

1. **What** — the entity flagged (domain, host pair, source IP, fingerprint).
2. **Why it is suspicious** — plain language a magistrate can follow.
3. **Supporting data** — the measured number(s) and the benign baseline they exceed.

**Evidence sentence template (decided 2026-10-22, question F option 1).** Every
`Finding.evidence` is built by `backend/detectors/evidence.py` in one fixed order:
`<what was flagged>: <measured thing> <value> (cutoff: at least|at most <cutoff>,
met|not met[; context]); … Meaning: <plain-language meaning>.` Every measurement the
rule looks at is listed, including ones that did not cross their cutoff. "Met" is the
detector's own decision (passed in, not re-computed), and a value that would round onto
a cutoff it did not equal is printed with more decimals, so number and verdict never
disagree.

No confidence scores. No "the model says malicious." If a finding cannot state its
evidence in human terms, it does not ship (Hard Rule 1 & 2 in [`../CLAUDE.md`](../CLAUDE.md)).

---

## Evidence-integrity layer (Stages 1 & 4) — the differentiator

This is the real product. Make tamper-evidence *genuine*, not cosmetic.

### Seal (Stage 1, before any analysis)
- **Hash** the entire `.pcap` with **BLAKE3** on ingest.
- Record the hash together with an **RFC 3161 trusted timestamp** from a Timestamp
  Authority, plus the received-at time.
- A TSA reply is stored only if it is granted, signed by the **pinned** TSA certificate
  (not merely one chaining to its CA: rfc3161-client up to 1.0.8 trusts certificates
  embedded in the reply), valid at its genTime, marked for time stamping, covers SHA-256 of
  exactly the sealed hash, and echoes our nonce. Bad replies are refused, not stored;
  only "waiting" is retried; any other status is refused. A stored record that is half
  stamped (GRANTED without token or genTime, PENDING with either) fails verification. The whole DER reply is stored, so
  `openssl ts -verify` can re-check it.
- This establishes the foundational evidentiary fact: *"this is the exact evidence,
  unaltered, as received at this time."* — the digital equivalent of sealing and signing
  an evidence bag.

### Append-only custody log (Stage 4)
- Every event (ingest, parse, each finding, report export) is appended as an entry.
- **Each entry references the prior entry** (e.g. includes the previous entry's hash) so
  the log is a tamper-evident chain — you cannot alter or remove an entry without
  breaking every subsequent link. **Decided and built (issue #10, `backend/evidence/custody.py`):**
  `entry_hash = SHA-256("netforensics/custody-entry/v1" ‖ 0x00 ‖ canonical JSON of every
  other field incl. payload)`; canonical JSON = sorted keys, no whitespace, raw UTF-8,
  no floats (stored as strings), timestamps UTC with 6 fractional digits. Entry 0's
  `prev_hash` = SHA-256 of the seal's digests, size, filename and `received_at` under a
  separate `custody-genesis/v1` tag, so a chain cannot be moved onto other evidence. The
  module docstring is the byte-exact spec.
- **Limits (stated, not hidden):** the chain alone cannot detect removal of the *last*
  entries, and anyone with write access can recompute a rewritten chain (no secret).
  Anchoring the chain head with an RFC 3161 timestamp (#12, built) detects both, unless the
  anchor rows are deleted too; a copy of the anchor kept elsewhere closes that.
- The log is append-only: no in-place edits, no deletes.

### Integrity verification (the headline flow)
**Decided and built (issues #12 and #4, `backend/evidence/verify.py`).** Verification
reads the stored case and runs five checks, always all of them:

1. `pcap_digests`: re-hash the stored pcap (BLAKE3, SHA-256, size) and compare with the seal.
2. `custody_chain`: recompute every entry hash, check each link, and check entry 0 against
   the seal.
3. `seal_binding`: entry 0 belongs to this seal (its genesis hash is recomputed from the seal).
4. `rfc3161_timestamp`: the stored token still verifies against the pinned TSA
   certificate and covers the sealed hash.
5. `chain_head_anchor`: every anchored chain head still exists with the same hash, and its
   TSA token verifies. This is what catches entries cut from the end of the chain.

Verdict: any failed check gives **ALTERED**; otherwise any check not yet possible (a
`PENDING` timestamp or anchor) gives **INCOMPLETE**; otherwise **INTACT**. INTACT means
"matches the seal and an independent timestamp", not "admissible". Entries after the latest
anchor rest on the chain alone; the evidence sentence says how many. An ALTERED case is
never written to, so the damage stays exactly as found.

> **Live proof:** `python -m backend.cli tamper-demo <pcap>` seals a copy in a throwaway
> store, verifies, flips one bit of the stored copy, and verifies again: the verdict goes
> from INCOMPLETE or INTACT to ALTERED. See [`demo-script.md`](demo-script.md).

### Honest framing
Say "tamper-evident, designed toward admissibility", never a flat claim that the output
is court-admissible — you can prove tamper-evidence live; you cannot certify legal
admissibility in a weekend. Closed as handoff risk #3 (2026-10-22); see
[`handoff.md`](handoff.md).

---

## The four detectors

Each is a transparent rule, not a model.

### 1. DNS exfiltration / tunneling
- **Method:** Shannon entropy of DNS subdomains + subdomain length + query rate to a
  single parent domain.
- **Signal:** Encoded/exfiltrated data has high randomness → high entropy; tunneling
  shows long subdomains and a high query rate to one parent.
- **Threshold / baseline:** Benign domains sit near **entropy ~2.5**; encoded data
  reaches **~4.2+**. Length and query-rate thresholds **(proposed / to confirm)**.
- **Severity:** `HIGH` only when length **and** rate both corroborate entropy;
  `MEDIUM` when just one does — **decided 2026-09-21**.
- **Evidence string (example):** *"DNS parent domain `<parent>`, longest subdomain `<x>`:
  Shannon entropy 4.40 bits/char (cutoff: at least 4.2 bits/char, met; benign baseline
  about 2.5); subdomain length 40 chars (cutoff: at least 30 chars, met); query rate 312.0 queries
  per 60 s (cutoff: at least 50 queries per 60 s, met; scaled to a 60 s window from …).
  Meaning: …"*

### 2. C2 beaconing
- **Method:** Group connections by `(src_ip, dst_ip)` — destination port ignored, so a
  beacon that rotates ports is still caught. Within a group, compute inter-arrival
  times (gaps between consecutive connections, chronologically sorted), then the
  **coefficient of variation**: `sample_stdev(IATs) / mean(IATs)`. Sample (not
  population) stdev, since we're estimating regularity from a limited observation
  window, not the host's full lifetime behavior.
- **Signal:** Malware beacons at near-fixed intervals (CV near 0); humans do not
  produce robotically regular check-ins (CV typically well above 1).
- **Threshold / baseline:** Fires when `connection_count >= min_connections` (10,
  **proposed**) **and** `CV <= max_coefficient_of_variation` (0.1, **proposed**) — both
  in `Config.c2_beacon`. Below `min_connections`, regularity isn't statistically
  meaningful yet, so the group is skipped before any CV math runs.
- **Edge cases (decided):** A group with a zero-mean IAT (all connections landed at the
  identical timestamp — a pcap timestamp-resolution artifact, not a real signal) is
  treated as **not computable** and skipped, not flagged. `dst_ip` allowlist
  (`Allowlists.beacon_dst_ips`) and destination ranges (`Allowlists.beacon_dst_cidrs`,
  default multicast `224.0.0.0/4` and broadcast, issue #17) are checked before any stats
  work, for known-legitimate heartbeats and discovery traffic.
- **Severity:** Always `MEDIUM` — **decided 2026-09-21**. Unlike DNS-exfil (entropy +
  length/rate corroboration → HIGH), this detector has one signal (CV), so there is no
  second axis to corroborate against without inventing an unconfigured cutoff. Revisit
  only if a genuine second signal appears; it would need its own named config field,
  not a hardcoded fraction.
- **Known limitation:** Adaptive C2 (e.g. operator-tunable jitter) can push CV above
  the threshold deliberately to evade this exact check — this catches the common case
  honestly, not adaptive adversaries. The evidence string states exact numbers so a
  human analyst can still judge borderline cases.
- **Evidence string (example):** *"Host `<src>` to `<dst>`: connections 45 (cutoff: at least
  10, met); coefficient of variation of the gaps 0.033 (cutoff: at most 0.1, met; mean gap
  60.0 s, spread ±2.0 s). Meaning: …"*

### 3. Port scan / reconnaissance
- **Method:** Fan-out analysis — one source touching many ports/hosts within a time
  window.
- **Signal:** A single source contacting a large spread of destinations/ports fast is a
  directly countable recon signal.
- **Threshold / baseline:** Distinct ports/hosts contacted by one source in a window
  exceeds a cutoff **(proposed / to confirm)**.
- **Evidence string (example):** *"Source `<src>`, busiest 10 s window: distinct destination
  ports 850 (cutoff: at least 100, met); distinct destination hosts 12 (cutoff: at least 10,
  met). Meaning: …"*

### 4. JA3 fingerprinting
- **Method:** Compute the **JA3** fingerprint of the TLS handshake; match against the
  **abuse.ch SSLBL** blocklist.
- **Signal:** C2 clients typically do not randomise their handshakes, so a JA3 match to a
  known-malware fingerprint is valid.
- **Threshold / baseline:** Exact match against the SSLBL feed (binary). One finding per
  (source IP, JA3). Severity always MEDIUM: a match is a lead, not proof.
- **Mechanism (built 2026-12-13):** the initiator's first non-empty TCP payload in each
  flow is parsed as a ClientHello (`backend/parse/tls_client_hello.py`, dpkt only, no
  tshark). JA3 = MD5 of `version,ciphers,extensions,curves,point_formats` (decimal, wire
  order, `-` within a field), GREASE (RFC 8701) removed. The list is a local file
  (`Config.tls_client.sslbl_cache_path`, fetched by `scripts/fetch_sslbl.py`); the
  detector never uses the network. The case's `analyze` custody event records the list's
  SHA-256, update date and size, or that JA3 was not checked because no list was present.
- **Evidence string (example):** *"TLS client 10.0.0.5, JA3 `<hash>`: connections with this
  fingerprint 5 (cutoff: at least 1, met; on JA3 blocklist sslbl_ja3.cache as 'Dridex', list
  last updated 2021-08-03 14:33:44 UTC, list SHA-256 …). Meaning: …"*
- **JA3 caveat:** JA3 is unreliable for *general browser* fingerprinting (modern browsers
  randomise handshake order) but remains valid against a *malware blocklist*. **JA4** is
  the forward-looking successor and a natural upgrade path — not implemented now.

---

## False positives — known sources & mitigations

| Source of FP | Why | Mitigation |
|---|---|---|
| CDNs / cloud domains | Legitimately high-entropy hostnames | Allowlist of known-good parent domains |
| Heartbeats / keep-alives | Legitimately regular timing | Allowlist + tunable regularity threshold |
| Any borderline finding | — | Every alert shows its evidence so a human analyst can dismiss it. **The human stays in the loop.** |

Thresholds are tunable, not hard-coded magic — tune against real captures.

---

## Non-goals / scope cuts (deliberate)

- **No live capture** — file-based (`.pcap`) only.
- **No TCP reassembly.**
- **No ML / no LLM** in the detection core (admissibility — Hard Rule 1).
- **No payload decryption** — metadata-only analysis (timing, plaintext-DNS entropy,
  handshake fingerprints). We scope what we cannot see rather than overclaim.
- **JA3** used only against the malware blocklist, never for general fingerprinting.
- Detection coverage is bounded to these **four patterns** — pitched honestly as a
  focused, reliable tool, not an all-seeing one.
