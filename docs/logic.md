# Core Logic

The *business rules* of NetForensics: how the evidence-integrity layer works and exactly
what each detector measures, its threshold, and the human-readable evidence it must
emit. For system structure see [`architecture.md`](architecture.md).

> The DNS, beacon and port-scan thresholds live in `backend/config.py`. They were set on
> 2026-12-25 from labelled captures and scored on others kept aside; measured results are in
> [`evaluation.md`](evaluation.md).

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
- **Hash** the entire `.pcap` with **BLAKE3** and **SHA-256** in one pass on ingest. SHA-256 is
  the one the Timestamp Authority signs.
- Record the hashes together with an **RFC 3161 trusted timestamp** from a Timestamp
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
- Each event is appended as an entry: `ingest`, `analyze` (holds the hash of the findings),
  `timestamp`, `anchor` and `verify`. Making a report records nothing, and an ALTERED case is
  never written to.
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
reads the stored case and runs six checks, always all of them:

1. `pcap_digests`: re-hash the stored pcap (BLAKE3, SHA-256, size) and compare with the seal.
2. `custody_chain`: recompute every entry hash, check each link, and check entry 0 against
   the seal.
3. `seal_binding`: entry 0 belongs to this seal (its genesis hash is recomputed from the seal).
4. `findings_record`: the stored findings, flow count and capture note still hash to the value
   the `analyze` custody entry recorded.
5. `rfc3161_timestamp`: the stored token still verifies against the pinned TSA
   certificate, covers the sealed hash, and is the one the `timestamp` custody entry recorded.
6. `chain_head_anchor`: every anchored chain head still exists with the same hash, and its
   TSA token verifies. This is what catches entries cut from the end of the chain.

Verdict: any failed check gives **ALTERED**; otherwise any check not yet possible (a
`PENDING` timestamp or anchor) gives **INCOMPLETE**; otherwise **INTACT**. INTACT means
"matches the seal and an independent timestamp", not "admissible". Entries after the latest
anchor rest on the chain alone; the evidence sentence says how many. An ALTERED case is
never written to, so the damage stays exactly as found. A stored row that cannot be read back is
reported as ALTERED through a single `stored_record` check.

> **Live proof:** `python -m backend.cli tamper-demo <pcap>` seals a copy in a throwaway
> store, verifies, flips one bit of the stored copy, and verifies again: the verdict goes
> from INCOMPLETE or INTACT to ALTERED. See [`demo-script.md`](demo-script.md).

### Honest framing
Say "tamper-evident, designed toward admissibility", never a flat claim that the output
is court-admissible. Tamper-evidence can be demonstrated live; legal admissibility is for a
court to decide.

---

## The four detectors

Each is a transparent rule, not a model.

### 1. DNS exfiltration / tunneling
- **Method:** per (source IP, parent domain), count *different names* in the busiest 60 s
  (`window_secs`). A name is **coded** when its subdomain is at least 30 bytes long
  (`subdomain_length_threshold`) **and** has Shannon entropy at least 3.5 bits/char
  (`entropy_threshold`).
- **Signal:** a tunnel has to ask for a new name for each piece of data. One odd name proves
  little (content networks have them); many different ones do.
- **Fires when:** at least 10 coded names (`coded_names_threshold`), **or** at least 30
  different names of any kind (`distinct_names_threshold`) with a longest subdomain of at
  least 30 bytes.
- **Why 3.5:** hex has 16 symbols, so its entropy cannot exceed `log2(16)` = 4.0. The earlier
  4.2 cutoff could never catch a hex tunnel such as dnscat2. Ordinary names have a median of
  2.8 (`benign_entropy_baseline`, quoted in evidence, not used to decide).
- **Severity:** `HIGH` when both signals fire, otherwise `MEDIUM`.
- **Misses:** a tunnel that stays under both counts in every 60 s (slow drip).
- **Evidence:** lists coded names, names of any kind and the longest subdomain, each with its
  cutoff and met / not met.

### 2. C2 beaconing
- **Method:** group connections by `(src_ip, dst_ip)`, destination port ignored; take the gaps
  between start times.
- **Left out first:** allowlisted destinations (`beacon_dst_ips`, `beacon_dst_cidrs`);
  connections from a public address to a non-public one (outside bots knocking on the host,
  97% of the old false alarms); pairs with more than 10 refused or ignored destination ports
  (`max_distinct_ports`, left to the port-scan detector).
- **Fires when** there are at least 20 connections (`min_connections`) and either:
  - **one steady gap:** `CV = sample stdev / mean` of the gaps at most 0.15, and the mean gap
    at least 0.25 s (`min_gap_secs`; shorter is a burst); or
  - **two repeating gaps:** at least 100 connections (`min_connections_two_gaps`), at least
    90% of gaps at one of two lengths (`min_two_gap_share`, within 10%, `tolerance`), and both
    lengths at least 0.25 s. A real botnet alternated 0.5 s and 2 s.
- **Severity:** `HIGH` when at least 90% of connections are within 10% of the median size
  (`min_same_size_share`), otherwise `MEDIUM`.
- **Limits:** legitimate software polling a server on a timer fires too. Uniform jitter of
  ±j gives CV = j/√3, so beyond about ±25% a steady beacon is missed. Zero-mean gaps are
  skipped. Hosts with their own public address are not filtered by the inbound rule.

### 3. Port scan / reconnaissance
- **Method:** per source, count only **fruitless** connections: refused or ignored (no
  SYN-ACK, no data back), or accepted and then left without a reply. The second kind does not
  count on `web_ports` (80, 443), where browsers open spare connections they never use.
  Multicast destinations are left out, and so are connections **already open** when the capture
  started: no opening was recorded, but the contacted side sent an ACK without a reset. A machine
  that does not have the connection answers with a reset, so scans that send no SYN (nmap's ACK,
  FIN, NULL and Xmas modes) still count.
- **Fires when**, within 60 s (`window_secs`): at least 20 different ports on one host
  (`distinct_ports_threshold`), at least 20 different hosts on one port
  (`distinct_hosts_threshold`), or at least 50 different host-and-port pairs in total
  (`distinct_targets_threshold`).
- **Severity:** `HIGH` if the first two are both met, otherwise `MEDIUM`.
- **Why fruitless only:** a web page can reach 100 servers in seconds, but they accept and
  reply.
- **Limits:** a capture holding only one direction of traffic makes every connection look
  unanswered; a sweep of port 80 or 443 where nearly every target accepts is missed.

### 4. JA3 fingerprinting
- **Method:** Compute the **JA3** fingerprint of the TLS handshake; match against the
  **abuse.ch SSLBL** blocklist.
- **Signal:** C2 clients typically do not randomise their handshakes, so a JA3 match to a
  known-malware fingerprint is valid.
- **Threshold / baseline:** Exact match against the SSLBL feed (binary). One finding per
  (source IP, JA3). Severity MEDIUM: a match is a lead, not proof. LOW for the listed
  fingerprints in `Config.tls_client.shared_with_clean_software`, which also matched clean
  machines in our tests ([`evaluation.md`](evaluation.md)); the evidence says so.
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
| CDNs / cloud domains | Long random hostnames | Counted across different names, plus an allowlist of parent domains |
| Software polling on a timer | Legitimately regular timing | Allowlist; a human checks who owns the destination. It still fires |
| Outside bots knocking on the host | Perfectly timed password guessing | Inbound connections (public to private) are ignored by the beacon detector |
| Browsing many servers | Wide fan-out | Only fruitless connections are counted |
| One-direction capture | Every connection looks unanswered | None built; check the capture holds both directions |
| Connections already idle when the capture starts | Only keep-alives are seen, never an opening or data | Left out once the contacted side acknowledges without a reset |
| Any borderline finding | - | Every alert shows its evidence so a human analyst can dismiss it. **The human stays in the loop.** |

Thresholds live in `backend/config.py`. Changing one needs fresh captures: every evaluation
split has already been seen.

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
