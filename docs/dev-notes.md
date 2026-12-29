# Dev Notes

Plain-language notes for the human who owns this project. Each section is short: what it
does, the key idea, one worked example with real numbers, and its limits.

**Standing rules.** Every PR that builds something adds or updates its section here, and
each section stays brief and simple (about 40 lines at most, no long background). See
[`../CLAUDE.md`](../CLAUDE.md) "Dev notes". Design rules live in [`logic.md`](logic.md),
structure in [`architecture.md`](architecture.md). Where this file and the code disagree,
the code wins, so say so in a PR. Worked-example numbers were computed with the project's
own code or plain arithmetic.

## Index

1. [The pipeline: upload to report](#1-the-pipeline-upload-to-report)
2. [Flows: how packets become connections](#2-flows-how-packets-become-connections)
3. [DNS exfiltration detector](#3-dns-exfiltration-detector)
4. [C2 beaconing detector](#4-c2-beaconing-detector)
5. [Port-scan detector](#5-port-scan-detector)
6. [The seal: hashing the evidence](#6-the-seal-hashing-the-evidence)
7. [Current thresholds and what they mean](#7-current-thresholds-and-what-they-mean)
8. [Evidence storage: SQLite and content-addressed files](#8-evidence-storage-sqlite-and-content-addressed-files)
9. [Trusted timestamps: transport, retry and checking](#9-trusted-timestamps-transport-retry-and-checking)
10. [Custody hash chain](#10-custody-hash-chain)
11. [The command-line tool](#11-the-command-line-tool)
12. [Not built yet](#12-not-built-yet)
13. [JA3 fingerprinting](#13-ja3-fingerprinting)
14. [Decisions log](#14-decisions-log)
15. [Case verification and chain-head anchoring](#15-case-verification-and-chain-head-anchoring-issue-12)
16. [verify and tamper-demo on the command line](#16-verify-and-tamper-demo-on-the-command-line-issue-4)
17. [The user documentation site](#17-the-user-documentation-site-issues-24-31)
18. [Verification and the tamper test on the web page](#18-verification-and-the-tamper-test-on-the-web-page-issue-5)
19. [The forensic PDF report](#19-the-forensic-pdf-report-issue-6)
20. [Protecting the findings](#20-protecting-the-findings)

## Words used throughout

| Term | One-line meaning |
|---|---|
| pcap | A file of packets recorded off a network (a "packet capture"). |
| Packet | One small chunk of data sent over a network. |
| IP address / port | A machine's address (`10.0.0.5`) / a number (0-65535) picking the program on it. Web is usually 443, DNS is 53. |
| TCP / UDP | TCP sets up a connection first (a "handshake"); UDP just sends. |
| DNS | The internet's phone book: turns `example.com` into an IP address. |
| Finding | One thing a detector reports, with the numbers that triggered it. |
| Severity | `HIGH` or `MEDIUM`; `LOW` only for two JA3 matches (section 13); `INFO` is unused. A rule label, not a score. |
| Hash | Any data in, a fixed-length fingerprint out. Same input, same fingerprint; change one byte and it changes completely. |

---

## 1. The pipeline: upload to report

**What it does.** Takes one `.pcap` and produces a case: a sealed record of the file plus
a list of findings, viewable as JSON and as a PDF.

**Steps.**
1. **Upload** (`POST /api/cases`, or the CLI, section 11; both use `backend/intake.py`). Written to disk in 1 MiB chunks; over 512 MiB gets HTTP 413.
2. **Validate** (`ingest/pcap_validation.py`). The first 4 bytes are a "magic number" naming
   the file type: pcap or pcapng. Anything else, or a link layer the parser cannot
   decode, is refused (HTTP 400), so bad input never reaches the detectors.
3. **Seal** (`evidence/seal.py`). Hash the file first, so the fingerprint is of the file as
   received (section 6).
4. **Parse** (`parse/`). Two `dpkt` passes: DNS summaries (section 3), flows (section 2).
5. **Detect** (`detectors/`). DNS exfiltration reads the DNS summaries; C2 beaconing and
   port scan read the flows.
6. **Package.** Findings sorted most severe first, bundled with the seal into a `CaseRecord`.
7. **Save.** The pcap moves from `evidence_store/staging/<case id>/` to
   `evidence_store/blobs/<sha256>` (read-only, re-hashed on the way in); case, seal and
   findings go into SQLite (section 8). The case id is 32 random hex characters, checked
   on every read, so `../x` cannot reach other folders.
8. **Report.** `GET /api/cases/<id>/report.pdf` renders the saved record only; it never
   re-reads the pcap.

**Key ideas.** Data flows one way: parsing never touches storage, detectors never touch
HTTP, the PDF never re-parses. And no machine learning: each detector is a fixed rule with
a number you can check by hand ("120 different names where the cutoff is 10" can be defended; "the model
flagged it" cannot). Every evidence sentence has one shape (`backend/detectors/evidence.py`):
what was flagged; each measurement with its value, cutoff and "met"/"not met" (the
detector's own decision; a value is never rounded onto its cutoff, so 49.587 shows "49.6");
then "Meaning:" in plain words.

**Limits.**
- pcap or pcapng; Ethernet, Linux cooked or raw IP; IPv4 or IPv6; TCP and UDP. No live capture.
- The database refuses edits through normal SQL, but someone with write access to the file
  can still change it. The custody chain plus a timestamped head covers that (sections 10, 12).
- The PDF shows what is stored; it never re-reads the capture (section 19).

---

## 2. Flows: how packets become connections

**What it does.** Turns thousands of packets into one record per conversation (a *flow*),
because the detectors reason about conversations.

**Steps.**
1. Read the file once (`parse/capture_file.py`; pcap or pcapng) and decode each packet with
   `dpkt` (`parse/capture.py`); skip anything that is not TCP/UDP over IPv4 or IPv6. The same pass also
   collects DNS queries (`parse/capture_parser.py`), so the file is never read twice.
2. Give each packet a direction-independent key: both endpoints (IP and port) plus
   TCP/UDP, sorted. A packet and its reply get the same key, so they share a flow.
3. The first packet for a key starts a flow; later ones add to its packet count, byte
   count and end time.
4. A TCP SYN (SYN flag set, ACK not set) on a key with an open flow closes it and starts a
   new one, so a client reconnecting from the same port becomes two connections. Unless it
   carries the **same sequence number** (a random start number each connection picks): then it
   is the same attempt sent again, and stays in its flow.
5. `src_ip` is whoever opened the connection (the initiator). If the opening was not captured,
   a SYN-ACK must come from the contacted side, and otherwise the lower port is the server.

**Example: why orientation matters.** Machine S scans machine T on 3 ports and T replies on
each. If replies were their own flows, T would also look like it contacted S on 3 ports and
a scan detector could blame the victim. Folding both directions into the initiator's flow
makes only S the source.

**Example: why retries matter.** Malware calls a dead server every 60 s, and the system
retries each unanswered SYN after 1 s and 3 s. Counted as separate connections the gaps are
1, 2, 57, 1, 2, 57: irregular, no finding. Counted as one attempt they are 60, 60, 60: a beacon.

**Cut-off or damaged files.** Every complete packet before the damage is analysed, and the
case carries a note that says how much was read: in the output, the PDF, the web page and the
custody chain.

**Limits.**
- A UDP conversation reusing the same endpoints stays one flow forever (no idle timeout).
- If a capture starts mid-conversation, the initiator is inferred from the ports and can be
  wrong when both are high. For UDP it is always the first speaker.
- After damage in the middle of a file, the rest is not read, even if it is fine.
- **Answered or not.** A flow is `answered` when the contacted side sent a TCP SYN-ACK or any
  data, or the connection was already open (see section 5). The port-scan detector counts only the
  others. "Sent data" is read from the length in the IP header, so captures that kept only
  headers still work.
- If the capture holds only one direction of traffic, every flow looks unanswered.
- `inter_arrival_times` is left empty; the C2 detector computes gaps itself.
- pcapng packets without a timestamp (Simple Packet Blocks) are not read; the note counts them.

---

## 3. DNS exfiltration detector

**What it does.** Flags a host that seems to smuggle data out inside DNS lookups.

**The idea.** Firewalls usually allow DNS, so malware encodes data into the name it looks up
(`onswg4tf.evil.example`) and the attacker's DNS server reads it back. Each piece of data
needs a new name, so a tunnel asks for many different long, random names. The *parent domain*
is the registered part (`evil.example`, or `example.co.uk`); the *subdomain* is the rest.

**Steps** (`parse/dns_parser.py`, `detectors/dns_exfil.py`).
1. Collect DNS questions to UDP port 53; group by (source IP, parent domain).
2. Skip allowlisted parents (`cloudfront.net`, `akamaihd.net`, `googleusercontent.com`,
   `amazonaws.com`), matched on a dot, so `evilcloudfront.net` is not skipped.
3. A name is **coded** when its subdomain is at least 30 bytes and 3.5 bits/char random.
4. In the busiest 60 s, count different coded names, and different names of any kind.
5. Fire at 10 coded names, or at 30 names of any kind with one at least 30 long. `HIGH` if
   both, `MEDIUM` if one.

**Key idea: Shannon entropy** (`parse/entropy.py`). Bits per character of unpredictability:
for each distinct character take its share `p` and add `-p × log2(p)`. One repeated letter
scores 0. `google` scores **1.918**.

**Why 3.5.** Hex uses 16 symbols, so it can never pass `log2(16)` = **4.0** (the string
`0123456789abcdef` scores exactly that). The old cutoff of 4.2 could not catch dnscat2.

**Example: a real dnscat2 capture** (`dns-dnscat2.pcap`). Its longest name,
`147901b8d3df9cc46c59d600078b3316ce`, is 34 characters and scores **3.682**. The capture has
12 different coded names in 60 s: at least 10, so it fires. Names of any kind are 12, under
30, so `MEDIUM`. The synthetic tunnel has 120 of each, so `HIGH`.

**Names with non-text bytes (fixes for #16 and #32).** A DNS label can hold any byte, but the
`dpkt` library only accepts valid UTF-8 text and used to crash the whole run on a bad byte.
Now `_questions_lossless` re-reads the name by hand and keeps each bad byte as it is on the
wire (Python's `surrogateescape` can hand the exact bytes back). `_build_dns_flow` then
**measures the raw bytes**: entropy is bits per byte and length is a byte count. For the
evidence text the label is still printed with escapes (`0xE4` shown as `\xe4`), so it stays
readable. Plain ASCII text measures exactly as before, since one character is one byte.
*Example:* 32 different bytes `80 81 ... 9F` have raw entropy `log2(32)` = **5.0** and length
**32**, above the 3.5 cutoff and the 30 minimum. Written as escapes they were 128 characters
with entropy about 3.1 (the `\`, `x` and hex digits repeat), so the tunnel was missed.
*Limits:* the cutoffs were set on text names. Bytes can score up to 8 bits, so a binary label
reaches 3.5 more easily. The evidence says "bits/char" and "chars"; for non-text labels read
bits per byte and bytes. Compressed names (rare in questions) end the hand-read early.

**Limits.**
- A tunnel under both counts in every minute (slow drip) is missed. `dns-iodine.pcap` is an
  example: 6 coded and 12 different names, so no finding.
- Names under 30 characters are never "coded".
- A rare suffix (`github.io`) is not recognised, so it is treated as the parent domain.
- UDP port 53 only.
- A content network not on the allowlist can false-alarm; a human reviews every finding.

---

## 4. C2 beaconing detector

**What it does.** Flags a machine that contacts another at suspiciously even intervals,
as malware does when it "phones home" to a command-and-control (C2) server.

**Key ideas.** *Gap*: time between one connection and the next. *Coefficient of variation
(CV)*: the gaps' sample standard deviation divided by their mean. Near 0 is robotic.

**Steps** (`detectors/c2_beacon.py`).
1. Group flows by (source IP, destination IP), ignoring the port.
2. Skip allowlisted destinations, connections from the internet to a private address
   (outside bots knocking on the host caused 97% of the old false alarms), and pairs using
   more than 10 refused or ignored ports (a scan's shape).
3. Need 20 connections.
4. **Steady:** CV at most 0.15 and mean gap at least 0.25 s (faster is a burst).
5. **Or two repeating gaps:** 100 connections and at least 90% of gaps at one of two
   lengths (within 10%), each at least 0.25 s.
6. `HIGH` if at least 90% of connections are the same size (within 10% of the median),
   otherwise `MEDIUM`.

**Example: a beacon.** 20 connections; the 19 gaps are `60,61,59,60,62,58,60,61,59` twice,
then `60`. Mean 60, squared distances sum to 24, variance 24 ÷ 18 = 1.333, standard deviation
1.155, CV = **0.019**: fires. A human's 19 gaps (`3,45,2,120,8,300,15,1,60` twice, then `30`)
average 59.9 but have CV **1.541**.

**Example: two gaps.** 99 gaps alternating 0.5 s and 2 s give CV 0.607, too high for the
steady test, but 100% of them sit at those two lengths: fires.

**Jitter.** A beacon with random delay spread evenly over ±j has CV = j ÷ √3. ±25% gives
0.144 (fires); ±30% gives 0.173 (missed).

**Limits.**
- Legitimate software polling a server on a timer fires too. Check who owns the destination.
- Jitter beyond about ±25% evades a steady beacon.
- A host with its own public address is not covered by the inbound rule.
- A beacon trying more than 10 refused or ignored ports on one host is read as a scan.
- **Multicast is skipped on purpose (issue #17).** SSDP announces to `239.255.255.250` on a
  timer. `beacon_dst_cidrs` skips `224.0.0.0/4`, `255.255.255.255/32` and `ff00::/8`
  (CIDR = an address block). C2 hidden there would be missed.
- Slow beacons in a short capture never reach 20 connections.

---

## 5. Port-scan detector

**What it does.** Flags one machine that tries many ports on one host, or one port on many
hosts, in a short time, without holding a conversation.

**The idea.** Browsing can reach 100 servers in seconds, but they accept and reply. A scanner
hits closed doors, or opens one and says nothing. So count only **fruitless** connections:
refused or ignored (no SYN-ACK, no data), or accepted and left unused. The second kind does
not count on ports 80 and 443, because browsers open spare web connections they never use.

**Connections that were already open.** An idle connection sends only empty *keep-alives*: an
ACK ("still there?") and an ACK back ("yes"). If it opened before the capture started, no SYN-ACK
and no data are ever seen, so it used to look ignored. The giveaway is the ACK coming back. A
machine that does not have the connection answers a stray ACK with a reset (RST) instead. So
`flow_parser` marks a flow `already_open` when it saw no opening but the contacted side sent an
ACK without a reset, and the port scan leaves it out.

**Example: idle or scan?** 60 real idle connections (30 hosts, ports 443 and 993), recorded after
they opened: 60 fruitless and a false `MEDIUM` before the fix, 0 fruitless and no finding after.
nmap's ACK scan of 40 hosts also sends no SYN, but every answer is a reset, so it still fires.

**Steps** (`detectors/port_scan.py`, `detectors/windows.py`).
1. Keep fruitless flows, leaving out multicast and already-open ones; group by source IP.
2. For each target host, find the most different ports in any 60 s window.
3. For each port, find the most different hosts in any 60 s window.
4. Count different host-and-port pairs in any 60 s window, for scans spread over both.
5. Fire at 20 ports on one host, 20 hosts on one port, or 50 pairs. `HIGH` if the first two
   are both met, otherwise `MEDIUM`.

**Example: the window.** Refused attempts on host A: port 22 at 0 s, 80 at 20 s, 8080 at
70 s. At 70 s the first is over 60 s old and drops out, so the peak is **2** ports. The
synthetic scan tries 200 ports on `10.0.0.9` and 1 host per port: 200 is at least 20, 1 is
not, so `MEDIUM`.

**Limits.**
- A capture holding only one direction of traffic makes every connection look unanswered.
- A sweep of port 80 or 443 where nearly every target accepts is missed.
- A slow scan stays under 20 in any 60 s.
- A host retrying many dead servers on one port can false-alarm.
- An already-open connection whose far side never sends anything in the capture (server gone, or
  only one direction recorded) still counts as ignored.
- Scans spread across many source addresses look like many small sources.

---

## 6. The seal: hashing the evidence

**What it does.** Records a fingerprint of the uploaded pcap at the moment it arrives, so
anyone can later prove the file has not changed since.

**Key idea: a hash.** SHA-256 turns any data into 64 hex characters. You cannot work back
from the fingerprint, and in practice you cannot craft a second file with the same one.

**Example.** Real SHA-256 of the 12-byte text `NetForensics` vs `NetForensicS` (last letter
capitalised):

| Input | SHA-256 |
|---|---|
| `NetForensics` | `bff919082f1b3d4c1d5ab0f296b19bc3667244834c46e1c0cb9e236ea26c4e9a` |
| `NetForensicS` | `bcf28f3b2b82a0859a2e99d2ecdad33ec0482b01fd20e7efddca897ec67374fe` |

One letter changed, nothing in common. BLAKE3 behaves the same way (`NetForensics` gives
`0f342397e9221289626886c668929dfbeffc89f683ce12573281a4def777152f`). That is why flipping one
byte of a sealed pcap is detectable.

**Steps** (`evidence/seal.py`).
1. Note the time received in UTC, *before* hashing, because custody begins when handling
   begins.
2. Read the file once in 1 MiB chunks, feeding both BLAKE3 and SHA-256, so memory stays flat.
3. Store a `SealRecord`: filename, size, both hashes, received-at time, timestamp status
   `PENDING`.

**Why two hashes.** BLAKE3 is the fast primary fingerprint. SHA-256 is what an RFC 3161
timestamp authority signs and what `openssl` and most courts recognise, so the timestamp step
needs no conversion. Sealing is pure hashing and cannot fail because the internet is down;
the trusted timestamp (proving *when*) comes later, and until then the status is `PENDING`.

**Limits.**
- A hash proves the file is unchanged **since sealing**, not that it was genuine or complete
  when captured.
- With no trusted timestamp yet, "received at" is our own clock and proves nothing to a third
  party.
- The append-only database blocks edits through normal SQL but not someone with write access
  to the file; the custody chain and its timestamped head close that gap (sections 10, 15).
- Re-hashing on re-open is `verify` (sections 15, 16).

---

## 7. Current thresholds and what they mean

All live in `backend/config.py`, the single place numbers live. "Proposed" means still untuned.
The detector values were set on 2026-12-25 from labelled captures ([evaluation.md](evaluation.md)).

| Setting | Value | What it means |
|---|---|---|
| `benign_entropy_baseline` | 2.8 | Median of ordinary names; shown in evidence, not used to decide. |
| `entropy_threshold` / `subdomain_length_threshold` | 3.5 / 30 | A name this random and long is "coded". |
| `coded_names_threshold` / `distinct_names_threshold` / `window_secs` | 10 / 30 / 60 | DNS: coded names, or names of any kind with a long one, per window. |
| `min_connections` / `min_gap_secs` | 20 / 0.25 | Beacon: connections needed; shorter gaps are bursts. |
| `max_coefficient_of_variation` | 0.15 | CV at or below this counts as steady. |
| `min_connections_two_gaps` / `min_two_gap_share` / `tolerance` | 100 / 0.9 / 0.1 | Beacon repeating two gaps; "same" gap or size means within 10%. |
| `min_same_size_share` | 0.9 | Same-size share that raises a beacon to HIGH. |
| `max_distinct_ports` | 10 | More ports than this on one host is not judged as a beacon. |
| `distinct_ports_threshold` / `distinct_hosts_threshold` / `distinct_targets_threshold` / `window_secs` | 20 / 20 / 50 / 60 | Port scan, fruitless connections only: ports on one host, hosts on one port, or host-and-port pairs. |
| `web_ports` | 80, 443 | Port scan: accepted but unused connections are ignored here. |
| `dns_parent_domains` allowlist | `cloudfront.net`, `akamaihd.net`, `googleusercontent.com`, `amazonaws.com` | Skipped by the DNS detector. |
| `beacon_dst_ips` allowlist | empty | Destination IPs skipped by the beacon detector. |
| `beacon_dst_cidrs` allowlist | `224.0.0.0/4`, `255.255.255.255/32`, `ff00::/8` | Multicast and broadcast, skipped by the beacon detector. |
| `max_upload_bytes` | 512 MiB (proposed) | Larger uploads are rejected. |
| `upload_chunk_bytes` / `hash_chunk_bytes` | 1 MiB | Streaming size; keeps memory flat. |
| `hash_algorithm` | blake3 | Primary seal hash. |
| `tsa_url` | `https://freetsa.org/tsr` | Free timestamp authority (transport and token checking, section 9). |
| `tsa_timeout_secs` | 5 | Total deadline for one request, then it counts as unavailable. |
| `tsa_max_reply_bytes` | 64 KiB | Larger replies are refused (real ones are a few KB). |
| `tsa_retry_attempts` / `tsa_retry_backoff_secs` / `tsa_retry_backoff_max_secs` | 3 / 2s / 30s | Retries per PENDING case, waiting 2s, 4s, … up to 30s. |
| `tsa_batch_stop_after_unavailable` | 3 | Cases in a row finding the TSA down before the rest of the run is skipped. |
| `allow_offline_fallback` | true | If the TSA is unreachable the seal stays `PENDING` and is retried; a timestamp is never faked. |
| `evidence_store_dir` / `db_path` | `evidence_store`, `evidence_store/netforensics.sqlite` | Where blobs and the database live (git-ignored). |

A threshold is a judgment call, not a fact. Every finding prints the measured value next
to the cutoff, so a reviewer can disagree with the cutoff and still see the data.

---

## 8. Evidence storage: SQLite and content-addressed files

_Issue #2, PR #13._

**What it does.** Keeps every case on disk so nothing about it can be quietly changed: the
case, seal, findings, custody log and the uploaded pcap.

**Key ideas.** *SQLite*: a database in one file. *Trigger*: a rule inside the database that
runs before a change; ours cancel it. *Append-only*: rows can be added, never edited or
deleted. *Content-addressed*: a file is stored under its own fingerprint, so the name proves
what the content must be.

**Steps.**
1. The upload is streamed into `evidence_store/staging/<case_id>/` and size-capped, then
   sealed and analysed.
2. The store re-computes the staged file's SHA-256 and refuses if it does not equal the name
   it is about to be stored under.
3. The file is linked to `evidence_store/blobs/<sha256>` and made read-only. If that blob
   already exists (same evidence twice), the existing one is re-hashed first and the store
   refuses loudly if it was altered.
4. Case, seal and findings go into SQLite in one transaction (all or nothing).
5. Triggers refuse every UPDATE and DELETE, and any INSERT whose key already exists (this
   closes `INSERT OR REPLACE`, which would delete and rewrite a row without firing the
   delete trigger). The one allowed change: a seal's timestamp going from PENDING to
   GRANTED once, with a non-empty token.

**Example.** The 10 bytes `pcap-bytes` have SHA-256 `ee93…` and are stored at `blobs/ee93…`.
Someone edits the file to `Pcap-bytes`; its SHA-256 is now completely different, so
`hash_file(blob).sha256_hex != blob.name`, and re-uploading the original bytes gets HTTP 409
"the stored copy was altered" instead of silently trusting the old file.

**Limits.**
- Triggers stop mistakes in *our code*. Someone who can write the `.sqlite` file can drop a
  trigger or edit bytes; the custody chain (#10) and anchoring its head with a trusted
  timestamp (#12) catch that.
- The custody log here only checks entries arrive in order (0, 1, 2…), not the hash links,
  so a broken link stays visible instead of hidden.

---

## 9. Trusted timestamps: transport, retry and checking

_Issue #3, PR #14 (transport); issue #11, PR #34 (`backend/evidence/timestamp.py`)._

**What it does.** Sends the seal's SHA-256 to an outside Timestamp Authority (TSA), checks
the signed reply, and stores it, without a slow TSA ever breaking an upload or a forged
reply ever being stored.

**Key ideas.** *RFC 3161*: the standard for trusted timestamps; the TSA (freetsa.org) signs
"I saw this hash at time T" and returns a *token* we cannot back-date. *PENDING / GRANTED*:
waiting for a token / holding one. *Pinning*: we keep our own copy of FreeTSA's certificate
and its CA (`backend/evidence/certs/`) and accept only that exact signer. *Nonce*: a random
number the TSA must echo, so an old reply cannot be replayed.

**Steps.**
1. Upload makes **one** attempt, with one total deadline (`tsa_timeout_secs`) and a 64 KiB
   reply cap; on failure the case is stored PENDING. The upload never fails because of the TSA.
2. Before storing, five checks must pass: status granted; signed by the pinned certificate,
   valid at the token's time; certificate marked for time stamping; token covers SHA-256 and
   exactly our hash; nonce matches. "Waiting" stays PENDING; anything else is refused.
3. `retry_all_pending` retries PENDING cases with exponential backoff, and stops the run
   after `tsa_batch_stop_after_unavailable` cases in a row find the TSA down.
4. Re-checking a stored seal: a half-filled record (GRANTED without a token, PENDING with one)
   fails as edited, not as "not stamped yet".

**Example: a real reply (2026-10-27).** Request 69 bytes: SHA-256 `3880d492…a3e7`, nonce
`0x5EEDF00DCAFEBEEF`. FreeTSA answered 4,644 bytes: granted, same hash and nonce, `09:29:26
UTC`. Pam flipped every bit of every byte (37,152 tries): every change to hash, time, nonce
or signature is refused; only the reply's spare CA copy and 11 label bytes can change.

**Limits.**
- `rfc3161-client` up to 1.0.8 trusts certificates carried inside a reply, so we pin the TSA
  certificate itself (1.0.9 fixes this; the pin stays).
- Revocation is not checked; one pinned certificate (renewed Feb 2026), so older tokens fail.
- Uploads can wait up to 5 s on a slow TSA (the CLI too, unless `--offline`).
- Deleting a token *and* resetting to PENDING would look like "never stamped", so every grant
  adds a `timestamp` custody entry holding the token's SHA-256. Cases stamped before
  2026-12-25 have no such entry.
- Redirects are not followed (a 307 counts as "unavailable"); the TSA URL is fixed config.

---

## 10. Custody hash chain

_Issue #10, PR #19 (core; human review)._

**What it does.** Turns the custody log (ingest, parse, each finding, report…) into a chain
where changing, removing, inserting or reordering any entry is detectable, and reports the
first entry where it breaks and why.

**Key ideas.** *Hash chain*: each entry stores the previous entry's hash and its own hash
covers that, so entries are linked. *Genesis*: entry 0 links to a hash of the evidence seal
instead of an earlier entry. *Canonical form*: one agreed way to turn an entry into bytes, so
writer and checker hash the same thing. *Domain separation*: a fixed label in front
(`custody-entry/v1` vs `custody-genesis/v1`) so two uses of the hash can never be confused.

**Steps.**
1. Genesis: hash the seal's BLAKE3 and SHA-256 digests, size, filename and received-at time
   → `G`. Entry 0's `prev_hash` is `G`.
2. Each new entry gets `index = previous + 1` and `prev_hash = previous entry's hash`.
3. An entry's hash = SHA-256 of the label, a zero byte, then the entry as compact JSON with
   sorted keys (every field except the hash). Times are UTC with 6 decimal places; decimal
   numbers are refused (store `"4.2"` as text).
4. To verify, walk from entry 0: right index and case? Does `prev_hash` equal `G` (entry 0) or
   the previous hash? Does recomputing give the stored hash? The first "no" is reported with
   its index and the two hashes.

**Example** (first 12 hex chars; test seal `capture.pcap`, 1234 bytes, received 2026-10-20
12:00:00 UTC).
- `G` = `f3504c93b047…`
- Entry 0 "Sealed capture.pcap": `prev_hash = f3504c93b047…`, hash `3c7536eb3105…`
- Entry 1 "C2 beacon 10.0.0.5 → 203.0.113.7": `prev_hash = 3c7536eb3105…`, hash `8f9bdacece85…`

Someone edits entry 0's text to "Sealed other.pcap": recomputing gives `bd2c71d847e2…`, not the
stored `3c7536eb3105…` → "entry 0 was altered". If they also overwrite the stored hash with
`bd2c71d847e2…`, entry 1's `prev_hash` no longer matches → "entry 1 does not link to entry 0".
To hide the edit they must rewrite every later entry too. `G` can be reproduced with
`printf | shasum -a 256` (exact command in PR #19).

**Limits.**
- Deleting the **last** entries leaves a shorter chain that is still valid.
- There is no secret: someone with database write access can rewrite an entry and recompute
  every later hash, and it verifies.
- Both are closed by #12: an outside TSA signs the newest entry's hash, so a shorter or
  recomputed chain no longer matches what was signed.

---

## 11. The command-line tool

_Issue #4, part 1 (`seal`, `analyze`, `retry-timestamps`); part 2 (`verify`, `tamper-demo`) is section 16._

**What it does.** Runs the evidence layer from a terminal, no web app:
`python -m backend.cli [--store DIR] <command>` (`--store DIR` keeps blobs and database
under `DIR` instead of `evidence_store/`).
- `seal <pcap>` / `analyze <pcap>`: the same intake as a web upload (`backend/intake.py`):
  copy the file into staging (your original is only read), check it is a pcap, seal,
  analyse, store. `seal` prints the case id, both hashes and the timestamp status;
  `analyze` also prints every finding with its evidence line. Both analyse, because a
  stored case cannot get findings added later.
- `retry-timestamps`: retries PENDING seals (section 9).
- `verify`, `tamper-demo`: section 16.

**Key concept: the exit code**, a number a program returns when it ends, read by scripts
instead of the text. 0 = success, 1 = error (one `error:` line), 2 = seals still PENDING
after `retry-timestamps` (or a mistyped command). `verify` uses 0 = INTACT, 1 = ALTERED,
2 = INCOMPLETE (section 16). `--help` prints this table.

**Example.** `analyze` on `synthetic-c2-beacon.pcap` (20 connections, about 60 s apart):

```
File       synthetic-c2-beacon.pcap (1424 bytes)
Timestamp  PENDING (retry later: python -m backend.cli retry-timestamps)
Flows      20
[HIGH] c2_beacon: 10.0.0.5 -> 198.51.100.7
```

The gaps' CV is 0.012, under the 0.15 cutoff, and all connections are the same size, so
`HIGH` (section 4). Exit code 0.

**Limits.** Same 512 MiB limit as uploads. Run as a program the CLI asks FreeTSA for a
timestamp; `--offline` (before the command) never does, and seals stay PENDING. Plain text
only, no colour.

---

## 12. Not built yet

Everything planned is built. Left out on purpose: live capture, TCP reassembly, reading
encrypted payloads, any ML model, and JA4 (the successor to JA3). Open work is in
[`handoff.md`](handoff.md).

---

## 13. JA3 fingerprinting

_Design approved 2026-10-22; built 2026-12-13 (`backend/parse/tls_client_hello.py`,
`backend/parse/sslbl.py`, `backend/detectors/ja3.py`)._

**What it does.** Gives each program that opens a TLS (HTTPS encryption) connection a short
ID and flags IDs found on a malware list. Nothing is decrypted.

**Key concept.** A TLS connection starts with a plain-text *ClientHello* listing what the
program supports: version, encryption recipes (*cipher suites*), optional features
(*extensions*), *curves* and *point formats*. That list comes from the program's TLS
library, so it works like handwriting. JA3 joins the five fields as decimal numbers in wire
order (`-` inside a field, `,` between fields) and takes the MD5 (text in, fixed 32-hex-digit
label out). *GREASE* values (`0x0a0a`, `0x1a1a` ... `0xfafa`) are random fillers that
modern clients vary per connection, so they are dropped first.

**Worked example.**

| Field | On the wire | After dropping GREASE |
|---|---|---|
| Version | 771 | 771 |
| Ciphers | 2570, 4865, 4866, 49195 | 4865-4866-49195 |
| Extensions | 2570, 0, 23, 65281, 10, 11 | 0-23-65281-10-11 |
| Curves | 6682, 29, 23, 24 | 29-23-24 |
| Point formats | 0 | 0 |

String `771,4865-4866-49195,0-23-65281-10-11,29-23-24,0` has MD5
`d513a2c384da97e772fef72dfe6d8276` (computed with Python `hashlib`).

**How it runs.** The flow parser reads the client's first data packet of each TCP flow
as a possible ClientHello. The pipeline loads the list from `sample-pcaps/sslbl_ja3.cache`
(`python scripts/fetch_sslbl.py` writes it; `--ja3-blocklist FILE` picks another). One
finding per client IP and fingerprint. No list: JA3 is skipped, and the `analyze`
custody entry says "JA3 not checked", so silence is never read as clean.

**Demo.** The real list publishes only hashes, so no capture can be built to match it.
`make_synthetic_pcaps.py` writes `synthetic-ja3.pcap` (5 TLS connections, JA3
`1b6830267216b0aa13ae6fcedfb0487a`) and `synthetic-ja3-blocklist.cache`, one entry labelled
SYNTHETIC-DEMO. `analyze --ja3-blocklist sample-pcaps/synthetic-ja3-blocklist.cache` fires.

**Decisions (2026-10-22).** Parse with `dpkt`, no `tshark`. Match against the abuse.ch
SSLBL list as a local file; the detector never uses the network. Severity `MEDIUM`;
the evidence states the list's age, and the evidence layer records its hash and download date.

**Changed 2026-12-25.** Two listed fingerprints, both named Tofsee, also match clean machines
(`docs/evaluation.md`). They are now rated `LOW` and the evidence says why. They still show up,
because real Tofsee uses them too. Example: `d7150af4514b868defb854db0f62a441` gives `LOW`;
any other listed fingerprint gives `MEDIUM`. The two are set in `backend/config.py`.

**Limits.**
- The SSLBL JA3 list was last updated 2021-08-03 (under 100 entries) and its own site warns
  of false alarms. A match is a lead, not proof.
- Programs can share an ID; malware can copy a browser's. Chrome shuffles extension order
  (since about 2023); JA4, which sorts them, is the successor, not in scope.
- ClientHellos split over several TCP packets are missed (no TCP reassembly); QUIC is invisible.

---

## 14. Decisions log

_History. Detector cutoffs named below are from that date; current ones are in section 7._

The human approved every recommendation in the former "Open questions" section on
2026-10-22. Recorded here as a log; background lives in the linked PRs and sections.

| Q | Topic | Decision (all: "Approved: recommendation (2026-10-22)") |
|---|---|---|
| A | Custody chain, PR #19 | Option 1: approve all five choices and merge #19. The choices: SHA-256 for the chain (pinned in code, not config); hash a canonical JSON form of each entry; refuse floats (store `"4.2"` as text); no Unicode normalisation; an empty log counts as broken. Pam's hard test: 9,218 random corruptions, all caught at the exact entry. Fixes landed at `e602d8d` (169 tests): algorithm and tags pinned in code, nesting depth capped at 32, a seal time with no timezone reported as a break. |
| B | DNS non-text bytes, PR #18 | Option 3: keep escaping now (`0xE4` becomes `\xe4`), switch to raw bytes as a follow-up. On `dns-iodine.pcap` the longest label is 55 bytes raw but 193 characters escaped, and entropy 5.74 raw vs 3.43 escaped, so errors lean toward missing a tunnel. It still fires HIGH (another label reaches 4.81). |
| C | JA3, section 13 | (1) Use the 2021 SSLBL list and state its age in every finding. (2) dpkt only, plus a one-time comparison with Wireshark on your own browser capture. (3) Accept missing split ClientHellos; no TCP reassembly. (4) Always MEDIUM. (5) Seal the blocklist's hash and download date with the case. |
| D | Threshold tuning | Option 2: tune later, in Phase 4, then record reasons in `logic.md` and here. Known weak spots: DNS needs 19+ characters; a paced scan also trips the beacon detector; jitter evades beacons (gaps `60, 63, 57, 66, 54, 61, 59, 64, 56` give CV 0.066 and fire; gaps `42, 78, 51, 66, 45, 72, 58, 63, 84, 55` give CV 0.226 and do not). |
| E | SSDP false positive, issue #17 | Option 2: a CIDR allowlist in config, defaulting to multicast and broadcast (`224.0.0.0/4` covers `239.255.255.250`); suppressed traffic is recorded, not silently dropped. Acceptance: `ctu-185-1` (192.168.1.2 to 239.255.255.250 every 120 s, CV 0.000) stops firing; `ctu-130-1` (6,949 connections about every 9 s, CV 0.020) still fires; a unit test shows even-timed traffic to multicast is skipped and to a normal address fires. |
| F | Evidence wording | Option 1, in two steps. Step 1, docs only: replace "court-admissible" with "tamper-evident, designed toward admissibility" (done; handoff risk #3 closed). Step 2, core code: one fixed sentence template (what was measured, the value, the cutoff, the plain-language meaning). |
| G | How to build next pieces | Recommendation approved: option 1 for D, E and F (Jim builds, explains before each change, you approve each PR before merge); option 2 (line-by-line pairing) for the JA3 build. Core PRs merge only after human approval, relayed via god. |
| H | Start #11 while #19 is under review? | Option 2: Jim may write #11 now; you review one PR at a time, #19 first. |
| I | Anchoring the chain head, issue #12 | Information only, no decision. A chain cannot show that the last entries were cut off (delete entries 8 and 9 of 10 and the remaining 8 still verify). The fix is to have a TSA sign the head and keep the signed copy outside the database. Jim will recommend options when he reaches #12. |
| J | Anchoring decision, issue #12 | Chosen: the TSA signs the newest custody entry's hash, kept in its own append-only table (`chain_anchors`) plus an `anchor` custody event; built in PR #39, reasons and limits in section 15. |

---

## 15. Case verification and chain-head anchoring (issue #12)

**What it does.** `verify_case` (`backend/evidence/verify.py`) answers "is this still the
evidence that was sealed?" with six checks, all always run: `pcap_digests` (BLAKE3,
SHA-256 and size of the stored file), `custody_chain`, `seal_binding` (entry 0 belongs to
this seal), `findings_record` (section 20), `rfc3161_timestamp` and `chain_head_anchor`. Any failed check gives ALTERED;
otherwise any check not yet possible (a PENDING timestamp) gives INCOMPLETE; otherwise INTACT.
INTACT means "matches the seal and an independent timestamp", not "admissible".

**Key concept: anchoring.** A hash chain cannot show its *end* was cut: delete entries 8
and 9 of 10 and entries 0-7 still verify. An *anchor* records "entry N had hash H" in a
separate append-only table (`chain_anchors`), and asks the TSA to sign H. The head hash is
already a SHA-256 digest that covers the index and case id, so the TSA signs it directly
and `openssl ts -verify -digest H` can re-check it. Verification fails if an anchored
entry is gone or has a different hash, if a token does not verify, or if the chain holds an
"anchor" event whose record was deleted.

**Worked example.** Chain: ingest, finding, finding (entry 2), anchor event for entry 2,
verify. Cut the chain back to 2 entries: `custody_chain` still passes, but
`chain_head_anchor` fails with "entry 2 was anchored ... but the chain now has only 2
entries". Without the anchor the same cut only gives INCOMPLETE (`test_verify.py`).

**Design choice (and why).** TSA-signed anchor in its own table, recommended over the
alternatives:
- Anchor stored only as a custody event: cut with the tail it protects. Rejected.
- Head printed in the PDF or API only: needs the holder to compare by hand, and proves
  nothing about *when*. Kept as a complement (the CLI prints the latest anchor).
- Our own signature on the head: needs a secret key on the same machine as the database. Rejected.

**Limits.**
- Entries after the latest anchor rest on the chain alone (the evidence line counts them).
- Someone who can write the database can delete anchor rows *and* the tail together;
  only copies of the anchor handed out earlier show that.
- TSA down: the anchor is stored PENDING with no token and the verdict is INCOMPLETE. A
  PENDING anchor is never upgraded; the next anchor supersedes it.
- Verification only reads; the caller appends the `verify` event it returns.

---

## 16. verify and tamper-demo on the command line (issue #4)

**What it does.** Every upload now starts a custody chain: an `ingest` entry, an `analyze`
entry, then an anchor of the head (section 15).
- `verify <case-id>` prints each check as `[PASS]`, `[FAIL]` or `[NOT RUN]` with its
  evidence sentence, then the verdict. If the case is not ALTERED it adds a `verify` entry,
  anchors the new head and prints that anchor; keep a copy of that line somewhere else.
- `tamper-demo <pcap>` makes a throwaway store, seals a copy, verifies, flips one bit of
  the stored copy, verifies again and prints both results side by side. Your file is only
  read and the throwaway store is deleted.

**Key concept: exit codes for verify.** 0 = INTACT (everything matches and a timestamp
authority vouches for it), 1 = ALTERED (at least one check failed; also used for errors,
which print an `error:` line), 2 = INCOMPLETE (nothing failed, but a timestamp is PENDING).

**Example.** Offline tamper demo on the 12-packet capture (864 bytes): before, digests and
chain PASS, timestamp and anchor NOT RUN, so INCOMPLETE; bit flipped at byte 432; after,
`pcap_digests` FAIL with BLAKE3 sealed `18cbdf6a...` vs measured `28649910...`, so ALTERED.
Takes about 0.1 s.

**Why an ALTERED case is not written to.** If the end of the chain was cut, a new entry
would land in a freed slot: the next verify would then say "rewritten" instead of "removed
from the end", and the damaged head would get a fresh anchor. So `verify` leaves an ALTERED
case exactly as found and says so on stderr.

**Limits.** The fact that someone ran verify on an ALTERED case is not in the chain (it
prints to the terminal only). Exit 1 means ALTERED or error; read stderr to tell them apart.

---

## 17. The user documentation site (issues #24-#31)

**What it does.** `user-docs/` is a MkDocs + Material site for people installing and using the
CLI: getting started, one page per command, concepts, reference, design notes, help.
`mkdocs.yml` and `.readthedocs.yaml` build it on Read the Docs (Python 3.13, dependencies
pinned in `user-docs/requirements.txt`). This file stays the short review notes; the site is
the long form.

**Key concept: generated, not typed.** Two kinds of text would drift from the code if written
by hand, so scripts produce them and CI compares:
- `scripts/gen_cli_reference.py` writes `reference/cli.md` from the argparse parser in
  `backend/cli.py`. `--check` exits 1 if the committed page differs.
- `scripts/check_docs_examples.py` runs every documented command with `--offline` against the
  synthetic captures and compares the output with `user-docs/examples/*.txt`, which the pages
  embed. Case ids, times, the temporary path and chain hashes are masked first; the capture's own
  digests stay. `--update` rewrites the files for review.

**Example.** Change a message in `backend/cli.py`. `gen_cli_reference.py --check` or
`check_docs_examples.py` now fails in the Docs workflow and names the stale file; rerun with
the update flag, read the diff, commit it.

**Limits.**
- Examples that need a live timestamp authority (INTACT) are shown but cannot be checked in CI.
- The prose is hand-written; only the CLI page and the command outputs are generated.
- Parser help text gained two argument descriptions so the CLI page has no empty cells.


---

## 18. Verification and the tamper test on the web page (issue #5)

**What it does.** The web page (`frontend/`) has three tabs per case: Findings,
Verification and Tamper test. Both actions call the same code as the CLI
(`backend/case_verification.py`), through two API routes:
- `POST /api/cases/{id}/verify` returns the verdict and the six checks, each with its
  evidence sentence. As on the CLI, the run is recorded in the custody chain and the head
  re-anchored, unless the case is ALTERED; then nothing is written.
- `POST /api/cases/{id}/tamper-test` copies the stored capture to a temporary file,
  verifies the copy, flips one bit in it and verifies again. The stored case is never
  touched, so the route needs no on/off switch.

**Key concept: three verdicts, three colours.** Green VERIFIED (the API's `intact`),
red ALTERED, amber INCOMPLETE. A check that could not run yet (a pending timestamp) is
amber "Not run", never green: pending is not proof.

**Example.** `synthetic-c2-beacon.pcap` (1,424 bytes) with a live FreeTSA timestamp:
Verification shows VERIFIED, all six checks passed. The tamper test flips a bit of byte
712: the copy goes from VERIFIED to ALTERED, only "Evidence file" fails, with the sealed and
measured BLAKE3 and SHA-256 side by side.

**Two verifies at once.** Verify reads the chain head, then appends after it, so two runs
must not overlap. The API holds one lock around verify and the tamper test, so runs in one
server process queue. A writer outside it (the CLI, a second server) can still move the head
mid-run; then the route returns the report with `recorded: false` and `record_error`, as the
CLI turns the same error into a warning. The report stands; only its custody entry is lost.

**Limits.** The tamper test needs the stored file (it answers 409 when the file is gone;
verify reports that case). The open case is kept in the address (`#case=<id>`): a reload,
a pasted link or an edited hash opens it. There is no case list.

---

## 19. The forensic PDF report (issue #6)

**What it does.** `backend/case_report.py` builds one PDF per case, for the API
(`GET /api/cases/{id}/report.pdf`) and the CLI (`report <case-id>`). Sections: seal,
integrity verification, findings, chain of custody. `backend/report/pdf.py` only draws;
the caller passes the verification result and custody entries in (`ReportContext`).

**Key concept: the report verifies, but records nothing.** At generation time it runs the
same six checks as `verify`, read-only. It does not append a custody entry or re-anchor.
Why: a document that changes the thing it describes is harder to defend. Downloading the
report twice gives the same verdict, and the chain only grows when someone runs `verify`
on purpose. (Section 12 used to say export should anchor the head; this is the decision.)

**Example.** Seal `synthetic-c2-beacon.pcap` offline, then `report`: verdict INCOMPLETE
(timestamp `PENDING`, the timestamp check shows NOT RUN), three custody entries (ingest,
analyze, anchor) and the head hash in full. Flip one stored byte and run `report` again:
ALTERED, `pcap_digests` FAIL with the sealed and measured hashes.

**Long chains.** The custody table repeats its header on every page; hashes are cut to
16 characters per row, but the head is printed whole. Tested with 220 entries.

**Limits.** The report is as trustworthy as whoever holds it: it is not signed. A reader
checks it by running `verify` on the case, or comparing the printed head with the anchor.

---

## 20. Protecting the findings

**What it does.** Makes an edited, deleted or planted finding show up as ALTERED
(`backend/evidence/findings_record.py`).

**The gap.** The seal and the chain protected the capture, but the findings sat in an ordinary
table. Someone with write access to the database could plant a finding, and `verify` said
INTACT while the PDF printed it.

**How it works.** When a capture is analysed, all findings (every field), the flow count and
the "what was not analysed" note are written as one fixed text and hashed with SHA-256. The
hash goes into the `analyze` custody entry, which the chain protects. `verify` hashes the
stored findings again and compares.

**Example.** A finding says CV 0.05. Change it to 0.9 in the database: the stored findings no
longer hash to the value in custody entry 1, so `findings_record` fails and the case is ALTERED.

**Reading at one moment.** `verify` reads the case, chain and anchors in one database
transaction. Read separately, another process writing in between looked like tampering.
A row that cannot be read back at all is also ALTERED, not a crash.

**Limits.**
- Cases stored before 2026-12-25 only recorded each finding's detector, severity and subject.
  Those are compared, but the evidence text cannot be, so such a case is INCOMPLETE at best.
- It proves the findings are the ones the analysis produced, not that they are right.
