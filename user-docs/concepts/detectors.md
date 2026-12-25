# The detectors

Four detectors ship: DNS exfiltration, C2 beaconing, port scan and JA3 fingerprinting.
Cutoffs below are the defaults in [Configuration](../reference/configuration.md). Measured
results are in `docs/evaluation.md` in the repository.

Every finding states **what** was flagged, **why** it matters, and the **measured values
next to their cutoffs**. There are no confidence scores.

## DNS exfiltration

Data can be smuggled out inside DNS lookups by encoding it into the subdomain
(`5kncyj8u….exfil.example`). Every piece needs a new name, so a tunnel asks for many
different long, random ones.

- **Measures:** for each host and parent domain, the different names asked in the busiest
  **60 seconds**. A name is *coded* when its subdomain is at least **30 characters** and at
  least **3.5 bits per character** random.
- **Fires when:** at least **10 coded names**, or at least **30 names of any kind** with one of
  them at least 30 characters.
- **Why 3.5:** hex has 16 symbols, so its entropy tops out at 4.0 bits. A higher cutoff such
  as 4.2 could never catch a hex tunnel like dnscat2. Ordinary names sit near 2.8.
- **Severity:** HIGH if both counts are met, otherwise MEDIUM.
- **Suppressed:** parent domains on an allowlist (`cloudfront.net`, `akamaihd.net`,
  `googleusercontent.com`, `amazonaws.com`), matched on a dot boundary so
  `evilcloudfront.net` is not exempt.

## C2 beaconing

Malware often checks in with its controller at near-fixed intervals.

- **Measures:** for each pair of hosts (destination port ignored), the gaps between
  connections and their **coefficient of variation** (CV): standard deviation divided by mean.
- **Fires when:** at least **20 connections** and a CV of at most **0.15**, with a mean gap of
  at least 0.25 seconds (faster is a burst). Or, with at least **100 connections**, at least **90%**
  of gaps sit at one of two lengths, each at least 0.25 seconds.
- **Severity:** HIGH if at least 90% of the connections are about the same size, otherwise
  MEDIUM.
- **Left out:** connections from the internet to a private address (outside bots knocking);
  pairs using more than **10 refused or ignored ports** (left to the port scan); multicast, broadcast and
  allowlisted destinations.

## Port scan

A host probing many ports or many machines in a short time is doing reconnaissance.

- **Measures:** only connections **refused, ignored or left unused**, in the busiest **60
  seconds** for each source: different ports on one host, different hosts on one port, and
  different host-and-port pairs in total. Unused connections to ports 80 and 443 do not
  count, because browsers open spare ones.
- **Fires when:** at least **20 ports** on one host, **20 hosts** on one port, or **50 pairs**.
- **Severity:** HIGH if the first two are both met, otherwise MEDIUM.

## JA3 fingerprinting

A TLS connection starts with a plain-text ClientHello listing what the client supports.
Its fields, joined and hashed (MD5), give a fingerprint (JA3) that tends to identify the
program. Nothing is decrypted.

- **Measures:** the JA3 of the first data packet each client sends in a TCP flow, with
  GREASE filler values removed.
- **Fires when:** the JA3 is on the local copy of the abuse.ch SSLBL JA3 list
  (`python scripts/fetch_sslbl.py` downloads it; `--ja3-blocklist FILE` picks another).
- **Severity:** MEDIUM. A match is a lead, not proof: programs can share a
  fingerprint, and the list was last updated 2021-08-03. Two listed fingerprints also
  matched clean machines in testing; those are rated LOW and the evidence says so.
- **No list, no check.** Without the file JA3 is skipped, and the case's custody log
  says so.

## Reading the numbers yourself

Every evidence sentence gives enough to re-compute the result. [Worked math](../design/worked-math.md)
walks through entropy, the coefficient of variation and the counting windows by hand.
