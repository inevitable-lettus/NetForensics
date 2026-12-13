# The detectors

Four detectors ship: DNS exfiltration, C2 beaconing, port scan and JA3 fingerprinting.
Cutoffs below are the defaults in [Configuration](../reference/configuration.md); most are
starting values, not tuned against real traffic.

Every finding states **what** was flagged, **why** it matters, and the **measured values
next to their cutoffs**. There are no confidence scores.

## DNS exfiltration

Data can be smuggled out inside DNS lookups by encoding it into the subdomain
(`5kncyj8u….exfil.example`). Encoded data looks random; ordinary names do not.

- **Measures:** the Shannon entropy of the subdomains under one parent domain, the longest
  subdomain, and the query rate to that parent.
- **Fires when:** the highest subdomain entropy is at least **4.2 bits per character**
  (ordinary names sit near 2.5) **and** either a subdomain is at least **30 characters** or
  the rate is at least **50 queries per 60 seconds**. Entropy alone is not enough: long
  random-looking names exist on legitimate content networks.
- **Severity:** HIGH if both the length and the rate corroborate, otherwise MEDIUM.
- **Suppressed:** parent domains on an allowlist (`cloudfront.net`, `akamaihd.net`,
  `googleusercontent.com`, `amazonaws.com`), matched on a dot boundary so
  `evilcloudfront.net` is not exempt.

## C2 beaconing

Malware often checks in with its controller at near-fixed intervals.

- **Measures:** for each pair of hosts (the destination port is ignored, so a beacon that
  rotates ports is still caught), the gaps between consecutive connections and their
  **coefficient of variation** (CV): the standard deviation of the gaps divided by their mean.
  A CV near 0 means machine-regular; people browsing give a CV well above 1.
- **Fires when:** at least **10 connections** and a CV of at most **0.1**.
- **Severity:** always MEDIUM. There is one signal and nothing to corroborate it with.
- **Suppressed:** multicast and broadcast destinations (such as the discovery announcements
  sent to `239.255.255.250` on a fixed timer), and any destination on the beacon allowlist.
- **Skipped:** a group whose gaps are all zero, which is a clock-resolution artifact.

## Port scan

A host probing many ports or many machines in a short time is doing reconnaissance.

- **Measures:** the busiest sliding window of **10 seconds** for each source: how many distinct
  destination ports and how many distinct destination hosts it touched.
- **Fires when:** at least **100 distinct ports** or at least **10 distinct hosts** in that window.
- **Severity:** HIGH if both cutoffs are met, otherwise MEDIUM.

## JA3 fingerprinting

A TLS connection starts with a plain-text ClientHello listing what the client supports.
Its fields, joined and hashed (MD5), give a fingerprint (JA3) that tends to identify the
program. Nothing is decrypted.

- **Measures:** the JA3 of the first data packet each client sends in a TCP flow, with
  GREASE filler values removed.
- **Fires when:** the JA3 is on the local copy of the abuse.ch SSLBL JA3 list
  (`python scripts/fetch_sslbl.py` downloads it; `--ja3-blocklist FILE` picks another).
- **Severity:** always MEDIUM. A match is a lead, not proof: programs can share a
  fingerprint, and the list was last updated 2021-08-03.
- **No list, no check.** Without the file JA3 is skipped, and the case's custody log
  says so.

## Reading the numbers yourself

Every evidence sentence gives enough to re-compute the result. [Worked math](../design/worked-math.md)
walks through entropy and the coefficient of variation by hand.
