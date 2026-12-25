# Detector evaluation (2026-12-25)

How often do the detectors raise a false alarm, and what do they miss? Measured on real
captures, with the old rules and the new ones side by side.

## Result

Findings on ordinary hosts that carried no labelled attack:

| Capture set | Hosts | Old rules | New rules |
|---|---|---|---|
| Tuning (cutoffs chosen here) | 58 | 855 | 0 |
| Held-out (exposed two bugs, then fixed) | 64 | 1,273 | 19 |
| **Final (untouched until the rules were frozen)** | **66** | **1,092** | **0** |

Each host is one working day, about 9 hours. The final row is the number to quote. Zero in
66 does not mean never: at that sample size the true rate could still be up to about 1 host
in 22 (the "rule of three", 3 / 66).

The 19 held-out findings are 17 sightings of one real internet scanner (222.186.50.156, 21
ports per host in a minute), which are correct, and 2 false alarms: `c2_beacon` MEDIUM on
software polling a content network every 60 s.

Detection:

| Attack | Old rules | New rules |
|---|---|---|
| Botnet check-in, 10 infected hosts | 0 of 10 | 10 of 10, all HIGH |
| Internal scan from a hacked host, 3 captures | 3 of 3 | 3 of 3 |
| nmap in a lab, 18 runs | 14 of 18 (2 called beacons, 2 missed) | 17 of 18 |
| DNS tunnels in a lab, 15 runs | 10 of 15 | 15 of 15 |
| Published DNS tunnel samples, 5 files | 4 of 5 | 4 of 5 |

The old rules did raise findings on the infected hosts, but never on the botnet's server.

## What was wrong

- **C2 beacon** counted outside machines connecting in. Password-guessing bots keep perfect
  time, and they caused 97% of its alarms. It also missed the botnet, which waits 0.5 s, then
  2 s: two regular gaps, but a large overall spread.
- **Port scan** counted every connection. Opening one news page reaches 100 servers.
- **DNS** needed 4.2 bits/char, but hex text cannot pass 4.0, so dnscat2 was invisible. It also
  judged one odd name, which any content network has, and scaled 2 queries in a millisecond up
  to "200,000 per minute".

The new rules are in [`logic.md`](logic.md).

## Known misses

- nmap host discovery on port 80 when **every** host accepts (1 of 18 lab runs).
- The published 12-query iodine sample: too few names to tell from ordinary use. The old rules
  did catch it; they missed the dnscat2 sample instead.
- Beacons with heavy random jitter. Simulated, 60 check-ins at 60 s, 300 runs each:
  up to ±20% jitter is caught every time, ±25% about 72%, ±30% about 2%, more than that never.
- Anything slower than the cutoffs: under 20 check-ins, or under 20 ports a minute.

## Data

- **CIC-IDS2018**, Canadian Institute for Cybersecurity and CSE: full packet captures, one file
  per host per day, on a public S3 bucket. The 204 files used, with SHA-256 and split, are in
  [`evaluation/cic-ids2018-manifest.tsv`](evaluation/cic-ids2018-manifest.tsv). Tuning,
  held-out and final sets use different days and different hosts.
- **Lab runs**: real nmap, iodine, dnscat2 and dns2tcp inside network namespaces, half for
  tuning and half held out. The port-scan rule was revised once after both halves had been seen.
- **Published DNS samples**: the five `dns-*.pcap` files in
  [`../sample-pcaps/README.md`](../sample-pcaps/README.md). Used for tuning, not held out.

Reproduce a row: `python scripts/evaluate_detectors.py final_benign` (about 10 s per capture).

## How far to trust it

- "Ordinary" hosts are real Windows and Linux machines on the real internet, but scripts did
  the browsing. A real office will have software this set does not.
- The beacon result rests on **one** botnet, on one day. The 10 hosts are not 10 independent tests.
- The three attack captures from hacked hosts recorded before the attack began are not counted.
- Lab tunnels talked straight to their server, with no resolver in between, and lab scans ran
  far faster than over a real network.
- **JA3 was not evaluated.** Its blocklist host is unreachable from the build environment.
- The CTU malware captures were not re-run under the new rules, for the same reason.
