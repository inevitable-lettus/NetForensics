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
in 20 (the "rule of three", 3 / 61: five of the 66 files are damaged in the dataset itself and
were only partly read, one of them only 1%).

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

## A second dataset: CTU malware captures

Behaviour rules (everything except JA3) on captures from another lab, with many malware families:

| | Old rules | New rules | New rules, parser fixed |
|---|---|---|---|
| Malware captures with a beacon finding (31) | 2 | 7 | 12 |
| Malware captures with any behaviour finding (31) | 12 | 12 | 17 |
| Normal captures with a false alarm (12) | 4 | 1 | 0 |

**The last column changed no rule or cutoff.** The parser had counted every retry of an
unanswered connection as a new connection, which broke up the rhythm of beacons calling dead
servers and invented refused connections. The bug was found by looking at these captures, so
the gain is a repaired measurement, not an independent test. On the 204 CIC-IDS2018 captures the
fix changes no finding at all. The first two columns leave out one capture that could not be read.

- **Gained:** Dridex (all four of its servers), Artemis, and three more beacons. WannaCry's
  sweep of port 445 is caught in all 4 captures that scan, as before.
- **Lost:** three captures the old port-scan rule flagged for reaching 10, 10 and 43 machines in
  10 s, the same pattern that made it flag ordinary browsing. One is the `ctu-120-1-hostscan` sample.
  Checked flow by flow: none of the three is a scan. Almost every machine contacted answered, and one looks
  like a web page loading adverts. An ordinary CTU machine reaches 98 hosts the same way.
- **14 of 31 malware captures raise no behaviour finding.** This tool looks for four patterns; much malware
  shows none of them. A clean result does not mean a clean machine.
- The one new false alarm came from the retry bug, and is gone.
- Three captures are cut off or damaged near the end. They are analysed up to that point.

## Re-run after the idle-connection fix (2026-12-29)

Connections already open and idle when a capture starts could be reported as a port scan. The fix
leaves them out of the port-scan count ([`logic.md`](logic.md) section 3); no cutoff changed. The
code before and after it was run on all 204 CIC-IDS2018 and 43 CTU captures (JA3 not included):

- **No finding appeared or disappeared, and no severity changed.** Every scan caught before is
  still caught.
- One number moved: the scan finding on CTU capture 184-1 now counts 512 targets instead of 516.
- 1,127 connections were recognised as already open; 632 of them used to count as fruitless.

This is **not a fresh test**: every capture had been seen before. It also does not show the fix
working, because none of these captures had enough idle connections to raise the false alarm.
That was checked in a lab with real connections: 60 idle ones (30 hosts, ports 443 and 993) raised
a false `port_scan` before the fix and nothing after, and eight nmap scan types (`-sS -sT -sA -sF
-sX -sN -sM -sW`, 40 hosts and 200 ports) fired the same before and after. The lab tunnels, the
earlier 18 nmap runs and the published DNS samples were not re-run.

## JA3 against the real SSLBL list

JA3 raised a finding on **5 of 12** normal CTU captures and **11 of 188** ordinary CIC hosts, against
4 of 30 malware captures. Two entries cause nearly all of it, `d7150af4514b868defb854db0f62a441` and
`1543a7c46633acf71e8401baccbd0568`, both listed as Tofsee. They probably belong to a TLS library
that ordinary programs share. A JA3 match for either says little on its own.

Both are now rated LOW, and the evidence says clean machines match them. On the CTU captures all
5 normal matches became LOW, and so did 3 of the 4 malware ones; the fourth stays MEDIUM. The two
entries were picked from this same data, so this is not an independent test.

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

- **CTU / Stratosphere** (CC BY, Garcia et al. 2014): a random draw of 31 malware captures and
  12 normal ones, listed with SHA-256 in
  [`evaluation/ctu-manifest.tsv`](evaluation/ctu-manifest.tsv). Scored after the rules were
  frozen; nothing was tuned on them.

Reproduce a CIC-IDS2018 row: `python scripts/evaluate_detectors.py final_benign` (about 10 s per capture).

## How far to trust it

- "Ordinary" hosts are real Windows and Linux machines on the real internet, but scripts did
  the browsing. A real office will have software this set does not.
- The 10-of-10 botnet result is **one** botnet, on one day, not 10 independent tests. The CTU
  numbers above are the fairer picture of malware in general.
- The three attack captures from hacked hosts recorded before the attack began are not counted.
- Lab tunnels talked straight to their server, with no resolver in between, and lab scans ran
  far faster than over a real network.
- CTU captures are labelled per machine, not per connection, so "has a finding" is not proof that
  the finding is the malware.
