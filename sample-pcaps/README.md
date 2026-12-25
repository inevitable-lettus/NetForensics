# Sample PCAPs

Curated captures for exercising each detector (open risk #2 in
[`../docs/handoff.md`](../docs/handoff.md)). **No capture is committed**: `*.pcap` is
git-ignored. Synthetic ones are generated; real ones are downloaded and verified.

```
python scripts/make_synthetic_pcaps.py   # 5 tiny deterministic files + a demo JA3 list, no network
python scripts/fetch_sslbl.py            # the real abuse.ch SSLBL JA3 list -> sslbl_ja3.cache
python scripts/fetch_sample_pcaps.py     # 9 real captures, SHA-256 verified (~25 MB)
```

Expected findings for the synthetic and DNS files were measured with
`backend.pipeline.analyze_pcap` on 2026-12-25, default `CONFIG` thresholds. The CTU files were
not re-run for this table; see [`../docs/evaluation.md`](../docs/evaluation.md).

## Synthetic (we author them: no licence issue)

Seeded and built from a fixed epoch, so bytes and seal hash are stable.
`tests/test_synthetic_sample_pcaps.py` asserts each fires only its own detector.

| File | Size | Expected findings |
|---|---|---|
| `synthetic-benign.pcap` | 4.5 KB | none (short lookups, human-irregular gaps) |
| `synthetic-dns-exfil.pcap` | 15.6 KB | `dns_exfil` HIGH (120 different 40-char random names in 60s) |
| `synthetic-c2-beacon.pcap` | 1.4 KB | `c2_beacon` HIGH (20 same-size connections, 60s +/-1s) |
| `synthetic-port-scan.pcap` | 14.0 KB | `port_scan` MEDIUM (200 unanswered ports on one host in ~5s) |
| `synthetic-ja3.pcap` | 1.3 KB | `ja3` MEDIUM, **only with** `--ja3-blocklist sample-pcaps/synthetic-ja3-blocklist.cache` (5 TLS connections, JA3 `1b6830267216b0aa13ae6fcedfb0487a`, listed as SYNTHETIC-DEMO). The real SSLBL list publishes only MD5s, so no capture can be built to match it |

## Real captures (downloaded, never committed)

| File | Size | Expected findings | Source and licence |
|---|---|---|---|
| `ctu-130-1-beacon.pcap` | 8.1 MB | Real beacon: 10.0.2.104 to 54.245.114.184 every ~9s. Findings: not re-measured since the rules changed on 2026-12-25 | CTU-Malware-Capture-Botnet-130-1 (MSIL/Spy.Agent on Windows 7), Stratosphere Laboratory, CTU Prague. CC BY: cite Garcia et al. 2014 and the dataset |
| `ctu-120-1-hostscan.pcap` | 9.8 MB | Host scan by 10.0.2.104. Findings: not re-measured since the rules changed on 2026-12-25 | CTU-Malware-Capture-Botnet-120-1, same terms |
| `ctu-185-1-ssdp-falsepositive.pcap` | 6.0 MB | Benign SSDP multicast (192.168.1.2 to 239.255.255.250 every 120s); regression target for issue #17. Findings: not re-measured since the rules changed on 2026-12-25 | CTU-Malware-Capture-Botnet-185-1, same terms |
| `ctu-103-nofindings.pcap` | 0.6 MB | Infected host, 10 flows. Findings: not re-measured since the rules changed on 2026-12-25 | CTU-Malware-Capture-Botnet-103, same terms |
| `dns-dns2tcp.pcap` | 4.5 KB | `dns_exfil` MEDIUM (12 coded names, subdomains of hsc.fr) | dmachard/datasets-malicious-dns, pinned commit `b8f90de`. **No licence file in the repo** |
| `dns-dnsextrator.pcap` | 8.8 KB | `dns_exfil` MEDIUM (14 coded names) | same |
| `dns-sods.pcap` | 191 KB | `dns_exfil` HIGH (80 coded and 333 different names in 60s) | same |
| `dns-dnscat2.pcap` | 3.6 KB | `dns_exfil` MEDIUM (12 coded names; hex, so under the old 4.2 cutoff) | same |
| `dns-iodine.pcap` | 3.5 KB | none: 6 coded and 12 different names, under both cutoffs (a real miss) | same |

CTU data: <https://www.stratosphereips.org/datasets-overview>, mirror
<https://mcfp.felk.cvut.cz/publicDatasets/> (index says CC BY; the dataset FAQ says
use needs citation, not permission). The Stratosphere captures are real malware
traffic with some Windows lab-VM noise; read the per-capture README before quoting.

## Why nothing third-party is committed

- All real files are over, or close to, the 5 MB line, and the CTU terms require
  attribution that a bare file in `git` does not carry.
- The DNS-tunnel captures have **no licence** (GitHub reports none), so they are
  URL + pinned hash only. If the owner adds a licence they can be committed.
- `mcfp.felk.cvut.cz` serves an incomplete TLS chain, so the fetch script skips
  certificate verification **for that host only** and relies on the pinned SHA-256
  to authenticate the bytes. GitHub downloads are verified normally.

## Known issues these files expose

1. ~~`dns-iodine.pcap` crashed the DNS parse~~ (non-UTF-8 label): fixed, issue #16 (PR #18).
2. ~~SSDP multicast triggers a C2 false positive~~ (`ctu-185-1`): fixed, issue #17.
3. **DNS exfil needs volume**: `dns-iodine.pcap` has tunnel traffic but too few names
   in a minute to meet either cutoff.
4. **JA3: no real sample.** No licence-clear capture with a known SSLBL match was found,
   and the SSLBL JA3 list was last updated 2021-08-03 (97 entries). The synthetic
   capture plus its labelled demo list stands in for the demo.

`sslbl_ja3.cache` (the locally cached abuse.ch JA3 blocklist) also lives here and
is git-ignored.
