# Build plan

The order NetForensics was built in, and why. All planned phases are finished except the last
items of Phase 4. Live status and next steps are in [`handoff.md`](handoff.md); the original
checklists are in [`archive/handoff-history.md`](archive/handoff-history.md). Design:
[`architecture.md`](architecture.md), [`logic.md`](logic.md).

| Phase | What it delivered | Status |
|---|---|---|
| 0. Foundation | Shared data models, the `Detector` interface, one config module, test harness | done 2026-06-25 |
| 1. Vertical slice | Upload → seal → DNS detector → PDF → web page, end to end | done 2026-09-21 |
| 2. Parsing and detectors | C2 beacon, port scan and JA3 detectors; one-pass parser for pcap/pcapng, IPv4/IPv6 | done 2026-12-13 |
| 3. Evidence layer | Dual-hash seal, RFC 3161 timestamps, custody chain, anchoring, verification, append-only store, `tamper-demo` | done 2026-11-09 |
| 4. Report and hardening | Full PDF, web verification and tamper test, demo script, detector evaluation and tuning, bug fixes | done 2026-12-29, except below |

## What is left

- A real, licence-clear capture for the JA3 detector (#56).
- The idle-connection false port scan (risk 14 in [`handoff.md`](handoff.md)).
- Release and presentation work: issues #53-#55 and #57-#60.

## Why this order

- Shared models and interfaces came first, so every later piece had something fixed to plug into.
- The vertical slice came before depth, to prove the whole path worked while it was still small.
- The evidence layer got its own phase and the most effort, because it is the point of the
  project. Its test is simple: flip one bit of a sealed capture and verification must say
  `ALTERED`.
