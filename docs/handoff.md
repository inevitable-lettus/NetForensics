# Handoff: living state

**Read this first each session.** Where the build is, what comes next, and what is still
undecided. For the design see [`architecture.md`](architecture.md) and [`logic.md`](logic.md).
Older session logs, finished checklists and resolved risks are in
[`archive/handoff-history.md`](archive/handoff-history.md).

---

## Current state (2026-12-29)

**All planned development is done, and the detectors have been evaluated once on real
captures.** What works on `main`:

- **Pipeline:** pcap or pcapng → dual-hash seal (BLAKE3 + SHA-256) → RFC 3161 timestamp
  (`PENDING` and retried when offline) → one-pass parse → four detectors → hash-chained custody
  log with an anchored head → six-check verification → PDF report.
- **Detectors:** DNS exfiltration, C2 beaconing, port scan, JA3 against a local SSLBL list.
- **Ways in:** command line (`backend/cli.py`), API (`backend/api/`), web page (`frontend/`).
- **Docs site:** builds in CI from `user-docs/`; not published yet (#59).
- **Tests:** 544 passed on 2026-12-29. Two more need live internet or a specific library version.
- **Evaluation:** [`evaluation.md`](evaluation.md) has the results and what they do not show.

## Next up

Nothing here has started. Garv picks what goes first and confirms before work begins.

- **Fix risk 14** (idle connections reported as a port scan). It changes what the detectors
  receive, so it needs its own PR and an evaluation re-run.
- **Open GitHub issues:**

| Issue | Work |
|---|---|
| #51 | False-positive evaluation. Mostly covered by PR #61 and `evaluation.md`; check what is left, then close. |
| #53 | Tone down legal-evidence claims: GitHub About text, `pyproject.toml`, repo topics. |
| #54 | Remove unused dependencies (`pyshark`, `numpy`, `scipy`) and the remaining `tshark` steps. |
| #55 | Cut the v1.0.0 release. |
| #56 | Real captures for the JA3 detector. (Its dnscat2 miss is fixed.) |
| #57 | One-command demo. |
| #58 | CI: ruff, mypy, frontend build, coverage. |
| #59 | Publish the docs site and link it. |
| #60 | Say how the project was built. |

## Open decisions and risks

Numbers are permanent because code comments cite them. Resolved ones (1, 3, 5-8, 10-12) are in
the [archive](archive/handoff-history.md#open-decisions--risks-to-resolve).

| # | Issue | Status |
|---|---|---|
| 2 | **Sample captures where every detector fires** | Synthetic ones exist for all four. No licence-clear real capture matches the SSLBL JA3 list (#56). |
| 4 | **tshark / PyShark** | Never used: no backend code imports PyShark. Only the dependency and the check in `scripts/check_deps.py` remain (#54). |
| 9 | **Jitter evades the beacon detector** | Accepted limit: random delay beyond about ±25% is missed ([`logic.md`](logic.md) section 2). |
| 13 | **Evaluation breadth** | 14 of 31 CTU malware captures raise no behaviour finding. Every evaluation split has now been seen, so **any threshold change needs fresh captures**. |
| 14 | **Idle connections can look like a port scan** | 20 or more connections to one port that were already open and idle when the capture started can raise a false `port_scan`. `flow_parser` does not count bare keep-alives as an answer. |

Undecided: move from JA3 to JA4? JA3 varies in modern browsers and the SSLBL list stopped in
2021. JA4 is the successor, but adding it as a fifth detector would break the fixed-scope rule
in [`../CLAUDE.md`](../CLAUDE.md).

Smaller known limits are listed for users in
[`known-limitations.md`](../user-docs/help/known-limitations.md).

## Session log

Newest first, last five entries only.

- **2026-12-29 (docs)**: cut this file, `CLAUDE.md` and `plan.md` to current facts, moved the
  history and the early DNS notes to `archive/`, corrected stale facts in `architecture.md`,
  `logic.md` and `dev-notes.md`, rewrote the README with the evaluation results. No code changed.
- **2026-12-29**: independent review of PR #62, then merged. Fixed: a malformed IPv6 packet
  failed the whole upload; zero-filled file tails and packets without a timestamp were skipped
  silently; undecodable database rows crashed verification; one failed custody write stopped
  `retry-timestamps` recording the others. Found risk 14.
- **2026-12-25 (cont.)**: PR #62. Cut-off, nanosecond and multi-interface captures now parse; a
  retried connection stays one flow; findings are hashed into the custody chain (sixth check,
  `findings_record`). CTU malware with a finding 12 → 17 of 31. No cutoff changed. Cases sealed
  before it verify as INCOMPLETE at best.
- **2026-12-25**: PR #61. Detector rules reworked and cutoffs set from real captures. Garv
  decided that the two JA3 entries clean machines share are rated LOW.
- **2026-12-13**: PRs #47-#49. Forensic PDF, JA3 detector, single-pass parser with pcapng and
  IPv6. Garv decided that Claude builds directly and the teaching loop is on hold.

---

## How to update this file (end of every session)

1. Add a short dated entry to the top of the session log. Keep five; move the oldest to the
   top of the log in [`archive/handoff-history.md`](archive/handoff-history.md).
2. Rewrite **Current state** and **Next up** to match reality. Replace, do not append.
3. Delete resolved risks from the table and record the outcome in the archive. Never reuse a
   number.
4. Touch [`architecture.md`](architecture.md) and [`logic.md`](logic.md) only if the design
   changed.
