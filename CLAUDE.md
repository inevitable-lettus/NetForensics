# NetForensics

Explainable packet-forensics tool for cybercrime investigators. Ingests a `.pcap`,
runs four transparent detectors (DNS exfil, C2 beaconing, port scan, JA3 fingerprinting),
and wraps results in a **tamper-evident evidence layer, designed toward admissibility** (BLAKE3 hash + RFC 3161
trusted timestamp + append-only chain of custody → forensic PDF report).

Personal portfolio project — no deadline. Point is learning the security concepts and
building something demonstrably solid, not just shipping fast.

**The differentiator is the evidence-integrity layer, not the detection.** Zeek/Suricata
already detect these patterns; nobody else seals the evidence and proves to a court it
was not altered. Invest there.

## Guiding principle

> Explainability and evidentiary integrity over algorithmic sophistication. Every
> finding must be something a human investigator can understand, defend, and present
> in a court of law.

This governs every design choice — most importantly, **why there is no ML/LLM core**:
"the AI flagged it" does not survive cross-examination; "this subdomain has entropy 4.2
where benign sits near 2.5" does.

## Read this first

**Start every session by reading [`docs/handoff.md`](docs/handoff.md)** — it holds the
current build state, what to do next, and open decisions.

| Doc | What it holds |
|---|---|
| [`docs/handoff.md`](docs/handoff.md) | **Living state** — current phase, done/next, open risks, session log. Read first. |
| [`docs/architecture.md`](docs/architecture.md) | System structure — pipeline, stack, data flow, repo layout, dependency risks. |
| [`docs/logic.md`](docs/logic.md) | Business rules — detector formulas/thresholds, evidence-layer mechanics, explainability contract. |
| [`docs/dev-notes.md`](docs/dev-notes.md) | **Brief plain-language explanations for the human** — what each built piece does, the key concept, one short worked example, and its limits. |

The earliest proposal draft and a flow diagram exist locally (git-ignored, not published)
as historical source material — the docs above are the authoritative, extracted versions.

## Hard rules

1. **No ML/LLM black-box detector core.** Admissibility requires explainable rules. A
   confidence score is not defensible in court.
2. **Every detector emits human-readable evidence.** A finding without its triggering
   evidence (the measured number vs. the benign baseline) is incomplete.
3. **The evidence/custody layer is the product.** Make tamper-evidence *genuine*, not
   cosmetic — disproportionate effort goes here.
4. **Scope is fixed to four detectors.** Resist scope creep (no live capture, no TCP
   reassembly, no ML). Shippable beats ambitious. New detectors plug in without
   touching the evidentiary core.

## Collaboration model (updated 2026-12-13)

**Current (human decision, 2026-12-13): finish development first.** Claude builds the
remaining work directly, core logic included (JA3 detector, parser cleanup), one PR per
piece with a dev-notes section; the human reviews PRs. The pairing/teaching loop below is
on hold until the human restarts it. Tuning, the false-positive eval and evidence-string
wording come after development is done.

### Earlier model (2026-10-20)

Two kinds of code, two ways of working:

- **Plumbing** — FastAPI routes, SQLite schema, React components, PDF export. Claude
  writes it directly. User reviews the diff, no walkthrough needed.
- **Evidence layer, Phase 3 steps 3-5** — custody hash chain (`custody.py`), RFC 3161
  timestamp (`timestamp.py`), case verification (`verify.py`). Jim builds these
  directly, **one PR per step**. Each PR carries a teaching explanation: what each
  part does and why, the alternatives rejected, and the subtleties a real forensics
  tool must defend (hash collision edge cases, timestamp forgery vectors, false
  positives). The human reviews and approves before merge. This replaces the
  per-piece pairing loop below for these steps.
- **Other core logic** (JA3 detector, threshold tuning, evidence-string wording) — the
  2026-10-20 decision covers steps 3-5 only. Until the human says otherwise, the
  previous pairing model below still applies to these.

Still true under both models: no unprompted full-detector dumps, and never treat
silence from the reviewer as approval — ping.

### Previous model — pairing mode (2026-08-25, historical for steps 3-5)

- **Plumbing** — FastAPI routes, SQLite schema, React components, PDF export. Claude
  writes it directly. User reviews the diff, no walkthrough needed.
- **Core logic** — the four detectors and the evidence-integrity layer (BLAKE3 hashing,
  RFC 3161 timestamps, append-only custody log). Teaching mode:
  1. Draft **one function or module at a time** — small enough to read in one sitting.
  2. **Before writing a single line, explain the code in detail — line by line** —
     what each line/statement will do and *why*, not just a one-paragraph approach
     summary. The explanation comes first; the code is written only after that
     walkthrough, not drafted-then-explained-after. E.g. walk each line of a JA3
     hash construction, each branch of a beaconing periodicity check, each step of a
     hash-chain link — before any of it hits the file.
  3. After drafting, **stop and let the user review** before starting the next piece.
     Never chain multiple core-logic files together without a checkpoint.
  4. If asked "why X instead of Y," answer by teaching — trade-offs, alternatives,
     failure modes — not just justifying the choice made.
  5. Call out subtleties explicitly: hash collision edge cases, timestamp forgery
     vectors, a detector's false-positive rate — whatever a real forensics tool would
     need to defend.

**Don't:**
- Dump a full detector or the evidence-chain implementation unprompted "to save time."
- Write code first and explain it afterward — explanation is a pre-write step, not a
  post-hoc caption.
- Apply teaching-mode depth to plumbing — save it for what matters.
- Assume silence at a checkpoint means approval — ping instead of continuing.

This supersedes the earlier "user writes everything solo" model recorded in
[`docs/handoff.md`](docs/handoff.md) (2026-07-16 entry, now historical).

## Coding standards

Keep the codebase clean enough that any session can read a module and understand it in a
minute. **No spaghetti.** These are enforced, not aspirational.

### Functions & files
- **Functions ≤ 50–60 lines.** If one grows past that, it is doing too much — extract.
- **One job per function.** A function name should fully describe what it does; if you
  need "and" to describe it, split it.
- **Files stay focused.** One detector per module, one concern per file (per the
  [`docs/architecture.md`](docs/architecture.md) layout). Aim for files under ~300 lines.
- **≤ 3 levels of nesting.** Use early returns / guard clauses instead of deep `if`
  pyramids.
- **Few parameters.** More than ~4 → pass a dataclass / typed object.

### Reuse & DRY — the anti-spaghetti rules
- **Search before you write.** Before adding a helper, look for an existing one. Do not
  reimplement hashing, entropy, flow access, or DB calls in two places.
- **Every detector implements the same interface** (e.g. `Detector.run(flows) ->
  list[Finding]`). Shared logic (entropy, timing stats, allowlist checks) lives in a
  common module, not copy-pasted per detector.
- **One source of truth.** Thresholds, baselines, and config live in one place (a config
  module), not scattered as magic numbers. The `Finding` / evidence shape is defined
  once and reused everywhere.
- **Rule of three:** the second time you copy code, extract it; never a third copy.

### Structure & clarity
- **Separation of concerns is non-negotiable.** Parsing never touches the DB; detectors
  never touch HTTP; report generation never re-parses pcaps. Data flows one direction
  through the pipeline stages — no stage reaches backwards.
- **Pure functions where possible.** Detectors take data in, return findings out — no
  hidden global state, no side effects. This is also what makes them testable and
  court-defensible.
- **Type hints on every public function.** They are documentation that can't go stale.
- **Names over comments.** Prefer a clear name to a comment explaining an unclear one.
  Comment *why*, not *what*.
- **Fail loudly, early.** Validate inputs at boundaries (upload, parse) and raise with a
  clear message rather than letting bad data flow downstream.

### Efficiency
- **Stream / single-pass over large captures.** Don't load a whole pcap into memory or
  iterate the packet list repeatedly — dpkt does the bulk pass once; detectors consume
  the extracted flows, not raw packets again.
- **Measure before optimizing.** Correct and explainable first; fast second. Don't add
  complexity for speed the demo doesn't need.

### Tests
- Each detector gets a unit test with a tiny crafted input proving it fires (and a benign
  input proving it doesn't). The evidence string is part of what's asserted.

## Commands

Run everything from the repo root. A virtualenv lives in `.venv/` (git-ignored).

```
# one-time setup
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# check environment readiness (flags missing deps + tshark — risk #4)
python scripts/check_deps.py

# run tests
python -m pytest -q

# user documentation site (docs: pip install -r user-docs/requirements.txt)
python scripts/make_synthetic_pcaps.py        # sample captures the examples use
python scripts/gen_cli_reference.py           # regenerate user-docs/reference/cli.md (--check in CI)
python scripts/check_docs_examples.py --update  # regenerate command output in user-docs/examples/
mkdocs build --strict                         # what Read the Docs and CI run

# run backend (API on :8000; cases stored under evidence_store/)
uvicorn backend.api.app:app --reload

# run frontend (Vite dev server on :5173, proxies /api -> :8000)
cd frontend && npm install && npm run dev

# analyze a pcap from Python (no server): backend.pipeline.analyze_pcap(case_id, path)

# CLI (no server; same intake as an upload; --store DIR for a throwaway store)
python -m backend.cli seal <pcap>          # seal + store a case; print digests and timestamp status
python -m backend.cli analyze <pcap>       # same, plus every finding with its evidence line
python -m backend.cli verify <case-id>     # re-check a case; exit 0 INTACT, 1 ALTERED (or error), 2 INCOMPLETE
python -m backend.cli tamper-demo <pcap>   # throwaway store: seal, verify, flip one stored byte, verify again
python -m backend.cli retry-timestamps     # retry PENDING seals (exit 2 while any stay PENDING)
# --offline (before the command) never contacts the TSA: timestamps and anchors stay PENDING
```

External system dep: **tshark** (Wireshark) for the PyShark parse path — `brew
install wireshark`. Not a pip package; the dpkt path runs without it.

## Dev notes (standing rule, 2026-10-20)

Every PR that builds something adds or updates its section in
[`docs/dev-notes.md`](docs/dev-notes.md). The reader is the human owner, who is learning
the concepts, so write for them:

- **Keep it brief and simple (human rule, 2026-10-22).** Each section covers: what it
  does, the key concept, one short worked example, and its limits. Aim for under about
  40 lines per section; no long background. Cut anything a reader does not need to
  follow the example.
- **What it does** and **how it works, step by step**.
- **Every concept used** (crypto, statistics, networking) explained in plain language.
  No jargon without a one-line definition on first use.
- **Math shown with a small worked example using real numbers.** Compute them with the
  project's own code or plain arithmetic; never estimate.
- **Its limits**: what it misses, when it false-alarms, what is not built.
- Keep the index, the "Current thresholds" table and "Not built yet" list in step with
  the code. A PR that changes a threshold in `backend/config.py` updates the table.
- If a PR builds nothing user-visible (pure docs, CI), say "no dev-notes change" in the
  PR description.

## Doc maintenance

- Update [`docs/handoff.md`](docs/handoff.md) at the **end of every session** (add a
  dated session-log entry; refresh current phase / next-up / open risks).
- Update `architecture.md` / `logic.md` **only when the design itself changes**, not
  routinely. Keep roles separate — do not duplicate detail across docs.
- Review checkpoints (see Collaboration model above) are a per-session
  concern — track them in the handoff session log, not here.
