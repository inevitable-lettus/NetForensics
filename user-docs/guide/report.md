# report

Write a stored case's forensic PDF.

```bash
python -m backend.cli [--store DIR] report <case-id> [-o FILE]
```

Without `-o` the file is `case-<case-id>.pdf` in the current directory. The web page's
report link (`GET /api/cases/<id>/report.pdf`) builds the same document.

## What the report holds

| Section | Contents |
|---|---|
| Evidence seal | File name, size, BLAKE3 and SHA-256, time received, RFC 3161 status. `PENDING` says plainly that no trusted timestamp exists yet. |
| Integrity verification | The verdict (INTACT, ALTERED or INCOMPLETE) and every check with its evidence sentence, as `verify` prints them. |
| Findings | Each finding with its evidence line, the reason and the measured values. |
| Chain of custody | Every entry in order: index, UTC time, event, detail, short entry and previous hashes. The chain head is printed in full, with the latest anchor. |

## It records nothing

The report runs verification **read-only**. Unlike `verify`, it does not append a custody
entry or re-anchor the chain, so generating the report twice gives the same verdict and
never changes the case. Run `verify` first when you want the check on the record.

The report calls the evidence tamper-evident, designed toward admissibility. It never
claims the evidence is admissible.
