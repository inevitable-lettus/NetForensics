# Known limitations

Where the rules are weak, what they can mistake, and what the evidence layer cannot do. Stating
them is part of the design.

## Detection

| Limitation | Detail |
|---|---|
| **Slow DNS tunnels are missed.** | Fewer than 10 coded names and fewer than 30 names of any kind in every minute raises nothing. Names under 30 characters never count as coded. |
| **Jittered beacons are missed.** | Random delay beyond about ±25% of the interval pushes the coefficient of variation above 0.15 ([worked example](../design/worked-math.md#jitter-large-enough-to-evade)). |
| **Legitimate polling looks like a beacon.** | Software that calls a server on a timer fires `c2_beacon`. Check who owns the destination. |
| **Public-address hosts.** | Inbound connections are ignored only when they go from a public to a private address. A host with its own public address still gets them judged. |
| **One-direction captures mislead the port scan.** | If replies were not captured, every connection looks refused or ignored. |
| **Accepted sweeps are missed.** | A sweep where nearly every target accepts is not counted. |
| **Content networks can look like tunnels.** | Many long random-looking names exist legitimately. Four parent domains are allowlisted. |
| **Cutoffs are tuned on limited data.** | See `docs/evaluation.md` and [Configuration](../reference/configuration.md). |
| **Reverse IPv6 lookups can look like a tunnel.** | 30 or more different `ip6.arpa` names in a minute fire `dns_exfil` MEDIUM. |
| **Encrypted traffic is opaque.** | Only metadata is analysed. Payloads are never read. |
| **JA3 is a lead, not proof.** | The SSLBL list is from 2021 and programs can share a fingerprint. Browsers shuffle their extensions, so their JA3 varies; only exact list matches are reported. |

## Parsing

- pcap or pcapng; Ethernet, Linux cooked or raw IP; IPv4 or IPv6; TCP and UDP only.
- A cut-off or damaged capture is analysed up to the damage, never past it. The case says how
  much of the file was read; findings from the rest are missing.
- When a capture starts in the middle of a connection, who opened it is inferred from the ports.
- A connection already open when the capture starts is left out of the port-scan count once the
  contacted side acknowledges it. If only the other side's packets were captured, it still looks
  unanswered.
- pcapng packets stored without a timestamp are not read. The case says how many there were.
- No TCP reassembly: a message split across packets is not rebuilt.
- A UDP conversation reusing one 5-tuple is one flow however long it lasts.

## Evidence layer

| Limitation | Detail |
|---|---|
| **One timestamp authority, pinned.** | A renewed authority certificate invalidates older tokens until the pin is updated. Revocation is not checked. |
| **Entries after the latest anchor.** | They are protected by the chain's links only. `verify` says how many. |
| **Database write access.** | Someone who can edit the database file can drop its triggers, and can cut entries together with the anchor rows. Only a copy of the anchor kept elsewhere shows that. |
| **ALTERED is not recorded.** | `verify` leaves an ALTERED case untouched, so the fact that it was run is not in the chain. |
| **Exit code 1 is shared.** | Both ALTERED and errors. Read standard error. |
| **Slow authority.** | A seal can wait up to 5 seconds before falling back to `PENDING`. |
| **Not a legal opinion.** | See the [FAQ](faq.md#is-the-output-court-admissible). |
