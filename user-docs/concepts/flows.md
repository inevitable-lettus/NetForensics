# Flows

Detectors never read packets. They read **flows**, built once, in one pass over the capture.

A flow is one connection, identified by its 5-tuple: source address, destination address,
source port, destination port and protocol. Both directions of a conversation fold into one
flow, oriented so the *source* is whoever opened the connection. That matters: if replies from a
scanned server became flows of their own, the victim would look like a scanner.

| Field | Meaning |
|---|---|
| `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol` | The 5-tuple (`tcp` or `udp`). |
| `start_time`, `end_time` | First and last packet seen, UTC. |
| features | Per-flow numbers detectors use, such as packet and byte counts, and whether the contacted side **answered** (TCP SYN-ACK or data, or the connection was already open when the capture started). DNS flows also carry their queried names. |

## What the parser handles

- `.pcap` and `.pcapng` files; Ethernet (including VLAN tags), Linux cooked capture and
  raw IP framing; IPv4 and IPv6; TCP and UDP.
- The file is read once: connection flows and DNS flows are built from the same pass.
- TCP starts a new flow when a fresh SYN reappears on the same 5-tuple. A SYN that is only
  sent again, because nobody answered, stays in the same flow.
- If the start of a connection was not captured, the side with the lower port is taken as the
  server.
- A capture that is cut off or damaged is analysed up to that point. The output, the report
  and the custody chain then carry a note saying how much of the file was read.
- DNS queries are parsed separately and grouped by parent domain, so the DNS detector can
  look at subdomains.

## What it ignores

- Any other link or network protocol (ICMP, Wi-Fi radio headers, tunnels).
- TCP reassembly: it never rebuilds a byte stream, so it cannot see inside a split message.
- A UDP conversation that reuses one 5-tuple stays one flow however long it lasts.

These are scope decisions, listed in [Limits](../reference/limits.md).
