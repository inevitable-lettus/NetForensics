"""Sliding-window counting shared by the detectors that ask "how many different things
in the busiest N seconds?" (port scan: ports and hosts; DNS exfil: names)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Hashable, Iterable
from datetime import datetime


def peak_distinct(events: Iterable[tuple[datetime, Hashable]], window_secs: int) -> int:
    """Most distinct keys seen in any `window_secs`-wide window. Two pointers: each event
    enters and leaves the window at most once, so the scan is linear after sorting."""
    ordered = sorted(events, key=lambda event: event[0])
    inside: Counter[Hashable] = Counter()
    peak = left = 0
    for timestamp, key in ordered:
        inside[key] += 1
        while (timestamp - ordered[left][0]).total_seconds() > window_secs:
            expired = ordered[left][1]
            inside[expired] -= 1
            if inside[expired] == 0:
                del inside[expired]
            left += 1
        peak = max(peak, len(inside))
    return peak
