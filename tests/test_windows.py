from __future__ import annotations

from datetime import datetime, timedelta

from backend.detectors.windows import peak_distinct

_START = datetime(2026, 1, 1)


def _events(*pairs: tuple[float, str]) -> list[tuple[datetime, str]]:
    return [(_START + timedelta(seconds=offset), key) for offset, key in pairs]


def test_hand_worked_example():
    # Five different keys 3 s apart, window 10 s. The window holds t=0..9 (4 keys);
    # at t=12 the t=0 event is 12 s old and leaves, so the peak stays 4, not 5.
    events = _events(*((i * 3, str(i)) for i in range(5)))
    assert peak_distinct(events, window_secs=10) == 4


def test_an_event_exactly_window_secs_old_is_still_inside():
    assert peak_distinct(_events((0, "a"), (10, "b")), window_secs=10) == 2
    assert peak_distinct(_events((0, "a"), (10.1, "b")), window_secs=10) == 1


def test_repeats_count_once():
    assert peak_distinct(_events((0, "a"), (1, "a"), (2, "b"), (3, "a")), window_secs=10) == 2


def test_eviction_keeps_a_key_that_still_has_a_newer_event():
    # At t=11 the first "a" leaves but the second (t=5) stays, beside "b" and "c".
    assert peak_distinct(_events((0, "a"), (5, "a"), (9, "b"), (11, "c")), window_secs=10) == 3


def test_unsorted_input_and_empty_input():
    assert peak_distinct(_events((20, "c"), (0, "a"), (1, "b")), window_secs=10) == 2
    assert peak_distinct([], window_secs=10) == 0
