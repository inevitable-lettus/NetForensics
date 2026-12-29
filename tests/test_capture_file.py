"""Reading capture files that are cut off, damaged or unusual."""

from __future__ import annotations

import struct
from pathlib import Path

import dpkt
import pytest

from backend.ingest.pcap_validation import InvalidCaptureError, validate_pcap_file
from backend.parse.capture_parser import ParsedCapture, parse_capture
from tests.fixtures.packets import syn_frame, write_timed_pcap, write_timed_pcapng

BASE = 1_700_000_000
FRAMES = [syn_frame("10.0.0.5", "10.0.0.9", 40000 + i, 443) for i in range(5)]
PACKETS = [(float(BASE + i), frame) for i, frame in enumerate(FRAMES)]


def _parse(tmp_path: Path, content: bytes) -> ParsedCapture:
    path = tmp_path / "capture"
    path.write_bytes(content)
    validate_pcap_file(path)
    return parse_capture(str(path))


def _pcap(tmp_path: Path) -> bytes:
    return write_timed_pcap(tmp_path / "whole.pcap", PACKETS).read_bytes()


def _pcapng(tmp_path: Path) -> bytes:
    return write_timed_pcapng(tmp_path / "whole.pcapng", PACKETS).read_bytes()


def _block(block_type: int, body: bytes) -> bytes:
    length = struct.pack("<I", 12 + len(body))
    return struct.pack("<I", block_type) + length + body + length


SECTION = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))


def _interface(link_type: int, options: bytes = b"") -> bytes:
    return _block(1, struct.pack("<HHI", link_type, 0, 65535) + options)


def _packet(interface: int, ticks: int, data: bytes) -> bytes:
    fields = struct.pack("<IIIII", interface, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data))
    return _block(6, fields + data + b"\x00" * (-len(data) % 4))


@pytest.mark.parametrize("build", [_pcap, _pcapng])
def test_a_whole_capture_has_no_note(tmp_path: Path, build):
    parsed = _parse(tmp_path, build(tmp_path))
    assert len(parsed.flows) == 5 and parsed.capture_note is None


@pytest.mark.parametrize("build", [_pcap, _pcapng])
@pytest.mark.parametrize("missing", [1, 20, 54, 60, 69])
def test_a_capture_cut_mid_packet_is_analysed_up_to_the_cut_and_says_so(
    tmp_path: Path, build, missing: int
):
    parsed = _parse(tmp_path, build(tmp_path)[:-missing])
    assert len(parsed.flows) == 4
    assert "incomplete or damaged: after 4 complete packets" in parsed.capture_note


def test_stray_bytes_after_the_last_packet_are_reported(tmp_path: Path):
    """The repro of issue #50."""
    parsed = _parse(tmp_path, _pcap(tmp_path) + b"\x00" * 5)
    assert len(parsed.flows) == 5
    assert "5 of 16 bytes present" in parsed.capture_note
    assert "374 of the file's 379 bytes (98.6%)" in parsed.capture_note


def test_an_impossible_packet_length_stops_the_read(tmp_path: Path):
    broken = struct.pack("<IIII", BASE, 0, 0x7FFFFFFF, 60)
    parsed = _parse(tmp_path, _pcap(tmp_path) + broken + b"\x00" * 100)
    assert len(parsed.flows) == 5 and "impossible length" in parsed.capture_note


@pytest.mark.parametrize("damage", [
    struct.pack("<II", 6, 0),                        # a block of length zero
    _packet(7, BASE * 10**6, FRAMES[0]),             # an interface nobody described
    _packet(0, 2**64 - 1, FRAMES[0]),                # a timestamp in the year 586,524
    _block(6, b"\x00" * 8),                          # a packet block without its fields
    _block(1, b"\x01"),                              # an interface without its fields
])
def test_damaged_pcapng_blocks_are_reported_not_raised(tmp_path: Path, damage: bytes):
    parsed = _parse(tmp_path, _pcapng(tmp_path) + damage)
    assert len(parsed.flows) == 5 and "after 5 complete packets" in parsed.capture_note


def test_nanosecond_pcap_is_read(tmp_path: Path):
    header = struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
    record = struct.pack("<IIII", BASE, 500_000_000, len(FRAMES[0]), len(FRAMES[0]))
    (flow,) = _parse(tmp_path, header + record + FRAMES[0]).flows
    assert flow.start_time.timestamp() == BASE + 0.5


def test_big_endian_pcap_is_read(tmp_path: Path):
    header = struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    record = struct.pack(">IIII", BASE, 0, len(FRAMES[0]), len(FRAMES[0]))
    (flow,) = _parse(tmp_path, header + record + FRAMES[0]).flows
    assert flow.start_time.timestamp() == BASE


def test_each_pcapng_interface_keeps_its_own_link_type_and_clock(tmp_path: Path):
    raw_ip = bytes(dpkt.ethernet.Ethernet(FRAMES[1]).data)
    nanoseconds = struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0)
    parsed = _parse(tmp_path, SECTION + _interface(1) + _interface(101, nanoseconds)
                    + _packet(0, BASE * 10**6, FRAMES[0]) + _packet(1, (BASE + 5) * 10**9, raw_ip))
    assert [flow.start_time.timestamp() for flow in parsed.flows] == [BASE, BASE + 5]
    assert parsed.capture_note is None


def test_packets_from_an_unreadable_interface_are_counted(tmp_path: Path):
    parsed = _parse(tmp_path, SECTION + _interface(1) + _interface(147)
                    + _packet(0, BASE * 10**6, FRAMES[0]) + _packet(1, BASE * 10**6, FRAMES[1]))
    assert len(parsed.flows) == 1
    assert "1 of 2 packets were not analysed" in parsed.capture_note


def test_a_pcapng_cut_inside_its_first_description_is_refused(tmp_path: Path):
    with pytest.raises(InvalidCaptureError):
        _parse(tmp_path, (SECTION + _interface(1))[:-6])


def test_a_tail_of_zeros_is_reported(tmp_path: Path):
    parsed = _parse(tmp_path, _pcap(tmp_path) + b"\x00" * 4096)
    assert len(parsed.flows) == 5
    assert "after 5 complete packets, the file continues with empty" in parsed.capture_note


def test_packets_stored_without_a_timestamp_are_counted(tmp_path: Path):
    simple = _block(3, struct.pack("<I", len(FRAMES[1])) + FRAMES[1] + b"\x00" * (-len(FRAMES[1]) % 4))
    parsed = _parse(tmp_path, SECTION + _interface(1) + _packet(0, BASE * 10**6, FRAMES[0]) + simple)
    assert len(parsed.flows) == 1
    assert "1 of 2 packets were not analysed" in parsed.capture_note
    assert "without a timestamp" in parsed.capture_note


def test_a_malformed_ipv6_header_does_not_stop_the_analysis(tmp_path: Path):
    """A fragment header chained to a routing header makes dpkt raise AttributeError."""
    ethernet = b"\x02" * 12 + bytes.fromhex("86dd")
    fragment_then_routing = bytes([43, 0, 0, 0, 0, 0, 0, 0]) + bytes([17, 0, 0, 0, 0, 0, 0, 0])
    ipv6 = struct.pack(">IHBB", 6 << 28, len(fragment_then_routing), 44, 64) + b"\x20" * 32
    packets = [(float(BASE), ethernet + ipv6 + fragment_then_routing), *PACKETS]
    content = write_timed_pcap(tmp_path / "odd.pcap", packets).read_bytes()
    assert len(_parse(tmp_path, content).flows) == 5
