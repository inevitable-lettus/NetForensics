from __future__ import annotations

from pathlib import Path

import pytest

from backend.ingest.pcap_validation import InvalidCaptureError, validate_pcap_file
from tests.fixtures.pcap_builder import write_minimal_pcap


def test_valid_pcap_passes(tmp_path: Path):
    validate_pcap_file(write_minimal_pcap(tmp_path / "ok.pcap", []))


def test_pcapng_is_accepted(tmp_path: Path):
    from tests.fixtures.packets import syn_frame, write_timed_pcapng
    validate_pcap_file(write_timed_pcapng(tmp_path / "ok.pcapng",
                                          [(1.0, syn_frame("10.0.0.1", "10.0.0.2", 1, 2))]))


def test_bad_pcapng_block_is_rejected(tmp_path: Path):
    path = tmp_path / "x.pcapng"
    path.write_bytes(bytes.fromhex("0a0d0d0a") + b"\x00" * 40)
    with pytest.raises(InvalidCaptureError, match="not a pcap or pcapng"):
        validate_pcap_file(path)


def test_unsupported_link_type_is_named(tmp_path: Path):
    from tests.fixtures.packets import write_timed_pcapng
    path = write_timed_pcapng(tmp_path / "x.pcapng", [(1.0, b"\x00" * 20)], linktype=105)
    with pytest.raises(InvalidCaptureError, match="Link type 105"):
        validate_pcap_file(path)


def test_garbage_rejected(tmp_path: Path):
    path = tmp_path / "x.pcap"
    path.write_bytes(b"not a capture at all, just text" * 2)
    with pytest.raises(InvalidCaptureError, match="not a pcap or pcapng"):
        validate_pcap_file(path)


def test_truncated_header_rejected(tmp_path: Path):
    path = tmp_path / "x.pcap"
    path.write_bytes(bytes.fromhex("d4c3b2a1") + b"\x00" * 4)
    with pytest.raises(InvalidCaptureError):
        validate_pcap_file(path)
