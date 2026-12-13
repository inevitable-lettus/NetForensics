from __future__ import annotations

import hashlib

import pytest

from backend.parse.tls_client_hello import (
    ClientHello,
    is_grease,
    ja3_hash,
    ja3_string,
    parse_client_hello,
)
from tests.fixtures.packets import client_hello

WORKED_STRING = "771,4865-4866-49195,0-23-65281-10-11,29-23-24,0"
WORKED_HASH = "d513a2c384da97e772fef72dfe6d8276"


def test_worked_example_from_dev_notes_matches_md5_of_the_string():
    assert hashlib.md5(WORKED_STRING.encode()).hexdigest() == WORKED_HASH
    hello = parse_client_hello(client_hello())
    assert hello is not None
    assert ja3_string(hello) == WORKED_STRING
    assert ja3_hash(ja3_string(hello)) == WORKED_HASH


def test_server_name_is_read():
    assert parse_client_hello(client_hello(server_name="c2.example")).server_name == "c2.example"


@pytest.mark.parametrize("value", [0x0A0A, 0x1A1A, 0x6A6A, 0xFAFA])
def test_grease_values_are_recognised(value: int):
    assert is_grease(value)


@pytest.mark.parametrize("value", [0x0A0B, 0x1A2A, 4865, 0, 29])
def test_real_values_are_not_grease(value: int):
    assert not is_grease(value)


def test_grease_only_differences_give_the_same_fingerprint():
    a = parse_client_hello(client_hello(ciphers=(0x0A0A, 4865), extensions=(0x1A1A, 0, 10)))
    b = parse_client_hello(client_hello(ciphers=(0xBABA, 4865), extensions=(0xCACA, 0, 10)))
    assert ja3_string(a) == ja3_string(b)


def test_order_matters():
    a = ja3_string(parse_client_hello(client_hello(ciphers=(4865, 4866))))
    b = ja3_string(parse_client_hello(client_hello(ciphers=(4866, 4865))))
    assert a != b


def test_hello_without_curves_or_points_has_empty_fields():
    hello = parse_client_hello(client_hello(extensions=(0, 23)))
    assert ja3_string(hello) == "771,4865-4866-49195,0-23,,"


@pytest.mark.parametrize("payload", [
    b"",
    b"GET / HTTP/1.1\r\n",
    b"\x17\x03\x03\x00\x05hello",           # application data, not handshake
    client_hello()[:40],                     # split over segments: truncated
])
def test_non_hello_or_truncated_payloads_return_none(payload: bytes):
    assert parse_client_hello(payload) is None


def test_server_hello_is_not_a_client_hello():
    data = bytearray(client_hello())
    data[5] = 2  # handshake type ServerHello
    assert parse_client_hello(bytes(data)) is None


def test_random_garbage_never_raises():
    import random
    rng = random.Random(7)
    for _ in range(500):
        blob = b"\x16\x03\x01" + bytes(rng.randrange(256) for _ in range(rng.randrange(80)))
        result = parse_client_hello(blob)
        assert result is None or isinstance(result, ClientHello)
