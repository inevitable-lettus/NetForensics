from __future__ import annotations

import pytest

from backend.parse.tls_client_hello import parse_client_hello
from backend.printable import printable
from tests.fixtures.packets import client_hello


@pytest.mark.parametrize(("raw", "shown"), [
    ("www.example.com", "www.example.com"),
    ("пример.рф", "пример.рф"),
    ("a\x1b[2Jb\n", "a\\x1b[2Jb\\x0a"),
    (b"a\xffb".decode("utf-8", "surrogateescape"), "a\\xffb"),
    ("evil\u202egpj.pcap", "evil\\u202egpj.pcap"),  # reverses the text that follows it
])
def test_unsafe_characters_are_shown_as_escapes(raw: str, shown: str):
    assert printable(raw) == shown


def test_a_tls_server_name_cannot_carry_terminal_codes():
    assert parse_client_hello(client_hello(server_name="a\x1b[2J.com")).server_name == "a\\x1b[2J.com"
