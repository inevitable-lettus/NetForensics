"""The shared evidence-sentence template (dev-notes question F, step 2). The detector
sentences are asserted word for word: they are what a reviewer reads."""

from __future__ import annotations

import pytest

from backend.config import CONFIG
from backend.detectors.c2_beacon import C2BeaconDetector
from backend.detectors.dns_exfil import DnsExfilDetector
from backend.detectors.evidence import Cutoff, Measurement, evidence_sentence, plain_number
from backend.detectors.port_scan import PortScanDetector
from tests.fixtures.pcap_builder import dns_flow
from tests.test_c2_beacon import _flow as beacon_flow
from tests.test_port_scan import _flow as scan_flow


def test_template_order_is_subject_measurements_meaning():
    sentence = evidence_sentence(
        "Thing X",
        [Measurement("speed", 12.345, 10, Cutoff.AT_LEAST, True, "m/s", 1, "limit sign 10"),
         Measurement("wobble", 0.5, 0.1, Cutoff.AT_MOST, False)],
        "it is going too fast.",
    )
    assert sentence == ("Thing X: speed 12.3 m/s (cutoff: at least 10 m/s, met; limit sign 10); "
                        "wobble 0 (cutoff: at most 0.1, not met). Meaning: it is going too fast.")


@pytest.mark.parametrize(("value", "cutoff", "decimals", "shown"), [
    (49.587, 50, 0, "49.6"),            # 50 queries over 60.5 s: must not print "50"
    (49.5, 50, 0, "49.5"),
    (50.0, 50, 0, "50"),                # exactly at the cutoff stays as is
    (0.1 + 0.2, 0.3, 3, "0.30000000000000004"),  # unequal past 6 decimals: full value
    (12.345, 10, 1, "12.3"),            # far from the cutoff: normal rounding
])
def test_printed_value_never_equals_an_unequal_cutoff(value, cutoff, decimals, shown):
    text = Measurement("x", value, cutoff, Cutoff.AT_LEAST, value >= cutoff,
                       decimals=decimals).render()
    assert text.startswith(f"x {shown} (cutoff: at least ")


def test_verdict_is_the_detectors_decision():
    assert "not met" in Measurement("x", 10, 10, Cutoff.AT_LEAST, False).render()
    assert ", met" in Measurement("x", 0, 10, Cutoff.AT_LEAST, True).render()


def test_cutoffs_print_as_typed_never_in_exponent_form():
    assert plain_number(2_000_000) == "2000000"
    assert plain_number(0.1) == "0.1"
    assert plain_number(4.2) == "4.2"


def test_evidence_needs_a_measurement():
    with pytest.raises(ValueError):
        evidence_sentence("x", [], "y")


def test_dns_sentence():
    # Twelve different names: rotations of one 38-character random-looking string.
    base = "a8f3k2j9d0s7f6g5h4j3k2l1m0n9b8v7c6x5z4"
    names = [base[i:] + base[:i] for i in range(12)]
    (finding,) = DnsExfilDetector(CONFIG).run(
        [dns_flow("evil.example.com", names, query_count=300)])
    assert finding.evidence == (
        "Host 10.0.0.5, DNS parent domain 'evil.example.com', longest subdomain "
        "'a8f3k2j9d0s7f6g5h4j3k2l1m0n9b8v7c6x5z4', busiest 60 s window: different "
        "coded-looking names 12 (cutoff: at least 10, met; at least 30 chars long and 3.5 "
        "bits/char random; ordinary names about 2.8); different names of any kind 12 (cutoff: "
        "at least 30, not met; 300 queries in the whole capture); longest subdomain length 38 "
        "chars (cutoff: at least 30 chars, met; randomness 4.62 bits/char). Meaning: the "
        "host kept asking for new, long names under one domain, as when data is smuggled out "
        "encoded in DNS queries; ordinary use repeats a few short names."
    )


def test_beacon_sentence():
    gaps = [60, 61, 58, 62, 60, 60, 61, 57, 62, 60]
    offsets = [sum((gaps * 2)[:i]) for i in range(20)]
    (finding,) = C2BeaconDetector(CONFIG).run(
        [beacon_flow("10.0.0.5", "203.0.113.9", off) for off in offsets])
    assert finding.evidence == (
        "Host 10.0.0.5 to 203.0.113.9: connections 20 (cutoff: at least 20, met); coefficient "
        "of variation of the gaps 0.027 (cutoff: at most 0.15, met; mean gap 60.1 s, spread "
        "±1.6 s); connections of the same size 100.0 % (cutoff: at least 90 %, met; raises "
        "the severity to HIGH when met). Meaning: the connections go out at machine-regular "
        "intervals, as an automated check-in (C2 beacon) does; people browsing are irregular. "
        "Legitimate software that polls a server looks the same, so check who owns the "
        "destination."
    )


def test_port_scan_sentence_shows_which_axis_fired():
    flows = [scan_flow("10.0.0.5", "203.0.113.9", 1000 + i, i * 0.05) for i in range(105)]
    (finding,) = PortScanDetector(CONFIG).run(flows)
    assert finding.evidence == (
        "Source 10.0.0.5, connections refused, ignored or left unused, busiest 60 s window: different ports "
        "tried on one host 105 (cutoff: at least 20, met; host 203.0.113.9); different hosts "
        "tried on one port 1 (cutoff: at least 20, not met; port 1000); different "
        "host-and-port targets in total 105 (cutoff: at least 50, met). Meaning: one source "
        "knocked on many ports or machines in a short time without holding a conversation, as "
        "a port scan (probing for open services) does; ordinary browsing also reaches many "
        "machines, but they accept and reply."
    )
