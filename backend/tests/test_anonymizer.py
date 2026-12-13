"""Pseudonymisation déterministe et réversible des hôtes, comptes et IP."""

import re

from src.ingestion.anonymizer import Pseudonymizer

EVENTS = [
    {
        "host.name": "WORKSTATION5.theshire.local",
        "user.name": "pgustavo",
        "source.ip": "172.18.39.5",
    },
    {
        "host.name": "MORDORDC.theshire.local",
        "user.name": "SYSTEM",
        "destination.ip": "172.18.39.8",
    },
]


def make() -> Pseudonymizer:
    pseudonymizer = Pseudonymizer(b"sel-de-test")
    pseudonymizer.learn(EVENTS)
    return pseudonymizer


def test_pseudonyms_are_deterministic_and_typed():
    a, b = make(), make()
    assert a.pseudonym("HOST", "WS1") == b.pseudonym("HOST", "ws1")
    assert re.fullmatch(r"HOST_[0-9a-f]{8}", a.pseudonym("HOST", "WS1"))
    assert a.pseudonym("USER", "WS1") != a.pseudonym("HOST", "WS1")


def test_values_inside_command_lines_and_paths_are_replaced():
    p = make()
    text = r"net use \\MORDORDC\c$ /user:pgustavo & type C:\Users\pgustavo\a.txt"
    out = p.anonymize(text)
    assert "pgustavo" not in out and "MORDORDC" not in out
    assert p.pseudonym("USER", "pgustavo") in out
    assert p.pseudonym("HOST", "MORDORDC") in out


def test_well_known_accounts_are_kept():
    assert make().anonymize("runas SYSTEM") == "runas SYSTEM"


def test_no_partial_word_replacement():
    p = make()
    assert p.anonymize("pgustavo2 et xpgustavo") == "pgustavo2 et xpgustavo"


def test_unknown_ipv4_is_replaced():
    p = make()
    out = p.anonymize("connexion vers 8.8.8.8 et 172.18.39.5")
    assert "8.8.8.8" not in out and "172.18.39.5" not in out
    assert out.count("IP_") == 2


def test_roundtrip_deanonymize():
    p = make()
    text = r"WORKSTATION5.theshire.local → 10.1.2.3 par pgustavo"
    assert p.deanonymize(p.anonymize(text)) == text


def test_different_salt_gives_different_pseudonyms():
    assert Pseudonymizer(b"a").pseudonym("HOST", "WS1") != Pseudonymizer(b"b").pseudonym(
        "HOST", "WS1"
    )
