"""Catalogue ATT&CK lu depuis un bundle STIX (mini-bundle littéral)."""

import json

import pytest

from src.knowledge.attack import AttackCatalog


def _technique(stix_id, tid, name, tactic, **extra):
    return {
        "type": "attack-pattern",
        "id": stix_id,
        "name": name,
        "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": tactic}],
        **extra,
    }


BUNDLE = {
    "type": "bundle",
    "objects": [
        _technique("ap--1", "T1059", "Command and Scripting Interpreter", "execution"),
        _technique("ap--2", "T1059.001", "PowerShell", "execution", x_mitre_is_subtechnique=True),
        _technique("ap--3", "T1086", "PowerShell", "execution", revoked=True),
        _technique("ap--4", "T9999", "Old technique", "execution", x_mitre_deprecated=True),
        _technique("ap--5", "T1003.006", "DCSync", "credential-access"),
        {
            "type": "relationship",
            "relationship_type": "revoked-by",
            "source_ref": "ap--3",
            "target_ref": "ap--2",
        },
        {
            "type": "x-mitre-tactic",
            "x_mitre_shortname": "execution",
            "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002"}],
        },
        {
            "type": "x-mitre-tactic",
            "x_mitre_shortname": "credential-access",
            "external_references": [{"source_name": "mitre-attack", "external_id": "TA0006"}],
        },
    ],
}


@pytest.fixture
def catalog(tmp_path):
    path = tmp_path / "enterprise-attack.json"
    path.write_text(json.dumps(BUNDLE), encoding="utf-8")
    return AttackCatalog.from_stix(path)


def test_active_technique_exists(catalog):
    assert catalog.exists("T1059.001")
    assert not catalog.exists("T1086")  # révoquée
    assert not catalog.exists("T0000")  # inconnue


def test_revoked_technique_is_remapped(catalog):
    assert catalog.remap("T1086") == "T1059.001"
    assert catalog.remap("T1059") == "T1059"


def test_deprecated_without_replacement_remaps_to_none(catalog):
    assert catalog.remap("T9999") is None
    assert catalog.remap("T0000") is None


def test_subtechnique_tactics_and_name(catalog):
    assert catalog.tactics("T1003.006") == ["credential-access"]
    assert catalog.name("T1059.001") == "PowerShell"


def test_tactic_shortname_to_id(catalog):
    assert catalog.tactic_id("credential-access") == "TA0006"
