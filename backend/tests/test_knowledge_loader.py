"""Chargeurs de la base de connaissances : ATT&CK (STIX), Sigma (archive zip), CISA (texte)."""

import json
import zipfile
from pathlib import Path

import pytest

from src.knowledge.loader import (
    OutlineEntry,
    clean_attack_text,
    load_attack,
    load_sigma,
    split_on_outline,
)


def _ref(attack_id: str, kind: str = "techniques") -> list[dict]:
    path = attack_id.replace(".", "/")
    return [
        {
            "source_name": "mitre-attack",
            "external_id": attack_id,
            "url": f"https://attack.mitre.org/{kind}/{path}",
        }
    ]


def _bundle(tmp_path: Path) -> Path:
    objects = [
        {
            "type": "x-mitre-tactic",
            "id": "x-mitre-tactic--ca",
            "name": "Credential Access",
            "x_mitre_shortname": "credential-access",
            "description": "The adversary is trying to steal account names and passwords.",
            "external_references": _ref("TA0006", "tactics"),
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--parent",
            "name": "OS Credential Dumping",
            "description": "Adversaries may dump credentials.",
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}
            ],
            "external_references": _ref("T1003"),
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--lsass",
            "name": "LSASS Memory",
            "description": (
                "Adversaries may access LSASS memory.(Citation: Microsoft LSA) "
                "See [Lateral Movement](https://attack.mitre.org/tactics/TA0008)."
            ),
            "x_mitre_is_subtechnique": True,
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}
            ],
            "external_references": _ref("T1003.001"),
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--revoked",
            "name": "Old Technique",
            "description": "Revoked.",
            "revoked": True,
            "external_references": _ref("T9999"),
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--deprecated",
            "name": "Deprecated Technique",
            "description": "Deprecated.",
            "x_mitre_deprecated": True,
            "external_references": _ref("T9998"),
        },
        {
            "type": "x-mitre-detection-strategy",
            "id": "x-mitre-detection-strategy--1",
            "name": "Detection of LSASS access",
            "x_mitre_analytic_refs": ["x-mitre-analytic--win", "x-mitre-analytic--linux"],
        },
        {
            "type": "x-mitre-analytic",
            "id": "x-mitre-analytic--win",
            "name": "Analytic 1030",
            "description": "A process opens lsass.exe with full access.",
            "x_mitre_platforms": ["Windows"],
            "x_mitre_log_source_references": [
                {"name": "WinEventLog:Sysmon", "channel": "EventCode=10"}
            ],
        },
        {
            "type": "x-mitre-analytic",
            "id": "x-mitre-analytic--linux",
            "name": "Analytic 1031",
            "description": "A process reads /proc/pid/mem of sshd.",
            "x_mitre_platforms": ["Linux"],
        },
        {
            "type": "course-of-action",
            "id": "course-of-action--m1028",
            "name": "Operating System Configuration",
            "description": "Generic mitigation text.",
            "external_references": _ref("M1028", "mitigations"),
        },
        {
            "type": "relationship",
            "id": "relationship--detects",
            "relationship_type": "detects",
            "source_ref": "x-mitre-detection-strategy--1",
            "target_ref": "attack-pattern--lsass",
        },
        {
            "type": "relationship",
            "id": "relationship--mitigates",
            "relationship_type": "mitigates",
            "source_ref": "course-of-action--m1028",
            "target_ref": "attack-pattern--lsass",
            "description": "Consider disabling WDigest authentication.(Citation: WDigest)",
        },
        {
            "type": "tool",
            "id": "tool--mimikatz",
            "name": "Mimikatz",
            "description": "Mimikatz is a credential dumper.",
            "x_mitre_aliases": ["Mimikatz"],
            "external_references": _ref("S0002", "software"),
        },
        {
            "type": "malware",
            "id": "malware--cobalt",
            "name": "Cobalt Strike",
            "description": "Cobalt Strike is a commercial adversary simulation framework.",
            "x_mitre_aliases": ["Cobalt Strike"],
            "external_references": _ref("S0154", "software"),
        },
        {
            "type": "malware",
            "id": "malware--other",
            "name": "SomeRansomware",
            "description": "Encrypts files.",
            "external_references": _ref("S9999", "software"),
        },
    ]
    path = tmp_path / "enterprise-attack.json"
    path.write_text(json.dumps({"type": "bundle", "objects": objects}), encoding="utf-8")
    return path


def _by_id(tmp_path: Path, **kwargs: object) -> dict:
    return {doc.doc_id: doc for doc in load_attack(_bundle(tmp_path), **kwargs)}


def test_attack_technique_has_windows_analytics_and_mitigations(tmp_path):
    doc = _by_id(tmp_path)["T1003.001"]
    assert doc.source == "attack"
    assert doc.title == "T1003.001 — OS Credential Dumping: LSASS Memory"
    assert doc.tactics == ["credential-access"]
    assert doc.url == "https://attack.mitre.org/techniques/T1003/001"
    text = "\n".join(doc.sections)
    assert "A process opens lsass.exe with full access." in text
    assert "WinEventLog:Sysmon EventCode=10" in text
    assert "Mitigation M1028 — Operating System Configuration: Consider disabling WDigest" in text


def test_attack_text_is_cleaned_of_citations_and_links(tmp_path):
    description = _by_id(tmp_path)["T1003.001"].sections[0]
    assert "(Citation:" not in description
    assert "See Lateral Movement." in description
    assert clean_attack_text("A [B](https://x/y) C.(Citation: Z) <code>D</code>") == "A B C. D"


def test_non_windows_analytics_are_dropped(tmp_path):
    text = "\n".join(_by_id(tmp_path)["T1003.001"].sections)
    assert "/proc/pid/mem" not in text


def test_revoked_and_deprecated_are_excluded(tmp_path):
    documents = _by_id(tmp_path)
    assert "T9999" not in documents
    assert "T9998" not in documents
    assert "T1003" in documents


def test_tools_and_selected_malware_kept_other_malware_dropped(tmp_path):
    documents = _by_id(tmp_path, malware_ids=frozenset({"S0154"}))
    assert documents["S0002"].title == "S0002 — Mimikatz (tool)"
    assert documents["S0154"].title == "S0154 — Cobalt Strike (malware)"
    assert "S9999" not in documents
    assert "S0154" not in _by_id(tmp_path)  # sans liste : aucun malware


def test_mitigation_documents_are_built(tmp_path):
    mitigation = _by_id(tmp_path)["M1028"]
    assert mitigation.title == "M1028 — Operating System Configuration"
    assert mitigation.sections == [
        "Generic mitigation text.",
        "Mitigates: T1003.001 — OS Credential Dumping: LSASS Memory",
    ]
    assert mitigation.url == "https://attack.mitre.org/mitigations/M1028"


def test_tactic_documents_are_built(tmp_path):
    tactic = _by_id(tmp_path)["TA0006"]
    assert tactic.title == "TA0006 — Credential Access"
    assert tactic.tactics == ["credential-access"]


_SIGMA_RULE = """\
title: Lsass Memory Dump via Comsvcs DLL
id: a49fa4d5-11db-418c-8473-1e014a8dd462
status: test
description: Detects the MiniDump export function from comsvcs.dll.
references:
    - https://example.org
author: Someone
tags:
    - attack.credential-access
    - attack.t1003.001
logsource:
    category: process_access
    product: windows
detection:
    selection:
        TargetImage|endswith: '\\\\lsass.exe'
        CallTrace|contains: 'comsvcs.dll'
    condition: selection
falsepositives:
    - Unknown
level: high
"""


def _sigma_zip(tmp_path: Path) -> Path:
    path = tmp_path / "sigma.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("rules/windows/process_access/proc_access_lsass.yml", _SIGMA_RULE)
        archive.writestr(
            "rules/windows/process_creation/deprecated.yml",
            _SIGMA_RULE.replace("status: test", "status: deprecated").replace(
                "a49fa4d5", "00000000"
            ),
        )
        archive.writestr("rules/linux/other.yml", _SIGMA_RULE.replace("a49fa4d5", "11111111"))
    return path


def test_sigma_document_has_no_attack_tag_leak_into_title(tmp_path):
    documents = load_sigma(_sigma_zip(tmp_path), release="r2026-07-01")
    assert [doc.doc_id for doc in documents] == ["a49fa4d5-11db-418c-8473-1e014a8dd462"]
    doc = documents[0]
    assert doc.source == "sigma"
    assert doc.title == "Lsass Memory Dump via Comsvcs DLL"
    assert doc.tactics == ["credential-access"]
    assert doc.techniques == ["T1003.001"]  # tags attack.tNNNN, pour le Recall@5 (D51)
    assert doc.url == (
        "https://github.com/SigmaHQ/sigma/blob/r2026-07-01/"
        "rules/windows/process_access/proc_access_lsass.yml"
    )
    text = "\n".join(doc.sections)
    for expected in ("comsvcs.dll", "attack.t1003.001", "process_access", "Unknown", "high"):
        assert expected in text


def test_cisa_sections_split_on_outline_headings():
    pages = [
        "TLP:CLEAR\nCONTENTS\nPreparation....3",
        "TLP:CLEAR\nPreparation Phase\nPrepare the team.\nKeep it\nready.\n"
        "Instrumentation \nDeploy sensors.\n• Collect logs;\n• Keep them.\n"
        "TLP:CLEAR\nCISA | Cybersecurity and Infrastructure Security Agency 2",
        "Containment\nIsolate hosts.",
    ]
    outline = [
        OutlineEntry(title="Incident Response Playbook", page=1, depth=0),
        OutlineEntry(title="Preparation Phase", page=1, depth=1),
        OutlineEntry(title="Instrumentation", page=1, depth=2),
        OutlineEntry(title="Containment", page=2, depth=1),
    ]
    outline.append(OutlineEntry(title="Appendix A: Key Terms", page=2, depth=0))
    pages[2] += "\nAPPENDIX A: KEY TERMS\nTerm: definition."
    documents = split_on_outline(pages, outline, url="https://cisa.example/pb.pdf")
    assert [doc.doc_id for doc in documents] == [
        "cisa-ir-preparation-phase",
        "cisa-ir-containment",
        "cisa-appendix-a-key-terms",
    ]
    by_title = {doc.title: doc for doc in documents}
    preparation = by_title["Incident Response Playbook — Preparation Phase"]
    assert preparation.doc_id == "cisa-ir-preparation-phase"
    assert preparation.source == "playbook"
    assert preparation.sections[0] == "Prepare the team. Keep it ready."
    assert preparation.sections[1] == (
        "Instrumentation\nDeploy sensors.\n• Collect logs;\n• Keep them."
    )
    assert by_title["Incident Response Playbook — Containment"].sections == ["Isolate hosts."]
    assert all("TLP:CLEAR" not in s and "CISA |" not in s for d in documents for s in d.sections)


@pytest.mark.parametrize(
    ("title", "in_text"),
    [
        ("Detection& Analysis Activities", "Detection & Analysis Activities"),
        ("1. Declare Incident ", "1. Declare Incident"),
        ("Appendix A: Key Terms", "APPENDIX A: KEY TERMS"),
    ],
)
def test_cisa_heading_match_tolerates_spacing_and_case(title, in_text):
    pages = ["Intro text.\n" + in_text + "\nBody."]
    outline = [OutlineEntry(title=title, page=0, depth=0)]
    documents = split_on_outline(pages, outline, url="u")
    assert documents[0].sections == ["Body."]
