"""Moteur Sigma : règles compilées avec pySigma, exécutées sur un SQLite en mémoire."""

import pytest

from src.detection.sigma_compiler import compile_rules
from src.detection.sigma_engine import CompiledRuleset, run_rules

WHOAMI = """
title: Whoami With User Flag
id: 11111111-1111-1111-1111-111111111111
status: test
logsource: {category: process_creation, product: windows}
detection:
  sel:
    Image|endswith: '\\\\whoami.exe'
    CommandLine|contains: '/user'
  condition: sel
level: medium
tags: [attack.discovery, attack.t1033]
"""

RUN_KEY = """
title: Run Key Write
id: 22222222-2222-2222-2222-222222222222
status: test
logsource: {category: registry_set, product: windows}
detection:
  sel:
    TargetObject|contains: '\\\\CurrentVersion\\\\Run\\\\'
  condition: sel
level: high
"""


@pytest.fixture(scope="module")
def ruleset() -> CompiledRuleset:
    return compile_rules([("whoami.yml", WHOAMI), ("runkey.yml", RUN_KEY)], release="test")


def test_rules_compile_with_both_pipelines(ruleset):
    whoami = next(r for r in ruleset.rules if r.rule_id.startswith("1111"))
    assert len(whoami.queries) >= 2  # Sysmon 1 et Security 4688
    assert whoami.level == "medium"
    assert "attack.t1033" in whoami.tags


def test_rule_matches_sysmon_process_creation(ruleset):
    records = [
        {
            "EventID": "1",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Image": "C:\\WINDOWS\\System32\\WHOAMI.EXE",
            "CommandLine": "whoami /user",
        },
        {
            "EventID": "1",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Image": "C:\\Windows\\notepad.exe",
            "CommandLine": "notepad /user",
        },
    ]
    [detection] = run_rules(ruleset, records)
    assert detection.rule_id.startswith("1111")
    assert detection.rows == [0]


def test_rule_matches_security_4688_via_audit_pipeline(ruleset):
    records = [
        {
            "EventID": "4688",
            "Channel": "Security",
            "NewProcessName": "C:\\Windows\\System32\\whoami.exe",
            "CommandLine": "whoami /user",
        }
    ]
    assert [d.rows for d in run_rules(ruleset, records)] == [[0]]


def test_rule_matches_lowercase_channel_and_string_event_id(ruleset):
    records = [
        {
            "EventID": "4688",
            "Channel": "security",
            "NewProcessName": "C:\\Windows\\System32\\whoami.exe",
            "CommandLine": "whoami /user",
        }
    ]
    assert len(run_rules(ruleset, records)) == 1


def test_rule_on_missing_column_is_a_non_match(ruleset):
    # Aucun événement de registre : la colonne TargetObject n'existe pas dans la table.
    records = [
        {"EventID": "1", "Channel": "Microsoft-Windows-Sysmon/Operational", "Image": "C:\\x.exe"}
    ]
    assert run_rules(ruleset, records) == []


def test_keys_differing_only_by_case_are_merged(ruleset):
    records = [
        {
            "EventID": "13",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "TargetObject": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x",
        },
        {
            "EventID": "13",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "targetobject": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\y",
        },
    ]
    [detection] = run_rules(ruleset, records)
    assert detection.rows == [0, 1]
    assert detection.level == "high"


def test_ruleset_roundtrip_json(ruleset, tmp_path):
    path = tmp_path / "ruleset.json"
    ruleset.save(path)
    assert CompiledRuleset.load(path) == ruleset


ENCODED = """
title: Encoded PowerShell
id: 33333333-3333-3333-3333-333333333333
status: test
logsource: {category: process_creation, product: windows}
detection:
  sel:
    CommandLine|re: '-[Ee][Nn][Cc] [A-Za-z0-9+/=]{8,}'
  condition: sel
level: high
"""


def test_regex_rules_are_executed():
    ruleset = compile_rules([("enc.yml", ENCODED)], release="test")
    records = [
        {
            "EventID": "1",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "CommandLine": "powershell -enc SQBFAFgAIAAo",
        }
    ]
    assert [d.rows for d in run_rules(ruleset, records)] == [[0]]
