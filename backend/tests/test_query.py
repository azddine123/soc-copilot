"""Requête de recherche construite à partir des vues compactes des événements (§ 5.6)."""

import json

from src.core.tokens import count_tokens
from src.rag.query import build_query

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def line(**fields: str) -> str:
    return json.dumps(fields, ensure_ascii=False, separators=(",", ":"))


LINES = [
    line(
        ref="E001",
        channel=SYSMON,
        event_id="1",
        Image="C:\\Windows\\System32\\rundll32.exe",
        ParentImage="C:\\Windows\\System32\\cmd.exe",
        CommandLine="rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 lsass.dmp full",
        OriginalFileName="RUNDLL32.EXE",
    ),
    line(
        ref="E002",
        channel=SYSMON,
        event_id="3",
        Image="C:\\Windows\\System32\\rundll32.exe",
        DestinationIp="10.0.0.9",
        DestinationPort="445",
        DestinationHostname="dc01.lab.local",
    ),
    line(
        ref="E003",
        channel=SYSMON,
        event_id="13",
        Image="C:\\Windows\\System32\\reg.exe",
        TargetObject="HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\evil",
    ),
    line(ref="E004", channel="Security", event_id="4662", SubjectUserName="pgustavo"),
    line(
        ref="E005",
        channel=SYSMON,
        event_id="1",
        Image="C:\\Windows\\System32\\rundll32.exe",
        ParentImage="C:\\Windows\\System32\\cmd.exe",
        CommandLine="rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 lsass.dmp full",
    ),
]


def test_query_extracts_executables_command_lines_parent_child_and_network() -> None:
    query = build_query(LINES, max_tokens=1000)
    assert "rundll32.exe" in query
    assert "comsvcs.dll, MiniDump 624" in query
    assert "cmd.exe -> rundll32.exe" in query
    assert "10.0.0.9:445" in query
    assert "dc01.lab.local" in query
    assert "CurrentVersion\\Run\\evil" in query
    assert "Security 4662" in query
    assert "Sysmon 1" in query
    # Dédoublonnage : la ligne de commande répétée (E005) n'apparaît qu'une fois.
    assert query.count("MiniDump 624") == 1
    # Ni références ni noms de comptes : seulement ce qui décrit le comportement.
    assert "E001" not in query
    assert "pgustavo" not in query


def test_query_is_deterministic_and_bounded() -> None:
    assert build_query(LINES, max_tokens=1000) == build_query(LINES, max_tokens=1000)
    many = [line(ref=f"E{i:03d}", CommandLine=f"powershell -enc {'A' * 50}{i}") for i in range(300)]
    query = build_query(many, max_tokens=100)
    assert 0 < count_tokens(query) <= 100


def test_query_ignores_truncation_mark_and_invalid_lines() -> None:
    lines = ['{"ref":"E001","CommandLine":"whoami /all …[tronqué]"}', "pas du json"]
    query = build_query(lines, max_tokens=1000)
    assert "whoami /all" in query
    assert "tronqué" not in query


def test_query_falls_back_to_event_types_and_descriptive_values() -> None:
    # Ex. EVTX LM_REMCOM_5145 : ni exécutable, ni commande, ni réseau, ni registre.
    lines = [
        line(
            ref="E001",
            channel="Security",
            event_id="5145",
            ShareName="\\\\*\\IPC$",
            RelativeTargetName="RemCom_communicaton",
            SubjectUserName="pgustavo",
            AccessMask="0x3",
        )
    ]
    query = build_query(lines, max_tokens=1000)
    assert "Security 5145" in query
    assert "RemCom_communicaton" in query
    assert "IPC$" in query
    assert "pgustavo" not in query  # jamais de compte dans la requête


def test_query_of_a_case_without_lines_is_empty() -> None:
    assert build_query([], max_tokens=1000) == ""
