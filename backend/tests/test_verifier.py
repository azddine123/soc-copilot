"""Vérification des preuves, IoC, timeline, lignes de commande et scope (§ 5.10)."""

import copy
from typing import Any

from src.analysis.verifier import CaseIndex, EvidenceStatus, check_value, verify
from src.ingestion.normalizer import normalize, parse_timestamp
from src.llm.schemas import LLMOutput
from src.pipeline.case_import import PreparedEvent
from tests.test_schemas import EXAMPLE

SYSMON = "Microsoft-Windows-Sysmon/Operational"
CMD = (
    r'"C:\Windows\System32\rundll32.exe" '
    r"C:\windows\System32\comsvcs.dll, MiniDump 624 C:\lsass.dmp full"
)


def event(seq: int, **fields: str) -> PreparedEvent:
    normalized = normalize(fields)
    return PreparedEvent(
        seq=seq,
        event_ref=f"E{seq:03d}",
        source_index=0,
        fields=fields,
        normalized=normalized,
        raw="{}",
        timestamp=parse_timestamp(normalized.get("@timestamp")),
    )


EVENTS = [
    event(
        1,
        EventID="1",
        Channel=SYSMON,
        Computer="WORKSTATION5.lab.local",
        UtcTime="2020-09-21 12:00:00.500",
        User="LAB\\pgustavo",
        Image="C:\\Windows\\System32\\rundll32.exe",
        CommandLine=CMD,
        ProcessGuid="{A}",
    ),
    event(
        2,
        EventID="3",
        Channel=SYSMON,
        Computer="WORKSTATION5.lab.local",
        UtcTime="2020-09-21 12:00:05.000",
        Image="C:\\Windows\\System32\\rundll32.exe",
        DestinationIp="10.0.0.9",
        DestinationHostname="dc01.lab.local",
        ProcessGuid="{A}",
    ),
    event(
        3,
        EventID="4624",
        Channel="Security",
        Computer="DC01.lab.local",
        TimeCreated="2020-09-21T12:01:00.000Z",
        TargetUserName="svc_backup",
        IpAddress="10.0.0.5",
    ),
]
INDEX = CaseIndex.from_events(EVENTS)


def test_exact_value_is_verified() -> None:
    assert check_value(INDEX, "E001", "CommandLine", CMD) == EvidenceStatus.VERIFIED
    # Un champ ECS cité par le modèle est cherché dans les champs normalisés.
    assert check_value(INDEX, "E001", "process.command_line", CMD) == EvidenceStatus.VERIFIED


def test_case_slash_and_space_differences_are_verified_normalized() -> None:
    variants = [
        CMD.upper(),
        CMD.replace("\\", "/"),
        CMD.replace(", ", ",   "),
        CMD.replace("\\", "\\\\").replace('"', '\\"'),  # valeur recopiée depuis le JSON
    ]
    for variant in variants:
        status = check_value(INDEX, "E001", "CommandLine", variant)
        assert status == EvidenceStatus.VERIFIED_NORMALIZED, variant


def test_truncated_command_line_is_partial_only_from_8_chars() -> None:
    assert check_value(INDEX, "E001", "CommandLine", "comsvcs.dll, MiniDump") == "partial"
    assert check_value(INDEX, "E001", "CommandLine", "MiniDump") == EvidenceStatus.PARTIAL
    assert check_value(INDEX, "E001", "CommandLine", "lsass") == EvidenceStatus.UNVERIFIED
    # La vue envoyée au LLM peut porter le marqueur de troncature : il est ignoré.
    shown = CMD[:40] + " …[tronqué]"
    assert check_value(INDEX, "E001", "CommandLine", shown) == EvidenceStatus.PARTIAL


def test_unknown_event_ref_is_unverified() -> None:
    assert check_value(INDEX, "E999", "CommandLine", CMD) == EvidenceStatus.UNVERIFIED
    assert check_value(INDEX, "E001", "process.foo", CMD) == EvidenceStatus.UNVERIFIED
    assert check_value(INDEX, "E001", "CommandLine", "net user /add") == "unverified"


def output(**changes: Any) -> LLMOutput:
    data = copy.deepcopy(EXAMPLE)
    data.update(changes)
    return LLMOutput.model_validate(data)


def evidence(ref: str, field: str, value: str) -> dict[str, str]:
    return {"event_ref": ref, "field": field, "value": value, "explanation": ""}


def test_evidence_statuses_and_rates() -> None:
    result = verify(
        output(
            ttp_mapping=[
                {
                    "technique_id": "T1003.001",
                    "technique": "",
                    "tactic": "credential-access",
                    "evidence": [
                        evidence("E001", "CommandLine", CMD),
                        evidence("E001", "CommandLine", "MiniDump 624"),
                        evidence("E999", "CommandLine", CMD),
                    ],
                }
            ]
        ),
        INDEX,
        selected_refs={"E001", "E002", "E003"},
    )
    statuses = [item.status for item in result.evidence]
    assert statuses == ["verified", "partial", "unverified"]
    rates = result.rates["evidence"]["selected"]
    assert (rates["verified"], rates["partial"], rates["unverified"], rates["total"]) == (
        1,
        1,
        1,
        3,
    )
    assert rates["verified_rate"] == 1 / 3
    assert rates["supported_rate"] == 2 / 3
    assert result.verified_refs_by_technique == {"T1003.001": ["E001"]}


def test_evidence_outside_selected_events_is_unverified_primary_but_verified_case() -> None:
    result = verify(
        output(
            ttp_mapping=[
                {
                    "technique_id": "T1003.001",
                    "technique": "",
                    "tactic": "credential-access",
                    "evidence": [evidence("E001", "CommandLine", CMD)],
                }
            ]
        ),
        INDEX,
        selected_refs={"E002"},
    )
    item = result.evidence[0]
    assert item.status == EvidenceStatus.UNVERIFIED
    assert item.status_case == EvidenceStatus.VERIFIED
    assert result.rates["evidence"]["selected"]["verified_rate"] == 0.0
    assert result.rates["evidence"]["case"]["verified_rate"] == 1.0
    assert result.verified_refs_by_technique == {}


def test_ioc_must_appear_in_case() -> None:
    iocs = {
        "ipv4": ["10.0.0.9", "10.0.0.99", "10.0.0.5"],
        "fqdn": ["DC01.lab.local", "evil.example.com"],
        "file_hashes_sha256": [],
        "urls": [],
    }
    result = verify(output(iocs=iocs), INDEX, selected_refs={"E001", "E002", "E003"})
    found = {item.value: item.status for item in result.iocs}
    assert found == {
        "10.0.0.9": "verified",
        "10.0.0.99": "unverified",  # 10.0.0.9 en est un préfixe : pas de correspondance
        "10.0.0.5": "verified",
        "DC01.lab.local": "verified",
        "evil.example.com": "unverified",
    }


def test_ioc_and_scope_have_primary_and_case_levels() -> None:
    iocs = {"ipv4": ["10.0.0.5"], "fqdn": [], "file_hashes_sha256": [], "urls": []}
    scope = {
        "affected_hosts": ["DC01"],
        "affected_accounts": ["svc_backup"],
        "blast_radius": "",
    }
    result = verify(output(iocs=iocs, scope=scope), INDEX, selected_refs={"E001"})
    assert [(i.status, i.status_case) for i in result.iocs] == [("unverified", "verified")]
    assert [(i.status, i.status_case) for i in result.scope] == [
        ("unverified", "verified"),
        ("unverified", "verified"),
    ]


def test_timeline_timestamp_tolerance_is_one_second() -> None:
    timeline = [
        {
            "timestamp": "2020-09-21T12:00:01.400Z",
            "event_code": "1",
            "event_ref": "E001",
            "action": "",
        },
        {"timestamp": "2020-09-21 12:00:02", "event_code": "1", "event_ref": "E001", "action": ""},
        {"timestamp": "2020-09-21T12:00:05Z", "event_code": "3", "event_ref": "E002", "action": ""},
        {"timestamp": "2020-09-21T12:00:05Z", "event_code": "3", "event_ref": "E777", "action": ""},
        {"timestamp": "hier", "event_code": "3", "event_ref": "E002", "action": ""},
    ]
    result = verify(output(timeline=timeline), INDEX, selected_refs={"E001", "E002"})
    assert [item.status for item in result.timeline] == [
        "verified",
        "unverified",
        "verified",
        "unverified",
        "unverified",
    ]


def test_command_lines_are_checked_against_their_event() -> None:
    lines = {
        "command_lines": [
            {"event_ref": "E001", "value": CMD.lower()},
            {"event_ref": "E002", "value": CMD},
        ]
    }
    result = verify(output(observables=lines), INDEX, selected_refs={"E001", "E002"})
    assert [item.status for item in result.command_lines] == ["verified_normalized", "unverified"]


def test_scope_hosts_and_accounts_must_exist() -> None:
    scope = {
        "affected_hosts": ["WORKSTATION5", "workstation5.lab.local", "SRV99"],
        "affected_accounts": ["pgustavo", "LAB\\pgustavo", "admin"],
        "blast_radius": "",
    }
    result = verify(output(scope=scope), INDEX, selected_refs={"E001", "E002", "E003"})
    assert [(i.kind, i.value, i.status) for i in result.scope] == [
        ("host", "WORKSTATION5", "verified"),
        ("host", "workstation5.lab.local", "verified"),
        ("host", "SRV99", "unverified"),
        ("account", "pgustavo", "verified"),
        ("account", "LAB\\pgustavo", "verified"),
        ("account", "admin", "unverified"),
    ]


def test_verification_serializes_to_json() -> None:
    result = verify(output(), INDEX, selected_refs={"E001"})
    dumped = result.model_dump(mode="json")
    assert set(dumped["rates"]) == {"evidence", "iocs", "timeline", "command_lines", "scope"}


def test_compact_view_context_keys_can_be_cited() -> None:
    # Le LLM voit {"ref","time","host","channel","event_id",…} et cite ces clés telles quelles.
    assert check_value(INDEX, "E001", "event_id", "1") == EvidenceStatus.VERIFIED
    assert check_value(INDEX, "E001", "host", "WORKSTATION5.lab.local") == "verified"
    assert check_value(INDEX, "E001", "channel", SYSMON) == EvidenceStatus.VERIFIED
    assert check_value(INDEX, "E001", "time", "2020-09-21T12:00:00.500Z") == "verified"
    assert check_value(INDEX, "E001", "time", "2020-09-21 12:00:01") == "verified"  # ±1 s
    assert check_value(INDEX, "E001", "time", "2020-09-21T12:00:05Z") == "unverified"
    assert check_value(INDEX, "E001", "event_id", "4688") == EvidenceStatus.UNVERIFIED


def test_reduced_hash_and_calltrace_citations_are_supported() -> None:
    # La vue compacte réduit CallTrace aux modules et Hashes au SHA256 (sélection v2) ; la
    # vérification compare aux champs d'origine : la forme réduite citée reste soutenue.
    access = event(
        9,
        EventID="10",
        Channel=SYSMON,
        Computer="WORKSTATION5.lab.local",
        UtcTime="2020-09-21 12:00:09.000",
        SourceImage="C:\\Windows\\System32\\rundll32.exe",
        CallTrace="C:\\Windows\\SYSTEM32\\ntdll.dll+9d1e4|UNKNOWN(000001A2B3C4D5E6)",
        Hashes="SHA1=AAAA,MD5=BBBB,SHA256=CCCCDDDD,IMPHASH=EEEE",
    )
    index = CaseIndex.from_events([access])
    assert check_value(index, "E009", "CallTrace", "ntdll.dll|UNKNOWN") == (
        EvidenceStatus.VERIFIED_NORMALIZED
    )
    assert check_value(index, "E009", "Hashes", "SHA256=CCCCDDDD") == (
        EvidenceStatus.VERIFIED_NORMALIZED
    )
    assert check_value(index, "E009", "hashes", "SHA256=cccc dddd") == "unverified"
