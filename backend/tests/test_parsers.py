"""Lecture des formats d'entrée (fixtures littérales)."""

import io
import json
import zipfile
from pathlib import Path

import pytest

from src.core.config import IngestionSection
from src.ingestion.parsers import IngestionError, flatten_evtx_event, parse_file, parse_paste
from src.storage.models import SourceFormat
from tests.conftest import PROJECT_ROOT

LIMITS = IngestionSection(
    max_file_bytes=1_000_000, max_events=1000, zip_max_members=5, zip_max_ratio=100
)

MORDOR_LINES = (
    '{"EventID": "1", "Channel": "Microsoft-Windows-Sysmon/Operational", '
    '"Hostname": "WS5.theshire.local", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe"}\n'
    '{"EventID": 4624, "Channel": "security", "LogonType": 3}\n'
)


def _zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def test_json_lines_mordor_style():
    [source] = parse_file("x.json", MORDOR_LINES.encode(), LIMITS)
    assert source.file_format == SourceFormat.JSONL
    assert [r.fields["EventID"] for r in source.records] == ["1", "4624"]
    assert source.records[1].fields["LogonType"] == "3"
    assert source.records[0].raw == MORDOR_LINES.splitlines()[0]
    assert len(source.sha256) == 64
    assert source.size_bytes == len(MORDOR_LINES.encode())


def test_json_array_and_single_object():
    [array] = parse_file("a.json", b'[{"EventID": 1}, {"EventID": 2}]', LIMITS)
    [single] = parse_file("b.json", b'{"EventID": 7, "Image": "x"}', LIMITS)
    assert array.file_format == SourceFormat.JSON and len(array.records) == 2
    assert single.records[0].fields == {"EventID": "7", "Image": "x"}


def test_zip_with_json_member():
    sources = parse_file("d.zip", _zip({"d/events.json": MORDOR_LINES.encode()}), LIMITS)
    assert [s.filename for s in sources] == ["d/events.json"]
    assert len(sources[0].records) == 2


def test_zip_bomb_is_rejected():
    bomb = _zip({"big.json": b"0" * 500_000})  # se compresse à environ 500 octets
    with pytest.raises(IngestionError, match="compression"):
        parse_file("bomb.zip", bomb, LIMITS)


def test_too_many_members_is_rejected():
    archive = _zip({f"f{i}.json": b"{}" for i in range(6)})
    with pytest.raises(IngestionError, match="fichiers"):
        parse_file("many.zip", archive, LIMITS)


def test_too_many_events_is_rejected():
    limits = LIMITS.model_copy(update={"max_events": 1})
    with pytest.raises(IngestionError, match="événements"):
        parse_file("x.json", MORDOR_LINES.encode(), limits)


def test_too_large_file_is_rejected():
    limits = LIMITS.model_copy(update={"max_file_bytes": 10})
    with pytest.raises(IngestionError, match="volumineux"):
        parse_file("x.json", MORDOR_LINES.encode(), limits)


def test_csv_windows_columns():
    data = b"EventID,Channel,Image,CommandLine\n1,Microsoft-Windows-Sysmon/Operational,a.exe,a -x\n"
    [source] = parse_file("e.csv", data, LIMITS)
    assert source.file_format == SourceFormat.CSV
    assert source.records[0].fields["CommandLine"] == "a -x"


def test_csv_hayabusa_preset():
    data = (
        "Timestamp,Computer,Channel,EventID,Level,RecordID,RuleTitle,Details\n"
        "2019-04-30 12:43:43.784 +00:00,IEWIN7,Sysmon,1,high,9058,Mimikatz Use,"
        '"Cmdline: mimikatz.exe sekurlsa::logonpasswords ¦ Proc: C:\\m.exe ¦ User: IEWIN7\\bob"\n'
    ).encode()
    fields = parse_file("t.csv", data, LIMITS)[0].records[0].fields
    assert fields["CommandLine"] == "mimikatz.exe sekurlsa::logonpasswords"
    assert fields["Image"] == "C:\\m.exe"
    assert fields["Computer"] == "IEWIN7"
    assert "RuleTitle" not in fields  # le titre d'une règle de détection n'est pas une donnée


def test_ecs_ndjson_is_flattened_to_windows_names():
    event = {
        "@timestamp": "2026-01-01T10:00:00Z",
        "host": {"name": "ws1"},
        "winlog": {
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "event_id": 1,
            "computer_name": "WS1.corp",
            "event_data": {"Image": "C:\\x.exe", "CommandLine": "x --run"},
        },
    }
    [source] = parse_file("ecs.ndjson", (json.dumps(event) + "\n").encode(), LIMITS)
    fields = source.records[0].fields
    assert source.file_format == SourceFormat.ECS_NDJSON
    assert fields["EventID"] == "1"
    assert fields["Computer"] == "WS1.corp"
    assert fields["CommandLine"] == "x --run"


def test_wazuh_alert_is_flattened():
    alert = {
        "rule": {"description": "Sysmon - Suspicious Process"},
        "agent": {"name": "ws2"},
        "data": {
            "win": {
                "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {"image": "C:\\y.exe", "commandLine": "y /all"},
            }
        },
    }
    [source] = parse_file("alerts.json", (json.dumps(alert) + "\n").encode(), LIMITS)
    fields = source.records[0].fields
    assert source.file_format == SourceFormat.WAZUH_ALERTS
    assert fields["CommandLine"] == "y /all"
    assert fields["EventID"] == "1"
    assert "Sysmon - Suspicious Process" not in json.dumps(fields)


def test_flatten_evtx_event():
    # Structure relevée sur un vrai EVTX (Sysmon 10) lu par la bibliothèque evtx.
    event = {
        "Event": {
            "System": {
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-Sysmon"}},
                "EventID": 10,
                "TimeCreated": {"#attributes": {"SystemTime": "2019-04-30T12:43:43.7841796Z"}},
                "EventRecordID": 9058,
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "Computer": "IEWIN7",
            },
            "EventData": {"SourceImage": "C:\\a.exe", "TargetProcessId": 264, "RuleName": ""},
        }
    }
    assert flatten_evtx_event(event) == {
        "Provider_Name": "Microsoft-Windows-Sysmon",
        "EventID": "10",
        "SystemTime": "2019-04-30T12:43:43.7841796Z",
        "EventRecordID": "9058",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "Computer": "IEWIN7",
        "SourceImage": "C:\\a.exe",
        "TargetProcessId": "264",
    }


def test_flatten_evtx_event_with_qualifiers_and_userdata():
    event = {
        "Event": {
            "System": {"EventID": {"#text": 7045, "#attributes": {"Qualifiers": 16384}}},
            "UserData": {"ServiceInstall": {"ServiceName": "psexesvc"}},
        }
    }
    assert flatten_evtx_event(event) == {"EventID": "7045", "ServiceName": "psexesvc"}


def test_paste_windows_xml():
    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        "<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID>"
        "<TimeCreated SystemTime='2026-01-01T10:00:00Z'/><Channel>Security</Channel>"
        "<Computer>DC1</Computer></System><EventData>"
        "<Data Name='NewProcessName'>C:\\Windows\\System32\\net.exe</Data>"
        "<Data Name='CommandLine'>net user /domain</Data></EventData></Event>"
    )
    source = parse_paste(xml)
    assert source.file_format == SourceFormat.PASTE_XML
    fields = source.records[0].fields
    assert fields["EventID"] == "4688"
    assert fields["CommandLine"] == "net user /domain"
    assert fields["SystemTime"] == "2026-01-01T10:00:00Z"


def test_paste_json():
    assert parse_paste('{"EventID": 1}').file_format == SourceFormat.PASTE_JSON


def test_paste_free_text_fallback():
    source = parse_paste("  Alerte EDR : powershell -enc JAB... sur WS3  ")
    assert source.file_format == SourceFormat.PASTE_TEXT
    assert source.records[0].fields == {"Message": "Alerte EDR : powershell -enc JAB... sur WS3"}


def test_unknown_binary_is_rejected_clearly():
    with pytest.raises(IngestionError, match="non reconnu"):
        parse_file("image.png", b"\x89PNG\r\n\x1a\n\x00\x00binary", LIMITS)


EVTX_SAMPLES = PROJECT_ROOT / "data" / "raw" / "evtx"


@pytest.mark.skipif(not EVTX_SAMPLES.exists(), reason="EVTX-ATTACK-SAMPLES non téléchargé")
def test_real_evtx_file_parses():
    sample = next(Path(EVTX_SAMPLES).rglob("*.evtx"))
    [source] = parse_file(sample.name, sample.read_bytes(), LIMITS)
    assert source.file_format == SourceFormat.EVTX
    assert source.records and "EventID" in source.records[0].fields


def _tar_gz(members: dict[str, bytes]) -> bytes:
    import tarfile

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def test_tar_gz_inside_zip_is_read():
    nested = _tar_gz({"events.json": MORDOR_LINES.encode()})
    sources = parse_file("d.zip", _zip({"d/events.tar.gz": nested}), LIMITS)
    assert [len(s.records) for s in sources] == [2]


def test_network_captures_in_zip_are_skipped():
    archive = _zip({"host.json": MORDOR_LINES.encode(), "traffic.cap": b"\xd4\xc3\xb2\xa1binary"})
    assert [s.filename for s in parse_file("d.zip", archive, LIMITS)] == ["host.json"]
