"""Normalisation ECS des événements Windows (valeurs attendues écrites à la main)."""

from datetime import UTC, datetime

from src.ingestion.normalizer import event_timestamp, normalize


def test_sysmon_process_creation():
    out = normalize(
        {
            "EventID": "1",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Hostname": "WORKSTATION5.theshire.local",
            "UtcTime": "2020-09-21 22:58:57.805",
            "User": "THESHIRE\\pgustavo",
            "Image": "C:\\Windows\\System32\\whoami.exe",
            "CommandLine": '"C:\\windows\\system32\\whoami.exe" /user',
            "ProcessId": "6224",
            "ProcessGuid": "{b34bc01c-3031-5f69-6a01-000000000900}",
            "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "ParentProcessGuid": "{b34bc01c-2f95-5f69-5f01-000000000900}",
        }
    )
    assert out["@timestamp"] == "2020-09-21T22:58:57.805Z"
    assert out["host.name"] == "WORKSTATION5.theshire.local"
    assert out["event.code"] == "1"
    assert (out["user.domain"], out["user.name"]) == ("THESHIRE", "pgustavo")
    assert out["process.executable"] == "C:\\Windows\\System32\\whoami.exe"
    assert out["process.entity_id"] == "{b34bc01c-3031-5f69-6a01-000000000900}"
    assert out["process.parent.entity_id"] == "{b34bc01c-2f95-5f69-5f01-000000000900}"
    assert out["process.pid"] == "6224"


def test_security_4688_hex_pids():
    out = normalize(
        {
            "EventID": "4688",
            "Channel": "Security",
            "NewProcessName": "C:\\Windows\\System32\\net.exe",
            "NewProcessId": "0x1d4",
            "ProcessId": "0x2a",
            "ParentProcessName": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "net user /domain",
            "SubjectUserName": "bob",
            "SubjectDomainName": "CORP",
        }
    )
    assert out["process.executable"] == "C:\\Windows\\System32\\net.exe"
    assert out["process.pid"] == "468"
    assert out["process.parent.pid"] == "42"
    assert out["process.parent.executable"] == "C:\\Windows\\System32\\cmd.exe"
    assert out["user.name"] == "bob"


def test_sysmon_10_source_and_target():
    out = normalize(
        {
            "EventID": "10",
            "SourceImage": "C:\\a.exe",
            "SourceProcessGUID": "{s}",
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "TargetProcessGUID": "{t}",
        }
    )
    assert out["process.executable"] == "C:\\a.exe"
    assert out["process.entity_id"] == "{s}"
    assert out["target.process.executable"] == "C:\\Windows\\System32\\lsass.exe"
    assert out["target.process.entity_id"] == "{t}"


def test_lowercase_security_channel_is_canonical():
    assert normalize({"Channel": "security"})["winlog.channel"] == "Security"


def test_collector_host_and_account_name_are_ignored():
    out = normalize({"host": "wec.internal.cloudapp.net", "AccountName": "SYSTEM"})
    assert "host.name" not in out
    assert "user.name" not in out


def test_dash_values_are_dropped():
    assert "user.target.name" not in normalize({"TargetUserName": "-"})


def test_timestamp_sources_and_utc():
    assert normalize({"SystemTime": "2019-04-30T12:43:43.7841796Z"})["@timestamp"] == (
        "2019-04-30T12:43:43.784Z"
    )
    assert normalize({"@timestamp": "2026-01-01T10:00:00+02:00"})["@timestamp"] == (
        "2026-01-01T08:00:00.000Z"
    )
    assert event_timestamp({"@timestamp": "2026-01-01T08:00:00.000Z"}) == datetime(
        2026, 1, 1, 8, tzinfo=UTC
    )
    assert event_timestamp({}) is None


def test_sha256_extracted_from_hashes():
    out = normalize({"Hashes": "SHA1=AA,MD5=BB,SHA256=ABCDEF0123,IMPHASH=CC"})
    assert out["process.hash.sha256"] == "abcdef0123"


def test_network_dns_registry_and_file_fields():
    out = normalize(
        {
            "DestinationIp": "10.0.0.5",
            "DestinationPort": "445",
            "DestinationHostname": "dc1.corp",
            "QueryName": "evil.example",
            "TargetObject": "HKLM\\Run\\x",
            "Details": "C:\\x.exe",
            "TargetFilename": "C:\\temp\\a.ps1",
            "LogonType": "3",
        }
    )
    assert out["destination.ip"] == "10.0.0.5"
    assert out["destination.port"] == "445"
    assert out["destination.domain"] == "dc1.corp"
    assert out["dns.question.name"] == "evil.example"
    assert out["registry.path"] == "HKLM\\Run\\x"
    assert out["registry.data.strings"] == "C:\\x.exe"
    assert out["file.path"] == "C:\\temp\\a.ps1"
    assert out["winlog.logon.type"] == "3"


def test_bits_process_path_becomes_process_executable():
    # Bits-Client 3 : le créateur du job n'est que dans processPath (handoff 4b § 5.1).
    out = normalize(
        {
            "EventID": "3",
            "Channel": "Microsoft-Windows-Bits-Client/Operational",
            "processPath": "C:\\Windows\\SysWOW64\\notepad.exe",
            "jobTitle": "x",
        }
    )
    assert out["process.executable"] == "C:\\Windows\\SysWOW64\\notepad.exe"
