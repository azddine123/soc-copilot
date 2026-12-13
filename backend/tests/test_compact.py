"""Vue compacte d'un événement, telle qu'envoyée au LLM."""

import json

from src.ingestion.compact import compact_event, compact_line

FIELDS = {
    "EventID": "1",
    "Image": "C:\\x.exe",
    "CommandLine": "x" * 50,
    "Keywords": "0x8000",  # bruit : hors liste blanche
    "User": "-",  # valeur vide : ignorée
}
NORMALIZED = {
    "@timestamp": "2026-01-01T10:00:00.000Z",
    "host.name": "WS1",
    "winlog.channel": "Microsoft-Windows-Sysmon/Operational",
    "event.code": "1",
}


def test_compact_truncates_and_keeps_whitelist_only():
    view = compact_event("E007", FIELDS, NORMALIZED, value_max_chars=10)
    assert view == {
        "ref": "E007",
        "time": "2026-01-01T10:00:00.000Z",
        "host": "WS1",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "event_id": "1",
        "Image": "C:\\x.exe",
        "CommandLine": "xxxxxxxxxx …[tronqué]",
    }


def test_compact_marks_repeated_events():
    view = compact_event("E001", FIELDS, NORMALIZED, value_max_chars=100, duplicates=12)
    assert view["repeated"] == "12"


def test_compact_line_is_one_line_of_json():
    view = compact_event("E001", {"CommandLine": 'a "b"\nc'}, {}, value_max_chars=100)
    line = compact_line(view)
    assert "\n" not in line
    assert json.loads(line)["CommandLine"] == 'a "b"\nc'


def test_message_is_dropped_when_structured_fields_exist():
    fields = {
        "TargetUserName": "pgustavo",
        "LogonType": "3",
        "Message": "An account was successfully logged on. " * 40,
    }
    view = compact_event("E001", fields, {}, value_max_chars=400)
    assert "Message" not in view
    assert view["TargetUserName"] == "pgustavo"


def test_message_is_kept_when_it_is_the_only_content():
    fields = {"Message": "The Windows Firewall service entered the stopped state.", "Keywords": "x"}
    view = compact_event("E001", fields, {}, value_max_chars=400)
    assert view["Message"].startswith("The Windows Firewall")


BITS = "Microsoft-Windows-Bits-Client/Operational"
FALLBACK = {"min_fields": 2, "fallback_value_chars": 10}


def test_bits_fields_are_kept():
    # Noms lus dans data/processed/field_inventory.csv (Bits-Client 3, 59 et 60).
    job_created = {"jobTitle": "evil.png", "jobOwner": "WS\\bob", "processPath": "C:\\n.exe"}
    transfer = {"url": "http://x.test/a.png", "name": "evil.png", "transferId": "{1}"}
    created = compact_event("E001", job_created, {"winlog.channel": BITS}, value_max_chars=400)
    started = compact_event("E002", transfer, {"winlog.channel": BITS}, value_max_chars=400)
    assert created["jobTitle"] == "evil.png" and created["processPath"] == "C:\\n.exe"
    assert started["url"] == "http://x.test/a.png" and started["name"] == "evil.png"
    assert "transferId" not in started  # identifiant technique : hors liste blanche


def test_kerberos_fields_are_kept():
    fields = {"TargetUserName": "bob", "Status": "0x18", "PreAuthType": "2", "IpPort": "5"}
    view = compact_event(
        "E001", {**fields, "TicketEncryptionType": "0x17"}, {}, value_max_chars=400
    )
    assert (view["Status"], view["PreAuthType"], view["TicketEncryptionType"]) == (
        "0x18",
        "2",
        "0x17",
    )
    assert "IpPort" not in view


def test_event_with_few_whitelisted_fields_gets_its_other_fields_truncated():
    # System 7040 : aucun champ de la liste blanche, des paramètres param1… (inventaire).
    fields = {
        "param1": "Background Intelligent Transfer",
        "param2": "auto start",
        "Keywords": "0x8",
    }
    view = compact_event("E001", fields, NORMALIZED, value_max_chars=400, **FALLBACK)
    assert view["param1"] == "Background …[tronqué]"
    assert view["param2"] == "auto start"
    assert "Keywords" not in view


def test_fallback_is_not_used_when_enough_fields_are_whitelisted():
    fields = {"Image": "C:\\x.exe", "CommandLine": "x", "LogonId": "0x3e7"}
    view = compact_event("E001", fields, NORMALIZED, value_max_chars=400, **FALLBACK)
    assert "LogonId" not in view


def test_noise_fields_never_added():
    # Bruit de collecte et métadonnées des datasets (nxlog, winlogbeat, Mordor).
    fields = {
        "Keywords": "0x8000",
        "Opcode": "Info",
        "Version": "0",
        "Level": "4",
        "Task": "14080",
        "ProcessID": "760",
        "tags": '["mordorDataset"]',
        "type": "nxlog-mordor",
        "host": "wec.internal.cloudapp.net",
        "beat.hostname": "wec",
        "@metadata.beat": "winlogbeat",
        "SourceModuleType": "im_msvistalog",
        "EventRecordID": "42",
    }
    view = compact_event("E001", fields, NORMALIZED, value_max_chars=400, **FALLBACK)
    assert set(view) == {"ref", "time", "host", "channel", "event_id"}


def test_message_is_dropped_when_the_fallback_adds_structured_fields():
    fields = {"param1": "Windows Firewall", "Message": "The Windows Firewall service " * 10}
    view = compact_event("E001", fields, {}, value_max_chars=400, **FALLBACK)
    assert "Message" not in view and view["param1"].startswith("Windows Fi")


def test_fallback_is_deterministic():
    fields = {"zeta": "1", "alpha": "2", "Mid": "3", "Image": "C:\\x.exe"}
    reordered = dict(reversed(list(fields.items())))
    first = compact_event("E001", fields, {}, value_max_chars=400, **FALLBACK)
    second = compact_event("E001", reordered, {}, value_max_chars=400, **FALLBACK)
    assert list(first) == list(second) == ["ref", "Image", "Mid", "alpha", "zeta"]


CALL_TRACE = (
    "C:\\Windows\\SYSTEM32\\ntdll.dll+9d1e4|C:\\Windows\\System32\\KERNELBASE.dll+2b8ee"
    "|C:\\Windows\\SYSTEM32\\ntdll.dll+a0b2c|UNKNOWN(000001A2B3C4D5E6)"
)
HASHES = "SHA1=AAAA,MD5=BBBB,SHA256=CCCCDDDD,IMPHASH=EEEE"


def test_calltrace_is_reduced_to_module_names():
    view = compact_event("E001", {"CallTrace": CALL_TRACE}, {}, value_max_chars=400)
    assert view["CallTrace"] == "ntdll.dll|KERNELBASE.dll|UNKNOWN"


def test_hashes_keep_only_sha256():
    view = compact_event("E001", {"Hashes": HASHES}, {}, value_max_chars=400)
    assert view["Hashes"] == "SHA256=CCCCDDDD"
    without_sha256 = compact_event("E001", {"Hashes": "MD5=BBBB"}, {}, value_max_chars=400)
    assert without_sha256["Hashes"] == "MD5=BBBB"


def test_sysmon_rule_name_is_never_added_by_the_fallback():
    # L'étiquette de la configuration Sysmon est un titre de règle, parfois avec un tag
    # ATT&CK (« technique_id=T1003 ») : elle ne doit jamais atteindre le LLM (anti-fuite).
    fields = {"Image": "C:\\x.exe", "RuleName": "T1003 LSASS"}
    view = compact_event("E001", fields, NORMALIZED, value_max_chars=400, **FALLBACK)
    assert "RuleName" not in view
    assert "T1003" not in compact_line(view)
    nested = {"Image": "C:\\x.exe", "event_data.RuleName": "T1003"}  # winlogbeat
    assert "T1003" not in compact_line(
        compact_event("E001", nested, NORMALIZED, value_max_chars=400, **FALLBACK)
    )
