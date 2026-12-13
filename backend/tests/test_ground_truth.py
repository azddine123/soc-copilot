"""Vérité terrain des corpus Mordor (C1), EVTX-ATTACK-SAMPLES (C2) et bénins (C3)."""

import json

import pytest

from src.evaluation.ground_truth import (
    GroundTruthCase,
    apply_evtx_annotations,
    benign_cases,
    evtx_cases,
    exceeds_event_limit,
    mordor_case,
    read_csv,
    simulation_artifacts,
    write_csv,
)
from src.knowledge.attack import AttackCatalog
from tests.test_attack import BUNDLE

METADATA = {
    "title": "Empire DCSync",
    "id": "SDWIN-190301174830",
    "platform": ["Windows"],
    "attack_mappings": [
        {"technique": "T1003", "sub-technique": "006", "tactics": ["TA0006"]},
        {"technique": "T1086", "sub-technique": None, "tactics": ["TA0002"]},
    ],
    "files": [
        {
            "type": "Host",
            "link": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
            "datasets/atomic/windows/credential_access/host/empire_dcsync.zip",
        },
        {"type": "Network", "link": "https://example.invalid/net.zip"},
    ],
}


@pytest.fixture
def catalog(tmp_path):
    path = tmp_path / "attack.json"
    path.write_text(json.dumps(BUNDLE), encoding="utf-8")
    return AttackCatalog.from_stix(path)


def test_mordor_metadata_to_case(catalog):
    case = mordor_case(METADATA, catalog)
    assert case.corpus == "mordor"
    assert case.source_ref == "SDWIN-190301174830"
    assert case.files == ["mordor/atomic/windows/credential_access/host/empire_dcsync.zip"]
    assert case.techniques[0] == "T1003.006"
    assert case.tactics == ["TA0006", "TA0002"]
    assert case.expected_verdict == "TP"


def test_revoked_label_is_remapped_and_raw_kept(catalog):
    case = mordor_case(METADATA, catalog)
    assert case.techniques == ["T1003.006", "T1059.001"]
    assert case.raw_labels["attack_mappings"][1]["technique"] == "T1086"


def test_dataset_without_host_logs_is_skipped(catalog):
    metadata = {**METADATA, "files": [{"type": "Network", "link": "https://x/n.zip"}]}
    assert mordor_case(metadata, catalog) is None


def test_evtx_folder_gives_tactic(tmp_path):
    (tmp_path / "Credential Access").mkdir()
    (tmp_path / "Credential Access" / "CA_dump.evtx").write_bytes(b"x")
    (tmp_path / "Other").mkdir()
    (tmp_path / "Other" / "misc.evtx").write_bytes(b"x")
    [case] = evtx_cases(tmp_path)
    assert case.source_ref == "Credential Access/CA_dump.evtx"
    assert case.tactics == ["TA0006"] and case.techniques == []
    assert case.files == ["evtx/Credential Access/CA_dump.evtx"]


def test_ground_truth_csv_roundtrip(catalog, tmp_path):
    cases = [mordor_case(METADATA, catalog)]
    path = tmp_path / "ground_truth.csv"
    write_csv(cases, path)
    assert read_csv(path) == cases


def test_stratified_sample_is_proportional_and_deterministic():
    from collections import Counter

    from src.evaluation.ground_truth import stratified_sample

    sizes = {"PE": 66, "LM": 47, "CA": 39, "DE": 36, "EX": 34, "PS": 22, "DI": 11, "C2": 6}
    rows = [
        {"source_ref": f"{t}/{i}.evtx", "tactic": t} for t, n in sizes.items() for i in range(n)
    ]
    sample = stratified_sample(rows, "tactic", 50)
    counts = Counter(r["tactic"] for r in sample)
    # Plus forts restes : 12,64 / 9,00 / 7,47 / 6,90 / 6,51 / 4,21 / 2,11 / 1,15 → 50 au total.
    assert counts == {"PE": 13, "LM": 9, "CA": 7, "DE": 7, "EX": 7, "PS": 4, "DI": 2, "C2": 1}
    assert stratified_sample(list(reversed(rows)), "tactic", 50) == sample


def test_benign_window_rule():
    from datetime import UTC, datetime, timedelta

    from src.evaluation.ground_truth import benign_window_allowed

    t0 = datetime(2026, 1, 1, 10, tzinfo=UTC)
    detections = {"WS1": [t0]}
    five = timedelta(minutes=5)
    assert benign_window_allowed("DC1", t0, t0 + five, detections)  # hôte non impliqué
    assert not benign_window_allowed(
        "WS1", t0 + timedelta(minutes=20), t0 + timedelta(minutes=25), detections
    )  # 20 min d'une détection
    assert benign_window_allowed(
        "WS1", t0 + timedelta(minutes=30), t0 + timedelta(minutes=35), detections
    )
    assert benign_window_allowed(
        "WS1", t0 - timedelta(minutes=35), t0 - timedelta(minutes=30), detections
    )


def _evtx_case(source_ref: str) -> GroundTruthCase:
    return GroundTruthCase(
        corpus="evtx",
        source_ref=source_ref,
        files=[f"evtx/{source_ref}"],
        techniques=[],
        tactics=["TA0002"],
        expected_verdict="TP",
        annotation_source="dataset",
        raw_labels={"folder": "Execution"},
    )


def _annotation(source_ref: str, decision: str, suggested: str = "", validated: str = "") -> dict:
    return {
        "source_ref": source_ref,
        "suggested_techniques": suggested,
        "decision": decision,
        "validated_techniques": validated,
    }


def test_evtx_annotations_accept_correct_and_uncertain(catalog):
    cases = [
        _evtx_case(name)
        for name in ("Execution/a.evtx", "Execution/b.evtx", "Execution/c.evtx", "Execution/d.evtx")
    ]
    rows = [
        _annotation("Execution/a.evtx", "accepte", suggested="T1059.001"),
        _annotation("Execution/b.evtx", "corrige", suggested="T1059", validated="T1003.006"),
        _annotation("Execution/c.evtx", "incertain", suggested="T1059"),
    ]
    updated, report = apply_evtx_annotations(cases, rows, catalog)
    by_ref = {case.source_ref: case for case in updated}
    assert by_ref["Execution/a.evtx"].techniques == ["T1059.001"]
    assert by_ref["Execution/a.evtx"].annotation_source == "manual"
    assert by_ref["Execution/b.evtx"].techniques == ["T1003.006"]
    assert by_ref["Execution/b.evtx"].raw_labels["annotation"] == {
        "decision": "corrige",
        "suggested": ["T1059"],
        "validated": ["T1003.006"],
    }
    # Incertain : exclu du niveau technique, la tactique du dossier reste évaluée.
    uncertain = by_ref["Execution/c.evtx"]
    assert uncertain.techniques == []
    assert uncertain.tactics == ["TA0002"]
    assert uncertain.raw_labels["annotation"]["decision"] == "incertain"
    assert by_ref["Execution/d.evtx"] == cases[3]  # non annoté : inchangé
    assert report.decisions == {"accepte": 1, "corrige": 1, "incertain": 1}


def test_evtx_annotation_ids_are_remapped_or_reported(catalog):
    cases = [_evtx_case("Execution/a.evtx")]
    rows = [_annotation("Execution/a.evtx", "corrige", validated="T1086|T9999|T0000|T1059")]
    updated, report = apply_evtx_annotations(cases, rows, catalog)
    assert updated[0].techniques == ["T1059.001", "T1059"]  # T1086 révoquée → T1059.001
    assert report.remapped == [("Execution/a.evtx", "T1086", "T1059.001")]
    assert report.unknown == [("Execution/a.evtx", "T9999"), ("Execution/a.evtx", "T0000")]


@pytest.mark.parametrize(
    ("row", "message"),
    [
        (_annotation("Execution/a.evtx", "peut-être"), "décision"),
        (_annotation("Execution/a.evtx", "corrige"), "validated_techniques"),
        (_annotation("Execution/zzz.evtx", "accepte", suggested="T1059"), "inconnu"),
    ],
)
def test_evtx_annotation_errors_are_explicit(catalog, row, message):
    with pytest.raises(ValueError, match=message):
        apply_evtx_annotations([_evtx_case("Execution/a.evtx")], [row], catalog)


def _benign_row(dataset: str, host: str, start: str, validated: str) -> dict:
    return {
        "source_ref": dataset,
        "host": host,
        "window_start": start,
        "tools": "svchost.exe×1",
        "validated": validated,
    }


def test_benign_cases_keep_only_validated_windows(catalog):
    mordor = mordor_case(METADATA, catalog)
    rows = [
        _benign_row("SDWIN-190301174830", "DC.lab", "2020-09-21T07:15:00+00:00", "oui"),
        _benign_row("SDWIN-190301174830", "WS.lab", "2020-09-21T07:20:00+00:00", "non"),
        _benign_row("SDWIN-190301174830", "WS.lab", "2020-09-21T07:25:00+00:00", " Oui "),
    ]
    cases = benign_cases(rows, [mordor], window_seconds=300)
    assert [case.source_ref for case in cases] == [
        "SDWIN-190301174830/DC.lab/2020-09-21T07:15:00+00:00",
        "SDWIN-190301174830/WS.lab/2020-09-21T07:25:00+00:00",
    ]
    case = cases[0]
    assert case.corpus == "benign"
    assert case.files == mordor.files
    assert case.techniques == [] and case.tactics == []
    assert case.expected_verdict == "BTP"
    assert case.annotation_source == "manual"
    assert case.raw_labels == {
        "dataset": "SDWIN-190301174830",
        "host": "DC.lab",
        "window_start": "2020-09-21T07:15:00+00:00",
        "window_seconds": 300,
        "accepted_verdicts": ["FP", "BTP"],
        "tools": "svchost.exe×1",
    }


@pytest.mark.parametrize(
    ("row", "message"),
    [
        (_benign_row("SDWIN-190301174830", "DC", "2020-01-01T00:00:00+00:00", "?"), "validated"),
        (_benign_row("SDWIN-000000000000", "DC", "2020-01-01T00:00:00+00:00", "oui"), "Mordor"),
    ],
)
def test_benign_errors_are_explicit(catalog, row, message):
    with pytest.raises(ValueError, match=message):
        benign_cases([row], [mordor_case(METADATA, catalog)], window_seconds=300)


def test_oversized_case_is_excluded_with_reason():
    # Handoff 4b § 5.4 : la même limite que l'import (prepare_case), appliquée à la vérité terrain.
    assert exceeds_event_limit(55_321, 50_000) == "55321 événements, au-delà de la limite de 50000"
    assert exceeds_event_limit(50_000, 50_000) is None


def test_simulation_artifact_cases_are_flagged():
    # Handoff 4b § 5.5 : un ID ATT&CK écrit par l'outil du lab dans les lignes envoyées au LLM.
    lines = [
        '{"ref":"E001","CommandLine":"PurpleSharp.exe /t T1110.003,T1558.003"}',
        '{"ref":"E002","TargetFilename":"C:\\\\ProgramData\\\\T1218-2.dll"}',
        '{"ref":"E003","CommandLine":"whoami","Hashes":"SHA256=ABT1003X"}',
    ]
    assert simulation_artifacts(lines) == ["T1110.003", "T1218", "T1558.003"]
    assert simulation_artifacts(['{"ref":"E001","CommandLine":"whoami"}']) == []
