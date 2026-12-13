"""Couche ATT&CK Navigator d'un rapport."""

from src.analysis.navigator import navigator_layer
from src.llm.schemas import LLMOutput
from tests.test_analyzer import good_output


def _evidence(technique: str, status: str) -> dict:
    return {
        "kind": "evidence",
        "value": "v",
        "event_ref": "E001",
        "field": "CommandLine",
        "technique_id": technique,
        "status": status,
        "status_case": status,
    }


def test_navigator_layer_lists_each_technique_once_with_verified_score():
    data = good_output()
    first = data["ttp_mapping"][0]
    data["ttp_mapping"] = [first, {**first, "evidence": []}]  # T1033 cité deux fois
    data["ttp_mapping"].append({**first, "technique_id": "T1059.001", "technique": "PowerShell"})
    verification = {
        "evidence": [
            _evidence("T1033", "verified"),
            _evidence("T1033", "verified_normalized"),
            _evidence("T1033", "unverified"),
            _evidence("T1059.001", "partial"),
        ]
    }
    layer = navigator_layer(
        LLMOutput.model_validate(data),
        name="Rapport 1234",
        attack_version="20.1",
        verification=verification,
    )
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"] == {"attack": "20", "layer": "4.5"}
    assert layer["name"] == "Rapport 1234"
    techniques = {t["techniqueID"]: t for t in layer["techniques"]}
    assert list(techniques) == ["T1033", "T1059.001"]
    assert techniques["T1033"]["comment"] == "System Owner/User Discovery"
    assert techniques["T1033"]["score"] == 2
    assert techniques["T1059.001"]["score"] == 0
    assert techniques["T1033"]["tactic"] == "discovery"
