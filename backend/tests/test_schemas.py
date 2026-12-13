"""Schémas de sortie du LLM : format strict de Groq, écrêtage et Cyber Kill Chain."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from src.llm.schemas import (
    KILL_CHAIN,
    LIMITS,
    SCHEMA_VERSION,
    IncidentReport,
    LLMOutput,
    clip_to_limits,
    kill_chain_phase,
    strict_json_schema,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
ATTACK_BUNDLE = PROJECT_ROOT / "data" / "raw" / "attack" / "enterprise-attack-20.1.json"

# Exemple du cadrage § 5.9, rempli avec des valeurs plausibles.
EXAMPLE: dict[str, Any] = {
    "triage": {
        "verdict": "TP",
        "severity": "High",
        "priority": "P2",
        "confidence_score": 0.8,
        "escalation": {"required": True, "reason": "Vol d'identifiants sur un contrôleur"},
    },
    "executive_summary": "Extraction de la mémoire de LSASS via comsvcs.dll.",
    "scope": {
        "affected_hosts": ["WORKSTATION5"],
        "affected_accounts": ["pgustavo"],
        "blast_radius": "Un poste",
    },
    "iocs": {"ipv4": ["10.0.0.5"], "fqdn": [], "file_hashes_sha256": [], "urls": []},
    "ioas": [{"behavior": "Accès mémoire à LSASS", "related_ttp": "T1003.001"}],
    "observables": {
        "command_lines": [{"event_ref": "E012", "value": "rundll32 comsvcs.dll MiniDump"}]
    },
    "timeline": [
        {
            "timestamp": "2020-09-21T12:00:00Z",
            "event_code": "1",
            "event_ref": "E012",
            "action": "Lancement de rundll32",
        }
    ],
    "attack_hypotheses": [{"hypothesis": "Vol d'identifiants", "likelihood": "High"}],
    "ttp_mapping": [
        {
            "technique_id": "T1003.001",
            "technique": "LSASS Memory",
            "tactic": "credential-access",
            "evidence": [
                {
                    "event_ref": "E017",
                    "field": "process.command_line",
                    "value": "rundll32 comsvcs.dll MiniDump",
                    "explanation": "Vidage de LSASS",
                }
            ],
        }
    ],
    "response_actions": {
        "containment": ["Isoler le poste"],
        "eradication": [],
        "recovery": [],
        "detection_engineering": [],
    },
    "references": [{"type": "mitre", "id": "T1003.001", "title": "LSASS Memory"}],
}


def _walk_objects(node: Any, path: str = "$") -> list[tuple[str, dict[str, Any]]]:
    """Tous les sous-schémas de type objet, avec leur chemin."""
    found: list[tuple[str, dict[str, Any]]] = []
    if isinstance(node, dict):
        if node.get("type") == "object":
            found.append((path, node))
        for key, value in node.items():
            found.extend(_walk_objects(value, f"{path}.{key}"))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            found.extend(_walk_objects(value, f"{path}[{index}]"))
    return found


def test_strict_schema_requires_every_key_and_forbids_extras() -> None:
    schema = strict_json_schema()
    objects = _walk_objects(schema)
    assert len(objects) > 10
    for path, node in objects:
        assert node["additionalProperties"] is False, path
        assert sorted(node["required"]) == sorted(node["properties"]), path
    text = json.dumps(schema)
    assert "$ref" not in text
    assert "$defs" not in text
    assert '"default"' not in text


def test_schema_version_is_set() -> None:
    assert SCHEMA_VERSION == "2"


def test_references_come_before_response_actions() -> None:
    # Schéma v2 : gpt-oss omettait la dernière clé (references, souvent vide) ; elle passe
    # avant response_actions, qui devient la dernière.
    keys = list(strict_json_schema()["properties"])
    assert keys.index("references") < keys.index("response_actions")
    assert keys[-1] == "response_actions"
    assert strict_json_schema()["required"] == keys


def test_valid_example_parses() -> None:
    output = LLMOutput.model_validate(EXAMPLE)
    assert output.ttp_mapping[0].evidence[0].event_ref == "E017"
    assert output.triage.verdict == "TP"


def test_example_with_missing_field_is_rejected() -> None:
    broken = copy.deepcopy(EXAMPLE)
    del broken["scope"]
    with pytest.raises(ValueError, match="scope"):
        LLMOutput.model_validate(broken)


def _technique(tid: str, evidence: int) -> dict[str, Any]:
    return {
        "technique_id": tid,
        "technique": "",
        "tactic": "execution",
        "evidence": [
            {"event_ref": f"E{i:03d}", "field": "f", "value": "v", "explanation": ""}
            for i in range(1, evidence + 1)
        ],
    }


def test_clip_to_limits_reports_removed_items_per_field() -> None:
    data = copy.deepcopy(EXAMPLE)
    data["ttp_mapping"] = [_technique("T1059", 5)] + [
        _technique(f"T10{n:02d}", 1) for n in range(6)
    ]
    data["timeline"] = data["timeline"] * 12
    clipped, removed = clip_to_limits(LLMOutput.model_validate(data))
    assert removed == {"ttp_mapping": 2, "ttp_mapping.evidence": 2, "timeline": 2}
    assert len(clipped.ttp_mapping) == LIMITS["techniques"]
    assert len(clipped.ttp_mapping[0].evidence) == LIMITS["evidence"]
    assert len(clipped.timeline) == LIMITS["timeline"]


def test_clip_to_limits_counts_response_actions_per_category() -> None:
    data = copy.deepcopy(EXAMPLE)
    data["response_actions"]["containment"] = ["a"] * 6
    _, removed = clip_to_limits(LLMOutput.model_validate(data))
    assert removed == {"response_actions.containment": 2}


def test_output_within_limits_is_not_clipped() -> None:
    output = LLMOutput.model_validate(EXAMPLE)
    clipped, removed = clip_to_limits(output)
    assert removed == {}
    assert clipped == output


def test_kill_chain_phase_accepts_shortname_name_and_id() -> None:
    assert kill_chain_phase("credential-access") == "Exploitation"
    assert kill_chain_phase("Credential Access") == "Exploitation"
    assert kill_chain_phase("TA0006") == "Exploitation"
    assert kill_chain_phase("Command and Control") == "Command and Control"
    assert kill_chain_phase("stealth") == "Installation"
    assert kill_chain_phase("inconnue") is None


def test_kill_chain_covers_all_attack_20_1_tactics() -> None:
    if not ATTACK_BUNDLE.exists():
        pytest.skip("bundle ATT&CK 20.1 absent (make sources)")
    objects = json.loads(ATTACK_BUNDLE.read_text(encoding="utf-8"))["objects"]
    tactics = [
        o
        for o in objects
        if o.get("type") == "x-mitre-tactic"
        and not o.get("revoked")
        and not o.get("x_mitre_deprecated")
    ]
    assert len(tactics) == 15
    for tactic in tactics:
        tactic_id = next(
            r["external_id"]
            for r in tactic["external_references"]
            if r.get("source_name") == "mitre-attack"
        )
        for alias in (tactic["x_mitre_shortname"], tactic["name"], tactic_id):
            assert kill_chain_phase(alias) is not None, alias
    assert set(KILL_CHAIN) == {t["x_mitre_shortname"] for t in tactics}


def test_incident_report_wraps_output_and_computed_fields() -> None:
    report = IncidentReport(
        output=LLMOutput.model_validate(EXAMPLE),
        case_id=None,
        alert_source="Sigma : 2 règles déclenchées",
        mode="rag",
        model="openai/gpt-oss-20b",
        prompt_version="analysis-v1",
        kill_chain={"T1003.001": "Exploitation"},
        process_tree=[],
        verification={},
        metrics={},
        clipped={},
    )
    assert report.model_dump(mode="json")["output"]["triage"]["priority"] == "P2"


def test_kill_chain_accepts_pre_20_tactic_names() -> None:
    # gpt-oss emploie encore « Defense Evasion » (scindée en stealth / defense-impairment en 20.1).
    assert kill_chain_phase("Defense Evasion") == "Installation"
    assert kill_chain_phase("defense-evasion") == "Installation"
