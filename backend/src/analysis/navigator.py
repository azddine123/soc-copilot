"""Export d'un rapport en couche ATT&CK Navigator (format de couche 4.5)."""

from typing import Any

from src.llm.schemas import LLMOutput

LAYER_FORMAT = "4.5"
VERIFIED = {"verified", "verified_normalized"}


def navigator_layer(
    output: LLMOutput,
    *,
    name: str,
    attack_version: str,
    verification: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Couche Navigator : une technique par identifiant, score = preuves vérifiées.

    Args:
        output: sortie du modèle (``ttp_mapping``).
        name: nom de la couche.
        attack_version: version figée d'ATT&CK (``knowledge.attack_version``, ex. « 20.1 »).
        verification: vérification stockée du rapport ; sans elle, les scores valent 0.
    """
    verified: dict[str, int] = {}
    for item in (verification or {}).get("evidence", []):
        technique = item.get("technique_id")
        if technique and item.get("status") in VERIFIED:
            verified[technique] = verified.get(technique, 0) + 1
    techniques: dict[str, dict[str, Any]] = {}
    for mapping in output.ttp_mapping:
        if mapping.technique_id in techniques:
            continue
        techniques[mapping.technique_id] = {
            "techniqueID": mapping.technique_id,
            "tactic": mapping.tactic,
            "comment": mapping.technique,
            "score": verified.get(mapping.technique_id, 0),
            "enabled": True,
        }
    return {
        "name": name,
        "domain": "enterprise-attack",
        "versions": {"attack": attack_version.split(".")[0], "layer": LAYER_FORMAT},
        "description": "Techniques citées par soc-copilot ; score = preuves vérifiées.",
        "techniques": list(techniques.values()),
        "gradient": {"colors": ["#ffe766", "#ff6666"], "minValue": 0, "maxValue": 3},
    }
