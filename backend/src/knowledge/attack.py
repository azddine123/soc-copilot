"""Catalogue MITRE ATT&CK lu depuis le bundle STIX officiel (version figée dans settings.yaml).

Sert à valider et remapper les identifiants de la vérité terrain (cadrage § 4 : les labels
Mordor datent de 2019-2020) et, plus tard, à vérifier les références citées par le LLM.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_MAX_REVOCATION_HOPS = 10


@dataclass(frozen=True)
class Technique:
    """Technique ou sous-technique ATT&CK."""

    technique_id: str
    name: str
    tactics: tuple[str, ...]
    deprecated: bool
    revoked: bool


def _attack_id(obj: dict[str, Any]) -> str | None:
    for reference in obj.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            return reference.get("external_id")
    return None


class AttackCatalog:
    """Index des techniques, des tactiques et des révocations d'une version d'ATT&CK."""

    def __init__(
        self,
        techniques: dict[str, Technique],
        revoked_by: dict[str, str],
        tactic_ids: dict[str, str],
    ) -> None:
        self._techniques = techniques
        self._revoked_by = revoked_by
        self._tactic_ids = tactic_ids

    @classmethod
    def from_stix(cls, path: Path) -> "AttackCatalog":
        """Construit le catalogue depuis ``enterprise-attack-<version>.json``."""
        objects = json.loads(path.read_text(encoding="utf-8"))["objects"]
        stix_to_id: dict[str, str] = {}
        techniques: dict[str, Technique] = {}
        tactic_ids: dict[str, str] = {}
        for obj in objects:
            attack_id = _attack_id(obj)
            if obj.get("type") == "attack-pattern" and attack_id:
                stix_to_id[obj["id"]] = attack_id
                techniques[attack_id] = Technique(
                    technique_id=attack_id,
                    name=obj.get("name", ""),
                    tactics=tuple(
                        phase["phase_name"]
                        for phase in obj.get("kill_chain_phases", [])
                        if phase.get("kill_chain_name") == "mitre-attack"
                    ),
                    deprecated=bool(obj.get("x_mitre_deprecated")),
                    revoked=bool(obj.get("revoked")),
                )
            elif obj.get("type") == "x-mitre-tactic" and attack_id:
                tactic_ids[obj["x_mitre_shortname"]] = attack_id
        revoked_by = {
            stix_to_id[obj["source_ref"]]: stix_to_id[obj["target_ref"]]
            for obj in objects
            if obj.get("type") == "relationship"
            and obj.get("relationship_type") == "revoked-by"
            and obj.get("source_ref") in stix_to_id
            and obj.get("target_ref") in stix_to_id
        }
        return cls(techniques, revoked_by, tactic_ids)

    def exists(self, technique_id: str) -> bool:
        """Vrai si la technique existe, n'est ni révoquée ni obsolète."""
        technique = self._techniques.get(technique_id)
        return technique is not None and not (technique.revoked or technique.deprecated)

    def remap(self, technique_id: str) -> str | None:
        """Identifiant actuel : suit les révocations ; ``None`` si obsolète ou inconnu."""
        current = technique_id
        for _ in range(_MAX_REVOCATION_HOPS):
            if self.exists(current):
                return current
            if current not in self._revoked_by:
                return None
            current = self._revoked_by[current]
        return None

    def tactics(self, technique_id: str) -> list[str]:
        """Tactiques de la technique (noms courts, ex. ``credential-access``)."""
        technique = self._techniques.get(technique_id)
        return list(technique.tactics) if technique else []

    def tactic_id(self, shortname: str) -> str | None:
        """Identifiant d'une tactique (``credential-access`` → ``TA0006``)."""
        return self._tactic_ids.get(shortname)

    def name(self, technique_id: str) -> str:
        """Nom de la technique, ou chaîne vide si elle est inconnue."""
        technique = self._techniques.get(technique_id)
        return technique.name if technique else ""
