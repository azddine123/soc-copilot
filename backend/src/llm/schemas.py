"""Schémas de sortie de l'analyse (cadrage § 5.9).

- ``LLMOutput`` est ce que le modèle génère, en JSON strict : tous les champs sont
  obligatoires, les listes peuvent être vides. Groq vérifie la sortie **après** la génération
  et rejette une sortie non conforme (cadrage § 4.3, D56).
- ``IncidentReport`` est ce qui est stocké et affiché : ``LLMOutput`` plus les champs calculés
  par le backend (Kill Chain, arbre des processus, vérification, mesures, écrêtage).

Le mode strict de Groq ne garantit pas ``maxItems`` : les limites de taille (``LIMITS``) sont
écrites dans le prompt, et ``clip_to_limits`` écrête en plus la sortie validée en comptant ce
qu'il retire, champ par champ, pour comparer les deux modes.
"""

import copy
import re
import uuid
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from src.storage.models import Severity, Verdict

# v2 (26/11/2026, D54) : ``references`` passe avant ``response_actions``. gpt-oss omettait la
# dernière clé du schéma (``references``, souvent vide) et Groq rejetait la sortie.
SCHEMA_VERSION = "2"

# Limites de taille données au modèle dans le prompt, puis appliquées par le backend.
LIMITS = {"techniques": 5, "evidence": 3, "timeline": 10, "actions": 4}


class Priority(StrEnum):
    """Priorité de traitement (P1 la plus urgente)."""

    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class Likelihood(StrEnum):
    """Vraisemblance d'une hypothèse, sur une échelle à trois niveaux (*mon choix*, § 5.9)."""

    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class ReferenceType(StrEnum):
    """Nature d'une référence citée par le modèle."""

    MITRE = "mitre"
    SIGMA = "sigma"
    PLAYBOOK = "playbook"
    URL = "url"
    OTHER = "other"


class _Strict(BaseModel):
    """Base des sous-modèles : toute clé inconnue est refusée, comme en mode strict."""

    model_config = ConfigDict(extra="forbid")


class Escalation(_Strict):
    """Faut-il escalader, et pourquoi."""

    required: bool
    reason: str


class Triage(_Strict):
    """Verdict, sévérité, priorité et confiance."""

    verdict: Verdict
    severity: Severity
    priority: Priority
    confidence_score: float = Field(ge=0.0, le=1.0, description="Confiance entre 0 et 1.")
    escalation: Escalation


class Scope(_Strict):
    """Machines et comptes touchés."""

    affected_hosts: list[str]
    affected_accounts: list[str]
    blast_radius: str


class Iocs(_Strict):
    """Indicateurs de compromission observés dans les logs."""

    ipv4: list[str]
    fqdn: list[str]
    file_hashes_sha256: list[str]
    urls: list[str]


class Ioa(_Strict):
    """Indicateur d'attaque : un comportement relié à une technique."""

    behavior: str
    related_ttp: str


class CommandLine(_Strict):
    """Ligne de commande observée, avec l'événement qui la contient (vérifiable)."""

    event_ref: str
    value: str


class Observables(_Strict):
    """Observables cités par le modèle."""

    command_lines: list[CommandLine]


class TimelineEntry(_Strict):
    """Une étape de la chronologie, rattachée à un événement du cas."""

    timestamp: str
    event_code: str
    event_ref: str
    action: str


class Hypothesis(_Strict):
    """Hypothèse d'attaque et sa vraisemblance."""

    hypothesis: str
    likelihood: Likelihood


class Evidence(_Strict):
    """Preuve : la valeur exacte d'un champ d'un événement du cas."""

    event_ref: str
    field: str
    value: str
    explanation: str


class TtpMapping(_Strict):
    """Technique ATT&CK identifiée, avec ses preuves."""

    technique_id: str
    technique: str
    tactic: str
    evidence: list[Evidence]


class ResponseActions(_Strict):
    """Actions de réponse recommandées, par catégorie."""

    containment: list[str]
    eradication: list[str]
    recovery: list[str]
    detection_engineering: list[str]


class Reference(_Strict):
    """Document cité : identifiant ATT&CK, règle Sigma, playbook ou URL."""

    type: ReferenceType
    id: str
    title: str


class LLMOutput(_Strict):
    """Sortie du modèle d'analyse, identique dans les deux modes."""

    triage: Triage
    executive_summary: str
    scope: Scope
    iocs: Iocs
    ioas: list[Ioa]
    observables: Observables
    timeline: list[TimelineEntry]
    attack_hypotheses: list[Hypothesis]
    ttp_mapping: list[TtpMapping]
    references: list[Reference]
    response_actions: ResponseActions


class IncidentReport(BaseModel):
    """Rapport stocké et affiché : la sortie du modèle et les champs calculés par le backend."""

    output: LLMOutput
    case_id: uuid.UUID | None
    alert_source: str
    mode: Literal["llm", "rag"]
    model: str
    prompt_version: str
    kill_chain: dict[str, str | None]  # technique → phase de la Cyber Kill Chain
    process_tree: list[dict[str, Any]]
    verification: dict[str, Any]
    metrics: dict[str, Any]
    clipped: dict[str, int]  # champ (chemin pointé) → éléments retirés par l'écrêtage
    # Graphe d'attaque (nœuds, arêtes, chemin principal), pour l'onglet « Graphe ».
    graph: dict[str, Any] = Field(default_factory=dict)


# --- Schéma au format strict de Groq --------------------------------------------------------

# Mots-clés gardés dans le schéma envoyé : les autres (titres, bornes numériques…) ne sont
# pas nécessaires au décodage contraint et ne sont pas tous acceptés en mode strict.
_KEPT_KEYWORDS = {"type", "properties", "required", "additionalProperties", "items", "enum"}


def _inline(node: Any, defs: dict[str, Any]) -> Any:  # noqa: ANN401 — JSON quelconque
    """Remplace chaque ``$ref`` par sa définition et ne garde que les mots-clés utiles."""
    if isinstance(node, list):
        return [_inline(item, defs) for item in node]
    if not isinstance(node, dict):
        return node
    if "$ref" in node:
        return _inline(copy.deepcopy(defs[node["$ref"].rsplit("/", 1)[-1]]), defs)
    result: dict[str, Any] = {}
    for key, value in node.items():
        if key == "properties":
            result[key] = {name: _inline(sub, defs) for name, sub in value.items()}
        elif key in _KEPT_KEYWORDS:
            result[key] = _inline(value, defs)
    if result.get("type") == "object":
        result["required"] = list(result.get("properties", {}))
        result["additionalProperties"] = False
    return result


def strict_json_schema() -> dict[str, Any]:
    """Schéma JSON de ``LLMOutput`` au format strict : sans ``$ref`` ni valeur par défaut.

    Chaque objet exige toutes ses clés et refuse les autres (``additionalProperties: false``).
    """
    schema = LLMOutput.model_json_schema()
    return _inline(schema, schema.get("$defs", {}))


# --- Écrêtage --------------------------------------------------------------------------------


def clip_to_limits(output: LLMOutput) -> tuple[LLMOutput, dict[str, int]]:
    """Applique ``LIMITS`` à une sortie validée.

    Returns:
        La sortie écrêtée (copie) et le nombre d'éléments retirés par champ, avec un chemin
        pointé (``ttp_mapping``, ``ttp_mapping.evidence``, ``timeline``,
        ``response_actions.containment``…). Un champ non écrêté est absent du dictionnaire.
    """
    clipped = output.model_copy(deep=True)
    removed: dict[str, int] = {}

    def keep(items: list[Any], limit: int, path: str) -> list[Any]:
        if len(items) > limit:
            removed[path] = removed.get(path, 0) + len(items) - limit
        return items[:limit]

    clipped.ttp_mapping = keep(clipped.ttp_mapping, LIMITS["techniques"], "ttp_mapping")
    for technique in clipped.ttp_mapping:
        technique.evidence = keep(technique.evidence, LIMITS["evidence"], "ttp_mapping.evidence")
    clipped.timeline = keep(clipped.timeline, LIMITS["timeline"], "timeline")
    actions = clipped.response_actions
    for category in ResponseActions.model_fields:
        items = getattr(actions, category)
        setattr(actions, category, keep(items, LIMITS["actions"], f"response_actions.{category}"))
    return clipped, removed


# --- Correspondance tactique ATT&CK → Cyber Kill Chain (cadrage § 5.9.1) -------------------

# Convention du projet, documentée et justifiée ligne par ligne dans le cadrage § 5.9.1 :
# elle ne sert qu'à l'affichage, jamais à une métrique.
KILL_CHAIN: dict[str, str] = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Weaponization",
    "initial-access": "Delivery",
    "execution": "Exploitation",
    "privilege-escalation": "Exploitation",
    "credential-access": "Exploitation",
    "persistence": "Installation",
    "stealth": "Installation",
    "defense-impairment": "Installation",
    "command-and-control": "Command and Control",
    "discovery": "Actions on Objectives",
    "lateral-movement": "Actions on Objectives",
    "collection": "Actions on Objectives",
    "exfiltration": "Actions on Objectives",
    "impact": "Actions on Objectives",
}
# Nom d'avant ATT&CK 20.1, encore employé par les modèles : scindé depuis en stealth et
# defense-impairment, tous deux rangés en Installation.
_LEGACY_TACTICS = {"defense-evasion": "Installation"}

# Identifiants des tactiques d'ATT&CK 20.1 (bundle figé), pour accepter « TA0006 ».
TACTIC_IDS: dict[str, str] = {
    "TA0043": "reconnaissance",
    "TA0042": "resource-development",
    "TA0001": "initial-access",
    "TA0002": "execution",
    "TA0003": "persistence",
    "TA0004": "privilege-escalation",
    "TA0005": "stealth",
    "TA0112": "defense-impairment",
    "TA0006": "credential-access",
    "TA0007": "discovery",
    "TA0008": "lateral-movement",
    "TA0009": "collection",
    "TA0011": "command-and-control",
    "TA0010": "exfiltration",
    "TA0040": "impact",
}


def kill_chain_phase(tactic: str) -> str | None:
    """Phase de la Cyber Kill Chain d'une tactique ATT&CK, ou ``None`` si elle est inconnue.

    Accepte le nom court (``credential-access``), le nom affiché (``Credential Access``) ou
    l'identifiant (``TA0006``).
    """
    cleaned = tactic.strip()
    shortname = TACTIC_IDS.get(cleaned.upper())
    if shortname is None:
        shortname = re.sub(r"[\s_]+", "-", cleaned.lower())
    return KILL_CHAIN.get(shortname) or _LEGACY_TACTICS.get(shortname)
