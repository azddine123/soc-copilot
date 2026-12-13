"""Vérité terrain des corpus d'évaluation (cadrage § 6.1).

- **C1 Mordor** : techniques et tactiques déclarées dans les métadonnées de chaque dataset
  (``attack_mappings``), au niveau du dataset. Les identifiants révoqués sont remappés vers la
  version figée d'ATT&CK ; les labels d'origine restent dans ``raw_labels``.
- **C2 EVTX-ATTACK-SAMPLES** : la tactique est donnée par le dossier du fichier ; les
  techniques viennent d'une annotation manuelle validée (``evtx_annotation.csv``). Les cas
  « incertain » restent évalués au niveau tactique seulement.
- **C3 bénins** : fenêtres de 5 min du bruit de fond Mordor validées à la main
  (``benign_candidates.csv``, colonne ``validated``) ; verdict attendu FP ou BTP.

Rien de ce module n'est jamais envoyé au LLM.
"""

import csv
import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from src.knowledge.attack import AttackCatalog

EVTX_TACTICS = {
    "Command and Control": "TA0011",
    "Credential Access": "TA0006",
    "Defense Evasion": "TA0005",
    "Discovery": "TA0007",
    "Execution": "TA0002",
    "Lateral Movement": "TA0008",
    "Persistence": "TA0003",
    "Privilege Escalation": "TA0004",
}
_DATASETS_MARKER = "/datasets/"
EVTX_DECISIONS = ("accepte", "corrige", "incertain")
BENIGN_ACCEPTED_VERDICTS = ["FP", "BTP"]
_LIST_COLUMNS = ("files", "techniques", "tactics")
# Identifiant ATT&CK écrit dans un journal (outil de simulation : PurpleSharp, Atomic Red Team).
# Le « T » ne doit pas suivre une lettre ou un chiffre (empreintes, GUID).
_ATTACK_ID_IN_TEXT = re.compile(r"(?<![A-Za-z0-9])T\d{4}(?:\.\d{3})?(?!\d)")


@dataclass
class GroundTruthCase:
    """Un cas d'évaluation et ce qu'on attend du copilote."""

    corpus: str
    source_ref: str
    files: list[str]
    techniques: list[str]
    tactics: list[str]
    expected_verdict: str | None
    annotation_source: str
    raw_labels: dict[str, Any] = field(default_factory=dict)


def exceeds_event_limit(total: int, limit: int) -> str | None:
    """Raison d'exclure un cas trop gros pour l'import (même règle que ``prepare_case``)."""
    return f"{total} événements, au-delà de la limite de {limit}" if total > limit else None


def simulation_artifacts(lines: list[str]) -> list[str]:
    """Identifiants ATT&CK présents dans les lignes envoyées au LLM (handoff 4b § 5.5).

    Ces cas « donnent la réponse » aux deux modes : ils restent évalués, et les métriques
    sont publiées avec et sans eux.
    """
    return sorted({match.group(0) for line in lines for match in _ATTACK_ID_IN_TEXT.finditer(line)})


def _unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def mordor_case(metadata: dict[str, Any], catalog: AttackCatalog) -> GroundTruthCase | None:
    """Cas C1 à partir des métadonnées YAML d'un dataset Mordor ; ``None`` sans logs d'hôte.

    Les chemins des fichiers sont relatifs à ``data/raw/`` (``mordor/atomic/windows/…``).
    """
    hosts = [f["link"] for f in metadata.get("files") or [] if f.get("type") == "Host"]
    if "Windows" not in (metadata.get("platform") or []) or not hosts:
        return None
    techniques: list[str] = []
    tactics: list[str] = []
    for mapping in metadata.get("attack_mappings") or []:
        technique = str(mapping.get("technique") or "")
        sub = mapping.get("sub-technique")
        label = f"{technique}.{sub}" if sub else technique
        remapped = catalog.remap(label) if label else None
        if remapped:
            techniques.append(remapped)
        tactics.extend(str(t) for t in mapping.get("tactics") or [])
    return GroundTruthCase(
        corpus="mordor",
        source_ref=str(metadata["id"]),
        files=["mordor/" + link.split(_DATASETS_MARKER, 1)[1] for link in hosts],
        techniques=_unique(techniques),
        tactics=_unique(tactics),
        expected_verdict="TP",
        annotation_source="dataset",
        raw_labels={
            "title": metadata.get("title"),
            "attack_mappings": metadata.get("attack_mappings"),
        },
    )


def evtx_cases(evtx_dir: Path) -> list[GroundTruthCase]:
    """Cas C2 : un par fichier EVTX rangé dans un dossier de tactique connu."""
    cases = []
    for path in sorted(evtx_dir.rglob("*.evtx")):
        relative = path.relative_to(evtx_dir)
        tactic = EVTX_TACTICS.get(relative.parts[0]) if len(relative.parts) > 1 else None
        if tactic is None:
            continue
        cases.append(
            GroundTruthCase(
                corpus="evtx",
                source_ref=relative.as_posix(),
                files=[f"evtx/{relative.as_posix()}"],
                techniques=[],
                tactics=[tactic],
                expected_verdict="TP",
                annotation_source="dataset",
                raw_labels={"folder": relative.parts[0]},
            )
        )
    return cases


@dataclass
class AnnotationReport:
    """Bilan de la fusion des annotations EVTX : décisions, remappages, ID écartés."""

    decisions: dict[str, int] = field(default_factory=dict)
    remapped: list[tuple[str, str, str]] = field(default_factory=list)  # (cas, ancien, nouveau)
    unknown: list[tuple[str, str]] = field(default_factory=list)  # (cas, ID inexistant)


def _split_ids(value: str) -> list[str]:
    return [item.strip().upper() for item in value.split("|") if item.strip()]


def apply_evtx_annotations(
    cases: list[GroundTruthCase], rows: list[dict[str, str]], catalog: AttackCatalog
) -> tuple[list[GroundTruthCase], AnnotationReport]:
    """Reporte les décisions de ``evtx_annotation.csv`` sur les cas C2.

    - ``accepte`` : techniques suggérées ; ``corrige`` : colonne ``validated_techniques`` ;
    - ``incertain`` : aucune technique (évaluation au niveau tactique seulement) ;
    - décision vide : cas inchangé.

    Chaque identifiant est vérifié contre la version figée d'ATT&CK : un ID révoqué est
    remplacé par son successeur, un ID obsolète ou inexistant est écarté et signalé.

    Raises:
        ValueError: décision inconnue, ``corrige`` sans technique, ou fichier absent de C2.
    """
    report = AnnotationReport()
    by_ref = {case.source_ref: case for case in cases}
    updated: dict[str, GroundTruthCase] = {}
    for row in rows:
        decision = row.get("decision", "").strip().lower()
        if not decision:
            continue
        source_ref = row["source_ref"]
        if decision not in EVTX_DECISIONS:
            raise ValueError(f"{source_ref} : décision « {decision} » inconnue {EVTX_DECISIONS}")
        if source_ref not in by_ref:
            raise ValueError(f"{source_ref} : fichier inconnu du corpus C2")
        suggested = _split_ids(row.get("suggested_techniques", ""))
        validated = _split_ids(row.get("validated_techniques", ""))
        if decision == "corrige" and not validated:
            raise ValueError(f"{source_ref} : « corrige » sans validated_techniques")
        chosen = {"accepte": suggested, "corrige": validated, "incertain": []}[decision]
        techniques: list[str] = []
        for technique_id in chosen:
            current = catalog.remap(technique_id)
            if current is None:
                report.unknown.append((source_ref, technique_id))
                continue
            if current != technique_id:
                report.remapped.append((source_ref, technique_id, current))
            techniques.append(current)
        case = by_ref[source_ref]
        updated[source_ref] = replace(
            case,
            techniques=_unique(techniques),
            annotation_source="dataset" if decision == "incertain" else "manual",
            raw_labels={
                **case.raw_labels,
                "annotation": {
                    "decision": decision,
                    "suggested": suggested,
                    "validated": validated,
                },
            },
        )
    report.decisions = dict(
        Counter(case.raw_labels["annotation"]["decision"] for case in updated.values())
    )
    return [updated.get(case.source_ref, case) for case in cases], report


def benign_cases(
    rows: list[dict[str, str]], mordor: list[GroundTruthCase], *, window_seconds: int
) -> list[GroundTruthCase]:
    """Cas C3 : fenêtres de ``benign_candidates.csv`` marquées « oui ».

    Le cas pointe vers les fichiers du dataset Mordor d'origine ; l'hôte et la fenêtre sont
    dans ``raw_labels`` pour n'en extraire que les événements concernés.

    Raises:
        ValueError: valeur de ``validated`` autre que oui, non ou vide, ou dataset inconnu.
    """
    files_by_dataset = {case.source_ref: case.files for case in mordor}
    cases = []
    for row in rows:
        validated = row.get("validated", "").strip().lower()
        if validated not in {"oui", "non", ""}:
            raise ValueError(f"{row['source_ref']} : validated = « {validated} » (oui ou non)")
        if validated != "oui":
            continue
        dataset = row["source_ref"]
        if dataset not in files_by_dataset:
            raise ValueError(f"{dataset} : dataset absent du corpus Mordor (C1)")
        cases.append(
            GroundTruthCase(
                corpus="benign",
                source_ref=f"{dataset}/{row['host']}/{row['window_start']}",
                files=list(files_by_dataset[dataset]),
                techniques=[],
                tactics=[],
                expected_verdict="BTP",
                annotation_source="manual",
                raw_labels={
                    "dataset": dataset,
                    "host": row["host"],
                    "window_start": row["window_start"],
                    "window_seconds": window_seconds,
                    "accepted_verdicts": list(BENIGN_ACCEPTED_VERDICTS),
                    "tools": row.get("tools", ""),
                },
            )
        )
    return cases


def write_csv(cases: list[GroundTruthCase], path: Path) -> None:
    """Écrit la vérité terrain (listes séparées par « | », labels bruts en JSON)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(asdict(cases[0]) if cases else []))
        writer.writeheader()
        for case in cases:
            row = asdict(case)
            for column in _LIST_COLUMNS:
                row[column] = "|".join(row[column])
            row["raw_labels"] = json.dumps(row["raw_labels"], ensure_ascii=False)
            writer.writerow(row)


def read_csv(path: Path) -> list[GroundTruthCase]:
    """Relit un fichier écrit par ``write_csv``."""
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    cases = []
    for row in rows:
        for column in _LIST_COLUMNS:
            row[column] = [v for v in row[column].split("|") if v]
        row["raw_labels"] = json.loads(row["raw_labels"] or "{}")
        row["expected_verdict"] = row["expected_verdict"] or None
        cases.append(GroundTruthCase(**row))
    return cases


def stratified_sample(rows: list[dict[str, str]], key: str, size: int) -> list[dict[str, str]]:
    """Échantillon stratifié déterministe (C2 : annotation de 50 fichiers par tactique).

    Allocation proportionnelle par la méthode des plus forts restes, au moins un élément par
    strate ; dans chaque strate, tirage par l'empreinte SHA-256 de ``source_ref`` (stable,
    sans graine aléatoire à conserver).
    """
    groups: defaultdict[str, list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        groups[row[key]].append(row)
    if size >= len(rows):
        return sorted(rows, key=lambda r: (r[key], r["source_ref"]))
    exact = {g: size * len(members) / len(rows) for g, members in groups.items()}
    quotas = {g: max(1, int(value)) for g, value in exact.items()}
    by_remainder = sorted(groups, key=lambda g: (-(exact[g] - int(exact[g])), g))
    for group in by_remainder[: max(0, size - sum(quotas.values()))]:
        quotas[group] += 1

    def fingerprint(row: dict[str, str]) -> str:
        return hashlib.sha256(row["source_ref"].encode()).hexdigest()

    picked = [
        row
        for group, members in groups.items()
        for row in sorted(members, key=fingerprint)[: quotas[group]]
    ]
    return sorted(picked, key=lambda r: (r[key], r["source_ref"]))


def benign_window_allowed(
    host: str,
    start: datetime,
    end: datetime,
    detections_by_host: dict[str, list[datetime]],
    margin_seconds: int = 1800,
) -> bool:
    """Règle des cas bénins (C3) : hôte non impliqué, ou fenêtre à 30 min de toute détection."""
    for moment in detections_by_host.get(host, []):
        if start <= moment <= end:
            return False
        if min(abs((moment - start).total_seconds()), abs((moment - end).total_seconds())) < (
            margin_seconds
        ):
            return False
    return True
