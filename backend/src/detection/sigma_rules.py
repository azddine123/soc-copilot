"""Sélection des règles Sigma Windows dans l'archive de la release figée.

Un seul filtre, partagé par la conversion en SQL (``scripts/build_sigma_ruleset.py``) et par la
base de connaissances (``src.knowledge.loader``) : les deux voient exactement les mêmes règles.
Ne dépend que de PyYAML (pas de pySigma), donc utilisable partout.
"""

import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

KEPT_STATUSES = frozenset({"stable", "test", "experimental"})
WINDOWS_PREFIX = "rules/windows/"


@dataclass(frozen=True)
class SigmaRuleFile:
    """Une règle retenue : chemin dans l'archive, texte YAML brut et contenu lu."""

    path: str
    text: str
    rule: dict[str, Any]


def read_windows_rules(archive_path: Path) -> list[SigmaRuleFile]:
    """Règles de ``rules/windows/`` dont le statut est utilisable, dans l'ordre de l'archive."""
    selected: list[SigmaRuleFile] = []
    with zipfile.ZipFile(archive_path) as archive:
        for name in archive.namelist():
            if WINDOWS_PREFIX not in name or not name.endswith(".yml"):
                continue
            text = archive.read(name).decode("utf-8")
            rule = yaml.safe_load(text) or {}
            if rule.get("status", "") in KEPT_STATUSES:
                selected.append(SigmaRuleFile(path=name, text=text, rule=rule))
    return selected
