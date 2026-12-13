"""Moteur de détection Sigma : la couche « SIEM » du copilote (cadrage § 4.1, option A).

Les règles Sigma sont converties une fois en SQL par ``sigma_compiler`` (pySigma, outil de
préparation). Ce module se contente d'exécuter ce SQL : les événements d'un cas sont chargés
dans une table SQLite en mémoire, puis chaque requête renvoie les lignes qui correspondent.

Choix qui collent à la sémantique de Sigma :

- colonnes ``TEXT COLLATE NOCASE`` : les comparaisons ignorent la casse (Mordor écrit parfois
  ``security``) et ``EventID=1`` correspond à la chaîne ``"1"`` ;
- une règle qui cite un champ absent du cas ne correspond simplement à rien.
"""

import json
import logging
import re
import sqlite3
from collections import Counter
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)

LEVEL_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
_SQLITE_MAX_COLUMNS = 1900  # marge sous la limite par défaut de SQLite (2000)
_SELECT_ALL = re.compile(r"^\s*SELECT \* FROM logs", re.IGNORECASE)


@dataclass(frozen=True)
class CompiledRule:
    """Une règle Sigma et ses requêtes SQL (une par pipeline qui a pu la convertir)."""

    rule_id: str
    title: str
    level: str
    status: str
    tags: list[str]
    queries: list[str]


@dataclass
class CompiledRuleset:
    """Ensemble de règles converties, avec la release Sigma d'origine et des statistiques."""

    release: str
    rules: list[CompiledRule]
    stats: dict[str, int] = field(default_factory=dict)

    def save(self, path: Path) -> None:
        """Écrit le jeu de règles en JSON."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(asdict(self), ensure_ascii=False), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "CompiledRuleset":
        """Relit un jeu de règles écrit par ``save``."""
        data = json.loads(path.read_text(encoding="utf-8"))
        rules = [CompiledRule(**rule) for rule in data["rules"]]
        return cls(release=data["release"], rules=rules, stats=data.get("stats", {}))


@dataclass(frozen=True)
class Detection:
    """Une règle déclenchée et les indices des événements qui la déclenchent."""

    rule_id: str
    title: str
    level: str
    tags: list[str]
    rows: list[int]


@lru_cache(maxsize=4096)
def _compiled(pattern: str) -> re.Pattern[str] | None:
    try:
        return re.compile(pattern)
    except re.error:
        return None


def _regexp(pattern: str, value: str | None) -> bool:
    """Fonction ``REGEXP`` de SQLite (absente par défaut) pour les règles en ``|re``."""
    compiled = _compiled(pattern)
    return value is not None and compiled is not None and compiled.search(value) is not None


def _quote(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _load_table(records: list[dict[str, str]]) -> sqlite3.Connection:
    """Table ``logs`` : une colonne par champ (clés fusionnées sans tenir compte de la casse)."""
    frequency: Counter[str] = Counter()
    canonical: dict[str, str] = {}
    for record in records:
        for key in record:
            canonical.setdefault(key.lower(), key)
            frequency[key.lower()] += 1
    kept = [key for key, _ in frequency.most_common(_SQLITE_MAX_COLUMNS)]
    columns = [canonical[key] for key in kept]
    position = {key: index for index, key in enumerate(kept)}

    connection = sqlite3.connect(":memory:")
    connection.create_function("REGEXP", 2, _regexp, deterministic=True)
    definitions = ", ".join(f"{_quote(c)} TEXT COLLATE NOCASE" for c in columns)
    connection.execute(f"CREATE TABLE logs (_row INTEGER PRIMARY KEY, {definitions})")
    placeholders = ", ".join("?" for _ in range(len(columns) + 1))
    rows = []
    for index, record in enumerate(records):
        values: list[str | None] = [None] * len(columns)
        for key, value in record.items():
            slot = position.get(key.lower())
            if slot is not None and values[slot] in (None, ""):
                values[slot] = value
        rows.append([index, *values])
    connection.executemany(f"INSERT INTO logs VALUES ({placeholders})", rows)  # noqa: S608
    return connection


def run_rules(ruleset: CompiledRuleset, records: list[dict[str, str]]) -> list[Detection]:
    """Exécute toutes les règles sur les événements d'un cas.

    Args:
        ruleset: règles converties en SQL.
        records: champs Windows des événements, dans l'ordre du cas.

    Returns:
        Les règles déclenchées, du niveau le plus élevé au plus faible, chacune avec les
        indices (dans ``records``) des événements correspondants.
    """
    if not records:
        return []
    connection = _load_table(records)
    detections: list[Detection] = []
    try:
        for rule in ruleset.rules:
            matched: set[int] = set()
            for query in rule.queries:
                sql = _SELECT_ALL.sub("SELECT _row FROM logs", query, count=1)
                try:
                    matched.update(row[0] for row in connection.execute(sql))
                except sqlite3.OperationalError as exc:
                    if "no such column" not in str(exc):
                        logger.warning("Règle %s ignorée : %s", rule.rule_id, exc)
            if matched:
                detections.append(
                    Detection(rule.rule_id, rule.title, rule.level, rule.tags, sorted(matched))
                )
    finally:
        connection.close()
    detections.sort(key=lambda d: (-LEVEL_ORDER.get(d.level, 0), d.rule_id))
    return detections
