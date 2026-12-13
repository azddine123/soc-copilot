"""Scénario de démo de la soutenance (cadrage § 8, Phase 7 ; D34 : rejouable depuis le cache).

Le scénario est décrit dans ``data/demo/scenario.json`` ; ses fichiers de journaux sont
versionnés à côté. ``scripts/demo.py`` s'en sert pour préparer un cas neuf et préchauffer le
cache, à travers l'API, exactement comme le fera l'interface pendant la démo.
"""

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.core.config import Settings


@dataclass(frozen=True)
class DemoQuestion:
    """Question de suivi posée pendant la démo, à recopier telle quelle."""

    mode: str
    question: str


@dataclass(frozen=True)
class DemoScenario:
    """Titre du cas, histoire racontée au jury, fichiers et questions."""

    title: str
    story: str
    paths: list[Path]
    questions: list[DemoQuestion]


def demo_dir(settings: Settings) -> Path:
    """Dossier versionné du scénario de démo."""
    return settings.paths.data_dir / "demo"


def load_scenario(settings: Settings) -> DemoScenario:
    """Lit ``data/demo/scenario.json``."""
    folder = demo_dir(settings)
    raw = json.loads((folder / "scenario.json").read_text(encoding="utf-8"))
    return DemoScenario(
        title=raw["title"],
        story=raw["story"],
        paths=[folder / name for name in raw["files"]],
        questions=[DemoQuestion(**q) for q in raw.get("questions", [])],
    )


def parse_sse(lines: Iterable[str]) -> Iterator[tuple[str, Any]]:
    """Événements ``(nom, données JSON)`` d'un flux SSE, ligne par ligne."""
    name, data = "message", []
    for line in lines:
        if line == "":
            if data:
                yield name, json.loads("\n".join(data))
            name, data = "message", []
        elif line.startswith(":"):
            continue
        elif line.startswith("event:"):
            name = line[6:].strip()
        elif line.startswith("data:"):
            data.append(line[5:].removeprefix(" "))
    if data:
        yield name, json.loads("\n".join(data))
