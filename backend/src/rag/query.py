"""Requête de recherche documentaire, construite à partir des événements sélectionnés (§ 5.6).

La requête n'est pas le JSON brut : c'est un texte court qui décrit le comportement observé.
Elle part des **mêmes vues compactes** que le prompt (donc, si l'anonymisation est active, des
vues déjà anonymisées) et ne contient jamais de titre de règle, de tag ATT&CK ni de nom de
fichier importé (D11, D29). On en extrait, dédoublonnés et dans l'ordre d'apparition :

- les exécutables ;
- les lignes de commande ;
- les couples parent → enfant ;
- les destinations réseau ;
- les clés de registre ;
- les EventID notables (canal et code).

La sortie est déterministe et tronquée à ``max_tokens``.
"""

import json
from collections.abc import Callable

from src.core.tokens import truncate_to_tokens
from src.detection.selector import HIGH_VALUE_EVENTS
from src.ingestion.compact import TRUNCATION_MARK

VALUE_MAX_CHARS = 300  # une ligne de commande géante ne doit pas occuper toute la requête
_EXECUTABLE_FIELDS = (
    "Image",
    "ParentImage",
    "OriginalFileName",
    "ImageLoaded",
    "NewProcessName",  # Security 4688
    "ParentProcessName",
)
_CHANNEL_NAMES = {"Microsoft-Windows-Sysmon/Operational": "Sysmon"}
_NOTABLE_EVENTS = frozenset(HIGH_VALUE_EVENTS)
# Repli quand aucune catégorie n'a rien donné : ces clés ne décrivent pas le comportement
# (contexte, comptes) et ne vont jamais dans la requête.
_NOT_DESCRIPTIVE = frozenset(
    {
        "ref",
        "time",
        "host",
        "channel",
        "event_id",
        "repeated",
        "User",
        "SubjectUserName",
        "TargetUserName",
        "WorkstationName",
        "IpAddress",
        "SourceIp",
    }
)


def _basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


def _clean(value: str) -> str:
    return value.removesuffix(TRUNCATION_MARK).strip()[:VALUE_MAX_CHARS]


def _parent_child(view: dict[str, str]) -> str | None:
    parent = view.get("ParentImage") or view.get("ParentProcessName")
    child = view.get("Image") or view.get("NewProcessName")
    if parent and child:
        return f"{_basename(_clean(parent))} -> {_basename(_clean(child))}"
    return None


def _destination(view: dict[str, str]) -> str | None:
    ip = view.get("DestinationIp")
    if not ip:
        return None
    port = view.get("DestinationPort")
    return f"{ip}:{port}" if port else ip


def _event(view: dict[str, str]) -> str | None:
    channel, code = view.get("channel", ""), view.get("event_id", "")
    if (channel, code) not in _NOTABLE_EVENTS:
        return None
    return f"{_CHANNEL_NAMES.get(channel, channel)} {code}"


# Catégories de la requête, dans l'ordre d'affichage, et leur extraction depuis une vue.
_CATEGORIES: tuple[tuple[str, Callable[[dict[str, str]], list[str | None]]], ...] = (
    ("Executables", lambda v: [v.get(name) for name in _EXECUTABLE_FIELDS]),
    ("Command lines", lambda v: [v.get("CommandLine")]),
    ("Process tree", lambda v: [_parent_child(v)]),
    (
        "Network",
        lambda v: [_destination(v), v.get("DestinationHostname"), v.get("QueryName")],
    ),
    ("Registry", lambda v: [v.get("TargetObject")]),
    ("Events", lambda v: [_event(v)]),
)


def build_query(lines: list[str], *, max_tokens: int) -> str:
    """Texte de la requête d'embedding, à partir des lignes compactes du prompt.

    Args:
        lines: vues compactes des événements sélectionnés (une ligne JSON chacune).
        max_tokens: taille maximale de la requête (``rag.query_max_tokens``).

    Returns:
        Une ligne par catégorie non vide (``Executables: a | b``), tronquée à ``max_tokens``.
    """
    views: list[dict[str, str]] = []
    for line in lines:
        try:
            view = json.loads(line)
        except ValueError:
            continue
        if isinstance(view, dict):
            views.append({str(k): str(v) for k, v in view.items()})

    rendered: list[str] = []
    for label, extract in _CATEGORIES:
        values: dict[str, None] = {}  # dictionnaire : dédoublonnage dans l'ordre d'apparition
        for view in views:
            for value in extract(view):
                if value and (cleaned := _clean(value)):
                    values.setdefault(cleaned, None)
        if values:
            rendered.append(f"{label}: {' | '.join(values)}")
    if not rendered and views:  # repli : types d’événements et autres valeurs descriptives
        types: dict[str, None] = {}
        details: dict[str, None] = {}
        for view in views:
            channel = view.get("channel", "")
            types.setdefault(
                f"{_CHANNEL_NAMES.get(channel, channel)} {view.get('event_id', '')}".strip(), None
            )
            for key, value in view.items():
                if key not in _NOT_DESCRIPTIVE and (cleaned := _clean(value)):
                    details.setdefault(cleaned, None)
        rendered = [f"Events: {' | '.join(t for t in types if t)}"]
        if details:
            rendered.append(f"Details: {' | '.join(details)}")
    return truncate_to_tokens("\n".join(rendered), max_tokens)
