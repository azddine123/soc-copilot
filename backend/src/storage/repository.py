"""Écriture des données en base : cas importés (les autres entités viendront avec leurs phases)."""

import uuid
from typing import Literal

from sqlalchemy import insert
from sqlalchemy.orm import Session

from src.detection.selector import selection_fingerprint
from src.pipeline.case_import import PreparedCase
from src.storage.models import Alert, CaseOrigin, Conversation, Event, SigmaLevel, SourceFile


def _clip(value: str | None, size: int) -> str | None:
    return value[:size] if value else None


def save_case(
    session: Session,
    prepared: PreparedCase,
    *,
    title: str,
    origin: CaseOrigin,
    persist: Literal["all", "selected"] = "all",
) -> uuid.UUID:
    """Enregistre un cas préparé : conversation, fichiers, événements, détections.

    Args:
        session: session ouverte ; l'appelant valide la transaction.
        prepared: cas issu de ``prepare_case``.
        title: titre du cas (barre latérale).
        origin: interface, évaluation ou démo.
        persist: ``all`` garde tous les événements (import interactif) ; ``selected`` ne
            garde que ceux envoyés au LLM (évaluation : le résumé du cas reste complet).

    Returns:
        L'identifiant de la conversation créée.
    """
    case = Conversation(
        title=title[:200],
        origin=origin,
        case_summary=prepared.selection.summary,
        selection_hash=selection_fingerprint(prepared.selection),
    )
    session.add(case)
    session.flush()

    files = [
        SourceFile(
            conversation_id=case.id,
            filename=parsed.filename[:255],
            file_format=parsed.file_format,
            sha256=parsed.sha256,
            size_bytes=parsed.size_bytes,
            event_count=len(parsed.records),
        )
        for parsed in prepared.sources
    ]
    session.add_all(files)
    session.flush()

    selected = set(prepared.selection.selected)
    rows = [
        {
            "conversation_id": case.id,
            "source_file_id": files[e.source_index].id,
            "seq": e.seq,
            "event_ref": e.event_ref,
            "timestamp": e.timestamp,
            "event_code": _clip(e.normalized.get("event.code"), 32),
            "channel": _clip(e.normalized.get("winlog.channel"), 128),
            "host_name": _clip(e.normalized.get("host.name"), 255),
            "user_name": _clip(e.normalized.get("user.name"), 255),
            "process_entity_id": _clip(e.normalized.get("process.entity_id"), 64),
            "parent_entity_id": _clip(e.normalized.get("process.parent.entity_id"), 64),
            "normalized": e.normalized,
            "fields": e.fields,
            "raw": e.raw,
            "selected": e.event_ref in selected,
            "duplicates": prepared.selection.duplicates.get(e.event_ref, 0),
        }
        for e in prepared.events
        if persist == "all" or e.event_ref in selected
    ]
    if rows:
        session.execute(insert(Event), rows)

    session.add_all(
        Alert(
            conversation_id=case.id,
            rule_id=d.rule_id[:64],
            rule_title=d.title,
            rule_level=SigmaLevel(d.level),
            attack_tags=d.tags,
            event_refs=d.event_refs,
        )
        for d in prepared.detections
    )
    session.flush()
    return case.id
