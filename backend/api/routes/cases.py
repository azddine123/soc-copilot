"""Routes des cas : import, historique, détail, logs bruts et suppression.

Les routes sont ``def`` : FastAPI les exécute dans son pool de threads, ce qui laisse la boucle
libre pendant la détection Sigma (plusieurs secondes sur un gros import).
"""

import uuid
from collections.abc import Callable
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from sqlalchemy.orm import Session

from api.deps import get_ruleset, get_session_factory_dep, get_settings_dep
from api.schemas import CaseDetail, CasePage, EventPage
from src.core.config import Settings
from src.detection.sigma_engine import CompiledRuleset
from src.ingestion.parsers import (
    IngestionError,
    ParsedSource,
    TooLargeError,
    parse_file,
    parse_paste,
)
from src.pipeline.case_import import prepare_case
from src.storage import queries
from src.storage.models import CaseOrigin, Conversation
from src.storage.repository import save_case

router = APIRouter(prefix="/api/cases", tags=["cas"])

PASTE_TITLE = "Alerte collée"
NOT_FOUND = "Cas introuvable : il a peut-être été supprimé. Recharger l'historique."

SessionFactory = Annotated[Callable[[], Session], Depends(get_session_factory_dep)]


def _default_title(filenames: list[str], pasted: bool) -> str:
    names = list(filenames)
    if pasted:
        names.append(PASTE_TITLE)
    return ", ".join(names)[:200] or PASTE_TITLE


def _detail_or_404(session: Session, case_id: uuid.UUID) -> CaseDetail:
    detail = queries.case_detail(session, case_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    return CaseDetail.model_validate(detail)


@router.post("", status_code=201, summary="Importer un cas")
def import_case(
    settings: Annotated[Settings, Depends(get_settings_dep)],
    session_factory: SessionFactory,
    ruleset: Annotated[CompiledRuleset | None, Depends(get_ruleset)],
    files: Annotated[list[UploadFile] | None, File()] = None,
    alert_text: Annotated[str | None, Form()] = None,
    title: Annotated[str | None, Form()] = None,
) -> CaseDetail:
    """Lit les fichiers et/ou l'alerte collée, détecte, sélectionne et enregistre le cas."""
    uploads = [f for f in files or [] if f.filename]
    pasted = bool(alert_text and alert_text.strip())
    if not uploads and not pasted:
        raise HTTPException(
            status_code=422,
            detail="Aucun fichier ni alerte collée : joindre un journal ou coller une alerte.",
        )
    try:
        sources: list[ParsedSource] = []
        for upload in uploads:
            limit = settings.ingestion.max_file_bytes
            data = upload.file.read(limit + 1)  # jamais plus que la limite en mémoire
            if len(data) > limit:
                msg = f"{upload.filename} est trop volumineux (limite {limit} octets)."
                raise TooLargeError(msg)
            sources.extend(parse_file(upload.filename or "fichier", data, settings.ingestion))
        if pasted:
            sources.append(parse_paste(alert_text or ""))
        prepared = prepare_case(sources, ruleset, settings)
    except TooLargeError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except IngestionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not prepared.events:
        raise HTTPException(
            status_code=422, detail="Aucun événement lu : vérifier le contenu du fichier."
        )

    chosen = (title or "").strip() or _default_title([u.filename or "" for u in uploads], pasted)
    with session_factory() as session:
        case_id = save_case(session, prepared, title=chosen, origin=CaseOrigin.UI, persist="all")
        session.commit()
        return _detail_or_404(session, case_id)


@router.get("", summary="Historique des cas")
def list_cases(
    session_factory: SessionFactory,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    origin: Annotated[list[CaseOrigin] | None, Query()] = None,
) -> CasePage:
    """Par défaut : les cas de l'interface et de la démo, du plus récent au plus ancien."""
    origins = tuple(origin) if origin else queries.DEFAULT_ORIGINS
    with session_factory() as session:
        items, total = queries.list_cases(session, origins=origins, offset=offset, limit=limit)
    return CasePage.model_validate({"items": items, "total": total})


@router.get("/{case_id}", summary="Détail d'un cas")
def get_case(case_id: uuid.UUID, session_factory: SessionFactory) -> CaseDetail:
    """Résumé, fichiers, alertes Sigma, rapports et messages du cas."""
    with session_factory() as session:
        return _detail_or_404(session, case_id)


@router.delete("/{case_id}", status_code=204, summary="Supprimer un cas")
def delete_case(case_id: uuid.UUID, session_factory: SessionFactory) -> Response:
    """Suppression en cascade ; un cas d'évaluation est protégé (409)."""
    with session_factory() as session:
        case = session.get(Conversation, case_id)
        if case is None:
            raise HTTPException(status_code=404, detail=NOT_FOUND)
        if case.origin == CaseOrigin.EVALUATION:
            raise HTTPException(
                status_code=409,
                detail="Un cas d'évaluation ne se supprime pas depuis l'interface.",
            )
        session.delete(case)
        session.commit()
    return Response(status_code=204)


@router.get("/{case_id}/events", summary="Logs bruts d'un cas")
def list_events(
    case_id: uuid.UUID,
    session_factory: SessionFactory,
    selected: bool | None = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> EventPage:
    """Événements bruts, dans l'ordre de leurs références ; ``selected`` filtre l'envoi au LLM."""
    with session_factory() as session:
        if session.get(Conversation, case_id) is None:
            raise HTTPException(status_code=404, detail=NOT_FOUND)
        items, total = queries.list_events(
            session, case_id, selected=selected, offset=offset, limit=limit
        )
        return EventPage.model_validate({"items": items, "total": total})
