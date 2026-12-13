"""Rechargement d'un cas enregistré : la sélection rejouée doit être celle de l'import."""

import uuid

import pytest
from sqlalchemy import update
from sqlalchemy.orm import Session

from src.analysis.case_alert import CaseAlert
from src.analysis.case_store import CaseNotFoundError, SelectionDriftError, load_case_alert
from src.core.config import get_settings
from src.pipeline.case_import import prepare_case
from src.storage.models import CaseOrigin, Conversation
from src.storage.repository import save_case
from tests.api_fixtures import source, whoami_record, whoami_ruleset

pytestmark = pytest.mark.integration

NOISE = {"EventID": "4688", "Channel": "Security", "Computer": "WS1", "NewProcessName": "x.exe"}


def _prepared():
    timed = [{**whoami_record(), "UtcTime": f"2026-01-01 10:0{i}:00.000"} for i in range(2)]
    return prepare_case(
        [source("a.json", timed[0], NOISE), source("b.json", timed[1], NOISE)],
        whoami_ruleset(),
        get_settings(),
    )


def _save(engine, prepared, **kwargs):
    with Session(engine) as session:
        case_id = save_case(session, prepared, title="cas", **kwargs)
        session.commit()
    return case_id


def test_reloaded_case_has_the_same_view_as_at_import(migrated_url, engine_for):
    engine = engine_for(migrated_url)
    prepared = _prepared()
    case_id = _save(engine, prepared, origin=CaseOrigin.UI, persist="all")
    expected = CaseAlert.from_prepared(prepared, case_id)
    with Session(engine) as session:
        alert = load_case_alert(session, case_id, get_settings())
    assert alert.case_id == case_id
    assert alert.view.summary == expected.view.summary
    assert alert.view.lines == expected.view.lines
    assert alert.selected_refs == expected.selected_refs
    assert alert.alert_source == expected.alert_source
    assert [e.event_ref for e in alert.events] == [e.event_ref for e in prepared.events]
    assert [e.fields for e in alert.events] == [e.fields for e in prepared.events]
    assert [e.timestamp for e in alert.events] == [e.timestamp for e in prepared.events]


def test_reloading_a_case_whose_selection_changed_is_refused(migrated_url, engine_for):
    engine = engine_for(migrated_url)
    case_id = _save(engine, _prepared(), origin=CaseOrigin.UI, persist="all")
    with Session(engine) as session:
        session.execute(
            update(Conversation).where(Conversation.id == case_id).values(selection_hash="0" * 64)
        )
        session.commit()
        with pytest.raises(SelectionDriftError, match="réimporter les fichiers"):
            load_case_alert(session, case_id, get_settings())


def test_reloading_an_evaluation_case_is_refused(migrated_url, engine_for):
    engine = engine_for(migrated_url)
    case_id = _save(engine, _prepared(), origin=CaseOrigin.EVALUATION, persist="selected")
    with Session(engine) as session, pytest.raises(SelectionDriftError, match="make eval"):
        load_case_alert(session, case_id, get_settings())


def test_reloading_an_unknown_case_is_refused(migrated_url, engine_for):
    with Session(engine_for(migrated_url)) as session, pytest.raises(CaseNotFoundError):
        load_case_alert(session, uuid.uuid4(), get_settings())
