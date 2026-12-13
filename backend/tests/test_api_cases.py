"""Routes des cas : import, historique, détail, logs bruts et suppression (base de test réelle)."""

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.core.config import get_settings
from src.pipeline.case_import import prepare_case
from src.storage.models import CaseOrigin, Conversation, Event, SourceFile
from src.storage.repository import save_case
from tests.api_fixtures import source, whoami_json, whoami_record, whoami_ruleset

pytestmark = pytest.mark.integration


def _count(engine, model) -> int:
    with Session(engine) as session:
        return session.scalar(select(func.count()).select_from(model))


def _import(client, name: str = "whoami.json", data: bytes | None = None, **form):
    files = [("files", (name, data or whoami_json(), "application/json"))]
    return client.post("/api/cases", files=files, data=form)


def test_import_files_creates_a_case_with_its_detections(api_env):
    with api_env() as client:
        response = _import(client)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["origin"] == "ui"
    assert body["title"] == "whoami.json"
    assert body["events"] == 1
    assert body["detections"] == 1
    assert [a["rule_title"] for a in body["alerts"]] == ["Whoami With User Flag"]
    assert body["alerts"][0]["event_refs"] == ["E001"]
    assert body["selected_refs"] == ["E001"]
    assert body["files"][0]["filename"] == "whoami.json"
    assert body["files"][0]["event_count"] == 1
    assert body["reports"] == []
    assert body["messages"] == []
    assert body["case_summary"]


def test_import_pasted_alert(api_env):
    with api_env() as client:
        response = client.post(
            "/api/cases",
            data={"alert_text": '{"EventID": "4625", "TargetUserName": "bob"}'},
        )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["title"] == "Alerte collée"
    assert body["files"][0]["file_format"] == "paste_json"
    assert body["events"] == 1


def test_import_title_is_kept(api_env):
    with api_env() as client:
        body = _import(client, title="Poste de Bob").json()
    assert body["title"] == "Poste de Bob"


def test_import_without_files_or_text_is_422(api_env, db_engine):
    with api_env() as client:
        response = client.post("/api/cases", data={"alert_text": "   "})
    assert response.status_code == 422
    assert response.json()["detail"]
    assert _count(db_engine, Conversation) == 0


def test_import_unreadable_file_is_422_and_writes_nothing(api_env, db_engine):
    with api_env() as client:
        response = _import(client, name="notes.txt", data=b"ceci n'est pas un journal")
    assert response.status_code == 422
    assert "Format non reconnu" in response.json()["detail"]
    assert _count(db_engine, Conversation) == 0


def test_import_too_large_is_413(api_env, db_engine, monkeypatch):
    monkeypatch.setenv("INGESTION__MAX_FILE_BYTES", "10")
    get_settings.cache_clear()
    with api_env() as client:
        response = _import(client)
    assert response.status_code == 413
    assert "trop volumineux" in response.json()["detail"]
    assert _count(db_engine, Conversation) == 0


def _save(engine, title: str, origin: CaseOrigin):
    prepared = prepare_case([source("x.json", whoami_record())], whoami_ruleset(), get_settings())
    with Session(engine) as session:
        case_id = save_case(session, prepared, title=title, origin=origin, persist="selected")
        session.commit()
    return case_id


def test_history_lists_ui_cases_newest_first_and_hides_evaluation_cases(api_env, db_engine):
    _save(db_engine, "éval", CaseOrigin.EVALUATION)
    with api_env() as client:
        _import(client, title="premier")
        _import(client, title="second")
        page = client.get("/api/cases").json()
        evaluation = client.get("/api/cases", params={"origin": "evaluation"}).json()
        limited = client.get("/api/cases", params={"limit": 1, "offset": 1}).json()
    assert [item["title"] for item in page["items"]] == ["second", "premier"]
    assert page["total"] == 2
    assert [item["title"] for item in evaluation["items"]] == ["éval"]
    assert [item["title"] for item in limited["items"]] == ["premier"]
    assert limited["total"] == 2


def test_events_page_filters_selected_and_paginates(api_env):
    noise = {"EventID": "4688", "Channel": "Security", "Computer": "WS1", "NewProcessName": "x"}
    lines = b"\n".join([whoami_json()] + [str(noise).replace("'", '"').encode() for _ in range(4)])
    with api_env() as client:
        case = _import(client, name="cas.jsonl", data=lines).json()
        everything = client.get(f"/api/cases/{case['id']}/events").json()
        selected = client.get(f"/api/cases/{case['id']}/events", params={"selected": True}).json()
        second = client.get(
            f"/api/cases/{case['id']}/events", params={"limit": 2, "offset": 2}
        ).json()
    assert everything["total"] == 5
    assert [e["event_ref"] for e in everything["items"]] == ["E001", "E002", "E003", "E004", "E005"]
    assert {e["event_ref"] for e in selected["items"]} == set(case["selected_refs"])
    assert all(e["selected"] for e in selected["items"])
    assert selected["total"] == len(case["selected_refs"])
    assert [e["event_ref"] for e in second["items"]] == ["E003", "E004"]
    first = everything["items"][0]
    assert first["raw"] and first["fields"]["Image"].endswith("whoami.exe")


def test_delete_case_cascades(api_env, db_engine):
    with api_env() as client:
        case = _import(client).json()
        response = client.delete(f"/api/cases/{case['id']}")
        after = client.get(f"/api/cases/{case['id']}")
    assert response.status_code == 204
    assert after.status_code == 404
    assert _count(db_engine, Event) == 0
    assert _count(db_engine, SourceFile) == 0


def test_delete_evaluation_case_is_409(api_env, db_engine):
    case_id = _save(db_engine, "éval", CaseOrigin.EVALUATION)
    with api_env() as client:
        response = client.delete(f"/api/cases/{case_id}")
    assert response.status_code == 409
    assert _count(db_engine, Conversation) == 1


def test_unknown_case_is_404(api_env):
    unknown = "00000000-0000-0000-0000-000000000000"
    with api_env() as client:
        assert client.get(f"/api/cases/{unknown}").status_code == 404
        assert client.get(f"/api/cases/{unknown}/events").status_code == 404
        assert client.delete(f"/api/cases/{unknown}").status_code == 404


def test_import_archive_larger_than_the_limit_is_413_not_unreadable(
    api_env, db_engine, monkeypatch
):
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("a.json", whoami_json() * 20)
    monkeypatch.setenv("INGESTION__MAX_FILE_BYTES", "200")
    get_settings.cache_clear()
    with api_env() as client:
        response = _import(client, name="cas.zip", data=buffer.getvalue())
    assert response.status_code == 413
    assert "trop volumineux" in response.json()["detail"]
    assert _count(db_engine, Conversation) == 0
