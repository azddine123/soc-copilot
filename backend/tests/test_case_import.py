"""Import d'un cas : ordre et références, anti-fuite de la vérité terrain, stockage."""

import json

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.core.config import get_settings
from src.detection.sigma_compiler import compile_rules
from src.ingestion.parsers import IngestionError, ParsedSource, RawRecord
from src.pipeline.case_import import EventScope, prepare_case
from src.storage.models import CaseOrigin, Conversation, Event, SourceFormat
from src.storage.repository import save_case
from tests.test_migrations import engine_for, fresh_url, migrated_url  # noqa: F401
from tests.test_sigma import WHOAMI

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def source(name: str, *records: dict[str, str]) -> ParsedSource:
    return ParsedSource(
        filename=name,
        file_format=SourceFormat.JSONL,
        records=[RawRecord(fields=r, raw=json.dumps(r)) for r in records],
        size_bytes=1,
        sha256="0" * 64,
    )


def whoami(utc: str | None = None) -> dict[str, str]:
    record = {
        "EventID": "1",
        "Channel": SYSMON,
        "Computer": "WS1",
        "Image": "C:\\Windows\\System32\\whoami.exe",
        "CommandLine": "whoami /user",
    }
    if utc:
        record["UtcTime"] = utc
    return record


def test_event_refs_follow_time_then_source_order():
    a = source(
        "a.json",
        {"EventID": "1", "UtcTime": "2026-01-01 10:02:00.000", "Image": "a2"},
        {"EventID": "1", "Image": "a-sans-date"},
    )
    b = source(
        "b.json",
        {"EventID": "1", "UtcTime": "2026-01-01 10:01:00.000", "Image": "b1"},
        {"EventID": "1", "UtcTime": "2026-01-01 10:02:00.000", "Image": "b2"},
    )
    prepared = prepare_case([a, b], None, get_settings())
    order = [(e.event_ref, e.fields["Image"]) for e in prepared.events]
    assert order == [("E001", "b1"), ("E002", "a2"), ("E003", "b2"), ("E004", "a-sans-date")]


def test_compact_view_never_contains_rule_titles_tags_or_filenames():
    ruleset = compile_rules([("whoami.yml", WHOAMI)], release="test")
    prepared = prepare_case(
        [source("empire_secret_dataset.json", whoami())], ruleset, get_settings()
    )
    assert [d.title for d in prepared.detections] == ["Whoami With User Flag"]  # visible analyste
    sent = json.dumps(prepared.selection.summary, ensure_ascii=False) + "".join(
        prepared.selection.lines
    )
    for secret in ("Whoami With User Flag", "t1033", "empire_secret"):
        assert secret.lower() not in sent.lower()
    assert prepared.selection.selected == ["E001"]


def test_prepare_case_without_ruleset_still_selects():
    prepared = prepare_case([source("x.json", whoami())], None, get_settings())
    assert prepared.detections == []
    assert prepared.selection.selected == ["E001"]  # repli sur les EventID à forte valeur


def test_too_many_events_in_a_case_is_rejected(monkeypatch):
    monkeypatch.setenv("INGESTION__MAX_EVENTS", "2")
    get_settings.cache_clear()
    sources = [source("a.json", whoami(), whoami()), source("b.json", whoami())]
    with pytest.raises(IngestionError, match="3"):
        prepare_case(sources, None, get_settings())


def _host_event(host: str, utc: str, image: str) -> dict[str, str]:
    return {"EventID": "1", "Channel": SYSMON, "Computer": host, "UtcTime": utc, "Image": image}


def test_scope_keeps_only_host_and_window_events():
    # Cas bénin C3 : seuls les événements de l'hôte, dans la fenêtre [début, début + 300 s[.
    events = source(
        "mordor.json",
        _host_event("WS6.lab", "2020-12-19 07:49:59.999", "avant"),
        _host_event("WS6.lab", "2020-12-19 07:50:00.000", "debut"),
        _host_event("WS5.lab", "2020-12-19 07:51:00.000", "autre-hote"),
        _host_event("WS6.lab", "2020-12-19 07:54:59.999", "fin"),
        _host_event("WS6.lab", "2020-12-19 07:55:00.000", "apres"),
        {"EventID": "1", "Computer": "WS6.lab", "Image": "sans-date"},
    )
    scope = EventScope.from_raw_labels(
        {"host": "WS6.lab", "window_start": "2020-12-19T07:50:00+00:00", "window_seconds": 300}
    )
    prepared = prepare_case([events], None, get_settings(), scope=scope)
    assert [(e.event_ref, e.fields["Image"]) for e in prepared.events] == [
        ("E001", "debut"),
        ("E002", "fin"),
    ]


def test_event_limit_applies_after_scope(monkeypatch):
    monkeypatch.setenv("INGESTION__MAX_EVENTS", "2")
    get_settings.cache_clear()
    records = [_host_event("WS6.lab", f"2020-12-19 08:{m:02d}:00.000", "x") for m in range(10)]
    scope = EventScope.from_raw_labels(
        {"host": "WS6.lab", "window_start": "2020-12-19T08:00:00+00:00", "window_seconds": 120}
    )
    prepared = prepare_case([source("m.json", *records)], None, get_settings(), scope=scope)
    assert len(prepared.events) == 2
    with pytest.raises(IngestionError):
        prepare_case([source("m.json", *records)], None, get_settings())


@pytest.mark.integration
def test_save_case_all_vs_selected(migrated_url, engine_for):  # noqa: F811
    ruleset = compile_rules([("whoami.yml", WHOAMI)], release="test")
    # Un événement sans aucun contenu n'est plus envoyé (D62) : le bruit porte un message.
    noise = {"EventID": "4", "Channel": "Application", "Computer": "WS1", "Message": "Démarré"}
    prepared = prepare_case([source("x.json", whoami(), noise, noise)], ruleset, get_settings())
    with Session(engine_for(migrated_url)) as session:
        full = save_case(session, prepared, title="complet", origin=CaseOrigin.UI, persist="all")
        light = save_case(
            session, prepared, title="léger", origin=CaseOrigin.EVALUATION, persist="selected"
        )
        session.commit()

        def count(case_id, *where):
            query = select(func.count()).select_from(Event).where(Event.conversation_id == case_id)
            return session.scalar(query.where(*where))

        assert count(full) == 3
        # whoami (détecté) et un Application/4 (diversité, sélection v2) ; l'autre est replié.
        assert count(full, Event.selected.is_(True)) == 2
        assert count(light) == 2
        summary = session.get(Conversation, light).case_summary
        assert summary["events"] == 3
        assert summary["detections"]["total"] == 1


def test_oversized_import_is_rejected_before_normalization(monkeypatch):
    import src.pipeline.case_import as module

    calls = []
    monkeypatch.setattr(module, "normalize", lambda fields: calls.append(1) or {})
    monkeypatch.setenv("INGESTION__MAX_EVENTS", "2")
    get_settings.cache_clear()
    with pytest.raises(IngestionError, match="3"):
        prepare_case([source("x.json", whoami(), whoami(), whoami())], None, get_settings())
    assert calls == []


def test_selection_settings_include_the_compact_fallback():
    settings = get_settings()
    assert settings.selection.min_fields == 2
    assert settings.selection.fallback_value_chars == 120
