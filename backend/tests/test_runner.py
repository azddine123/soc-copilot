"""Runner d'évaluation reprenable : campagne figée, alternance des modes, quota et reprise."""

import csv
import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from src.analysis.analyzer import AnalysisResult
from src.analysis.case_alert import CaseAlert
from src.core.config import get_settings
from src.evaluation.case_loader import load_eval_case
from src.evaluation.runner import (
    IndexIncompleteError,
    IndexStatus,
    create_run,
    run_pending,
)
from src.llm.groq_client import DailyQuotaExceededError
from src.llm.prompts import CaseView
from src.storage.models import (
    AnalysisMode,
    AnnotationSource,
    EvalCase,
    EvalCorpus,
    EvalItemStatus,
    Evaluation,
    EvaluationRun,
    Event,
    RunStatus,
    Verdict,
)
from tests.test_migrations import engine_for, fresh_url, migrated_url  # noqa: F401

COMPLETE = IndexStatus(
    kb_version="attack-20.1+sigma-r2026-07-01+cisa-2021",
    coverage={"attack": [3218, 3218], "playbook": [105, 105], "sigma": [2571, 2571]},
)
PARTIAL = IndexStatus(
    kb_version=COMPLETE.kb_version,
    coverage={"attack": [900, 3218], "playbook": [0, 105], "sigma": [0, 2571]},
)


def test_index_status_is_complete_only_when_every_source_is() -> None:
    assert COMPLETE.complete
    assert not PARTIAL.complete
    assert PARTIAL.indexed == 900
    assert PARTIAL.total == 5894


def test_official_run_is_refused_when_index_incomplete() -> None:
    with pytest.raises(IndexIncompleteError, match="900 / 5894"):
        create_run(
            None,  # refusé avant tout accès à la base
            "officielle",
            official=True,
            corpora=["mordor"],
            repetitions=1,
            model="openai/gpt-oss-120b",
            index_status=PARTIAL,
            settings=get_settings(),
        )


def add_cases(factory, count: int, corpus: EvalCorpus = EvalCorpus.MORDOR) -> list[uuid.UUID]:
    ids = []
    with factory() as session:
        for index in range(count):
            case = EvalCase(
                corpus=corpus,
                source_ref=f"{corpus.value}-{index:02d}",
                expected_techniques=["T1003.006"],
                expected_verdict=Verdict.TP,
                annotation_source=AnnotationSource.DATASET,
            )
            session.add(case)
            session.flush()
            ids.append(case.id)
        session.commit()
    return ids


@pytest.mark.integration
def test_dev_run_is_marked_unofficial(migrated_url, engine_for):  # noqa: F811
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    add_cases(factory, 2)
    with factory() as session:
        run = create_run(
            session,
            "dev-1",
            official=False,
            corpora=["mordor"],
            repetitions=1,
            model="openai/gpt-oss-20b",
            index_status=PARTIAL,
            settings=get_settings(),
        )
        session.commit()
        config = session.get(EvaluationRun, run.id).config
    assert config["official"] is False
    assert config["models"]["analysis"] == "openai/gpt-oss-20b"
    assert config["kb_version"] == PARTIAL.kb_version
    assert config["index_coverage"] == PARTIAL.coverage
    assert config["rag"] == {"top_k": 5, "max_chunks_per_doc": 2, "rag_context_tokens": 1750}
    assert config["params"]["seed_on_retry"] == "seed + attempt"
    assert config["prompt_version"] == "analysis-v3"
    assert config["schema_version"] == "2"
    assert config["attack_version"] == "20.1"
    assert run.git_commit is None or len(run.git_commit) == 40


@pytest.mark.integration
def test_modes_alternate_between_cases(migrated_url, engine_for):  # noqa: F811
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    ids = add_cases(factory, 3)
    add_cases(factory, 1, EvalCorpus.EVTX)
    with factory() as session:
        run = create_run(
            session,
            "dev-2",
            official=False,
            corpora=["mordor"],
            repetitions=2,
            model="m",
            index_status=PARTIAL,
            settings=get_settings(),
        )
        session.commit()
        items = session.scalars(select(Evaluation).where(Evaluation.run_id == run.id)).all()
    assert len(items) == 3 * 2 * 2  # cas × modes × répétitions, corpus EVTX exclu
    ordered = sorted(items, key=lambda item: item.metrics["position"])
    first_case = [i.mode for i in ordered if i.case_id == ids[0] and i.repetition == 0]
    second_case = [i.mode for i in ordered if i.case_id == ids[1] and i.repetition == 0]
    assert first_case == [AnalysisMode.LLM, AnalysisMode.RAG]
    assert second_case == [AnalysisMode.RAG, AnalysisMode.LLM]
    assert {i.rag_k for i in items if i.mode == AnalysisMode.RAG} == {5}
    assert {i.rag_k for i in items if i.mode == AnalysisMode.LLM} == {0}
    assert all(i.status == EvalItemStatus.PENDING for i in items)
    assert {i.metrics["order_index"] for i in items} == {0, 1}


class QuotaAnalyzer:
    """Faux analyseur : épuise le quota après ``budget`` analyses."""

    def __init__(self, budget: int) -> None:
        self.budget = budget
        self.calls: list[tuple[uuid.UUID | None, bool, int, str | None]] = []

    def run(self, alert, use_rag, *, model=None, repetition=0, on_stage=None) -> AnalysisResult:
        if self.budget == 0:
            raise DailyQuotaExceededError("quota du jour", 429)
        self.budget -= 1
        self.calls.append((alert.case_id, use_rag, repetition, model))
        return AnalysisResult("ok", None, None, [], {"prompt_tokens": 10})


def fake_loader(case: EvalCase) -> CaseAlert:
    return CaseAlert(None, CaseView({}, []), [], [], "Sigma : 0 règle")


@pytest.mark.integration
def test_runner_stops_on_daily_quota_and_resumes(migrated_url, engine_for):  # noqa: F811
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    add_cases(factory, 2)
    with factory() as session:
        run = create_run(
            session,
            "dev-3",
            official=False,
            corpora=["mordor"],
            repetitions=1,
            model="openai/gpt-oss-20b",
            index_status=PARTIAL,
            settings=get_settings(),
        )
        session.commit()

    first = QuotaAnalyzer(budget=3)
    progress = run_pending(factory, run.id, first, load_case=fake_loader)
    assert progress.stopped_on_quota is True
    assert (progress.done, progress.failed, progress.pending) == (3, 0, 1)
    assert all(model == "openai/gpt-oss-20b" for *_, model in first.calls)
    with factory() as session:
        assert session.get(EvaluationRun, run.id).status == RunStatus.PAUSED

    second = QuotaAnalyzer(budget=10)
    progress = run_pending(factory, run.id, second, load_case=fake_loader)
    assert progress.stopped_on_quota is False
    assert (progress.done, progress.failed, progress.pending) == (4, 0, 0)
    assert len(second.calls) == 1  # aucun élément « done » n'est refait
    with factory() as session:
        assert session.get(EvaluationRun, run.id).status == RunStatus.COMPLETED
        items = session.scalars(select(Evaluation).where(Evaluation.run_id == run.id)).all()
        assert all(i.metrics["status"] == "ok" for i in items)
        assert all(i.metrics["prompt_tokens"] == 10 for i in items)


@pytest.mark.integration
def test_case_error_marks_item_failed_and_continues(migrated_url, engine_for):  # noqa: F811
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    add_cases(factory, 1)
    with factory() as session:
        run = create_run(
            session,
            "dev-4",
            official=False,
            corpora=["mordor"],
            repetitions=1,
            model="m",
            index_status=PARTIAL,
            settings=get_settings(),
        )
        session.commit()

    def broken_loader(case: EvalCase) -> CaseAlert:
        raise FileNotFoundError("mordor/absent.zip")

    progress = run_pending(factory, run.id, QuotaAnalyzer(10), load_case=broken_loader)
    assert (progress.done, progress.failed, progress.pending) == (0, 2, 0)
    with factory() as session:
        items = session.scalars(select(Evaluation).where(Evaluation.run_id == run.id)).all()
        assert all("absent.zip" in (i.error or "") for i in items)


def test_benign_case_is_scoped_to_host_and_window(tmp_path: Path, monkeypatch) -> None:
    raw = tmp_path / "raw" / "mordor"
    raw.mkdir(parents=True)
    records = [
        {"EventID": "1", "Computer": "WS1", "UtcTime": "2020-09-21 07:15:10.000", "Image": "a"},
        {"EventID": "1", "Computer": "WS1", "UtcTime": "2020-09-21 07:25:00.000", "Image": "b"},
        {"EventID": "1", "Computer": "DC1", "UtcTime": "2020-09-21 07:16:00.000", "Image": "c"},
    ]
    (raw / "dataset.json").write_text("\n".join(json.dumps(r) for r in records))
    processed = tmp_path / "processed"
    processed.mkdir()
    source_ref = "SDWIN-1/WS1/2020-09-21T07:15:00+00:00"
    with (processed / "ground_truth.csv").open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["corpus", "source_ref", "files"])
        writer.writerow(["benign", source_ref, "mordor/dataset.json"])
    monkeypatch.setenv("PATHS__DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    case = EvalCase(
        corpus=EvalCorpus.BENIGN,
        source_ref=source_ref,
        raw_labels={
            "host": "WS1",
            "window_start": "2020-09-21T07:15:00+00:00",
            "window_seconds": 300,
        },
    )
    alert = load_eval_case(case, get_settings(), None, session_factory=None)
    assert [e.fields["Image"] for e in alert.events] == ["a"]
    assert alert.case_id is None


def test_official_run_requires_final_recall() -> None:
    from src.evaluation.runner import RecallNotFinalError

    final = {"provisional": False, "kb_version": COMPLETE.kb_version, "coverage": COMPLETE.coverage}

    def official(recall):
        return create_run(
            None,
            "officielle",
            official=True,
            corpora=["mordor"],
            repetitions=1,
            model="openai/gpt-oss-120b",
            index_status=COMPLETE,
            settings=get_settings(),
            recall=recall,
        )

    for recall in (
        None,
        {**final, "provisional": True},
        {**final, "kb_version": "attack-19.0+autre"},
        {**final, "coverage": {**COMPLETE.coverage, "sigma": [2570, 2571]}},
    ):
        with pytest.raises(RecallNotFinalError):
            official(recall)
    with pytest.raises(ValueError, match="session"):  # contrôles passés : il manque la base
        official(final)


@pytest.mark.integration
def test_runner_keeps_only_the_current_case_in_memory(migrated_url, engine_for):  # noqa: F811
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    add_cases(factory, 2)
    with factory() as session:
        run = create_run(
            session,
            "dev-5",
            official=False,
            corpora=["mordor"],
            repetitions=2,
            model="m",
            index_status=PARTIAL,
            settings=get_settings(),
        )
        session.commit()
    loads: list[str] = []

    def counting_loader(case: EvalCase) -> CaseAlert:
        loads.append(case.source_ref)
        return fake_loader(case)

    progress = run_pending(factory, run.id, QuotaAnalyzer(10), load_case=counting_loader)
    assert progress.done == 8
    # Les deux modes d'un cas se suivent : un seul chargement par cas et par répétition, et
    # aucun cas déjà traité n'est gardé en mémoire (campagne de ~100 cas sur 7,5 Go de RAM).
    assert loads == ["mordor-00", "mordor-01", "mordor-00", "mordor-01"]


def _evtx(ref: str, tactic: str, techniques: list[str]) -> EvalCase:
    return EvalCase(
        corpus=EvalCorpus.EVTX,
        source_ref=ref,
        expected_tactics=[tactic],
        expected_techniques=techniques,
        id=uuid.uuid5(uuid.NAMESPACE_URL, ref),
    )


def test_official_evtx_sample_is_45_annotated_plus_15_by_tactic() -> None:
    from src.evaluation.runner import EVTX_TACTIC_SAMPLE, evtx_sample

    tactics = [f"TA00{n:02d}" for n in range(1, 9)]
    annotated = [_evtx(f"a/{i}.evtx", tactics[i % 8], ["T1003"]) for i in range(45)]
    tactic_only = [_evtx(f"t/{i}.evtx", tactics[i % 8], []) for i in range(216)]
    picked = evtx_sample(annotated + tactic_only)
    assert EVTX_TACTIC_SAMPLE == 15
    assert len(picked) == 60
    assert {c.source_ref for c in annotated} <= {c.source_ref for c in picked}
    drawn = [c for c in picked if not c.expected_techniques]
    assert len(drawn) == 15
    assert {c.expected_tactics[0] for c in drawn} == set(tactics)  # chaque tactique représentée
    assert [c.source_ref for c in evtx_sample(list(reversed(annotated + tactic_only)))] == [
        c.source_ref for c in picked
    ]  # déterministe, indépendant de l'ordre d'entrée


def test_official_evtx_sample_on_the_real_ground_truth() -> None:
    from src.evaluation.ground_truth import read_csv
    from src.evaluation.runner import evtx_sample

    path = Path(__file__).resolve().parents[2] / "data" / "processed" / "ground_truth.csv"
    if not path.exists():
        pytest.skip("vérité terrain absente (make datasets)")
    cases = [
        _evtx(c.source_ref, c.tactics[0], c.techniques)
        for c in read_csv(path)
        if c.corpus == "evtx"
    ]
    picked = evtx_sample(cases)
    assert len([c for c in picked if c.expected_techniques]) == 45
    assert len(picked) == 60


@pytest.mark.integration
def test_run_can_target_explicit_cases(migrated_url, engine_for):  # noqa: F811
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    add_cases(factory, 3)
    add_cases(factory, 2, EvalCorpus.EVTX)
    with factory() as session:
        run = create_run(
            session,
            "fumee",
            official=False,
            corpora=["mordor", "evtx"],
            repetitions=1,
            model="openai/gpt-oss-120b",
            index_status=PARTIAL,
            settings=get_settings(),
            source_refs=["mordor-02", "evtx-01"],
        )
        session.commit()
        items = session.scalars(select(Evaluation).where(Evaluation.run_id == run.id)).all()
        refs = {session.get(EvalCase, i.case_id).source_ref for i in items}
    assert refs == {"mordor-02", "evtx-01"}
    assert len(items) == 4
    assert run.config["source_refs"] == ["mordor-02", "evtx-01"]


def _benign_data(tmp_path: Path, monkeypatch) -> tuple[EvalCase, str]:
    raw = tmp_path / "raw" / "mordor"
    raw.mkdir(parents=True)
    records = [
        {
            "EventID": "1",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "WS1",
            "UtcTime": f"2020-09-21 07:15:{i:02d}.000",
            "Image": f"C:\\\\p{i}.exe",
            "CommandLine": f"p{i}.exe --run {i}",
        }
        for i in range(6)
    ]
    (raw / "dataset.json").write_text("\n".join(json.dumps(r) for r in records))
    processed = tmp_path / "processed"
    processed.mkdir()
    ref = "SDWIN-1/WS1/2020-09-21T07:15:00+00:00"
    with (processed / "ground_truth.csv").open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["corpus", "source_ref", "files"])
        writer.writerow(["benign", ref, "mordor/dataset.json"])
    monkeypatch.setenv("PATHS__DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    return ref


@pytest.mark.integration
def test_case_conversation_is_reused_only_for_the_same_selection(
    migrated_url, engine_for, tmp_path, monkeypatch  # noqa: F811
):
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    ref = _benign_data(tmp_path, monkeypatch)
    with factory() as session:
        case = EvalCase(
            corpus=EvalCorpus.BENIGN,
            source_ref=ref,
            annotation_source=AnnotationSource.MANUAL,
            raw_labels={
                "host": "WS1",
                "window_start": "2020-09-21T07:15:00+00:00",
                "window_seconds": 300,
            },
        )
        session.add(case)
        session.commit()
        case_id = case.id

    def load() -> CaseAlert:
        with factory() as session:
            return load_eval_case(
                session.get(EvalCase, case_id), get_settings(), None, session_factory=factory
            )

    first, second = load(), load()
    assert first.case_id is not None and second.case_id == first.case_id
    # Sélection modifiée (ici, moins d'événements) : nouvelle conversation, fidèle au prompt.
    monkeypatch.setenv("SELECTION__MAX_EVENTS", "2")
    get_settings.cache_clear()
    third = load()
    assert third.case_id != first.case_id
    with factory() as session:
        assert session.get(EvalCase, case_id).conversation_id == third.case_id
        stored = session.scalars(
            select(Event.event_ref).where(Event.conversation_id == third.case_id)
        ).all()
        assert sorted(stored) == sorted(third.selected_refs)


def test_resume_detects_protocol_drift() -> None:
    from src.evaluation.runner import ConfigDriftError, check_resume, run_config

    settings = get_settings()
    stored = run_config(
        settings, official=True, corpora=["mordor"], repetitions=1, model="m", index_status=COMPLETE
    )
    assert check_resume(stored, dict(stored), force=False) == []
    changed = {**stored, "prompt_version": "analysis-v9", "params": {**stored["params"], "seed": 3}}
    with pytest.raises(ConfigDriftError, match="prompt_version"):
        check_resume(stored, changed, force=False)
    assert check_resume(stored, changed, force=True) == ["params", "prompt_version"]
    dev = {**stored, "official": False}
    grown = {**dev, "index_coverage": PARTIAL.coverage}
    assert check_resume(dev, grown, force=False) == ["index_coverage"]  # dev : signalé seulement
    # Les champs propres à la campagne (cas, limite) ne comptent pas comme une dérive.
    assert check_resume(stored, {**stored, "limit": 3}, force=False) == []


class FlakyAnalyzer(QuotaAnalyzer):
    """Panne passagère : chaque analyse renvoie une erreur d'API."""

    def run(self, alert, use_rag, *, model=None, repetition=0, on_stage=None) -> AnalysisResult:
        self.calls.append((alert.case_id, use_rag, repetition, model))
        return AnalysisResult("error", None, None, [], {}, "Groq : échec après 5 tentatives")


@pytest.mark.integration
def test_runner_pauses_on_errors_and_retries(migrated_url, engine_for):  # noqa: F811
    from src.evaluation.runner import retry_failed

    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    add_cases(factory, 3)
    with factory() as session:
        run = create_run(
            session,
            "dev-6",
            official=False,
            corpora=["mordor"],
            repetitions=1,
            model="m",
            index_status=PARTIAL,
            settings=get_settings(),
        )
        session.commit()
    flaky = FlakyAnalyzer(10)
    progress = run_pending(factory, run.id, flaky, load_case=fake_loader, max_consecutive_errors=3)
    assert progress.stopped_on_errors is True
    assert (progress.done, progress.failed, progress.pending) == (0, 3, 3)
    with factory() as session:
        assert session.get(EvaluationRun, run.id).status == RunStatus.PAUSED
    assert retry_failed(factory, run.id) == 3
    progress = run_pending(factory, run.id, QuotaAnalyzer(10), load_case=fake_loader)
    assert (progress.done, progress.failed, progress.pending) == (6, 0, 0)
    with factory() as session:
        items = session.scalars(select(Evaluation).where(Evaluation.run_id == run.id)).all()
        assert all(i.error is None for i in items)
        assert all(i.metrics["prompt_version"] == "analysis-v3" for i in items)
        assert all("git_commit" in i.metrics for i in items)


def test_resume_refused_when_selection_version_changes() -> None:
    from src.detection.selector import SELECTION_VERSION
    from src.evaluation.runner import PROTOCOL_KEYS, ConfigDriftError, check_resume, run_config

    stored = run_config(
        get_settings(),
        official=True,
        corpora=["mordor"],
        repetitions=1,
        model="m",
        index_status=COMPLETE,
    )
    assert SELECTION_VERSION == "selection-v2"
    assert stored["selection_version"] == SELECTION_VERSION
    assert "selection_version" in PROTOCOL_KEYS
    older = {**stored, "selection_version": "selection-v1"}
    with pytest.raises(ConfigDriftError, match="selection_version"):
        check_resume(older, stored, force=False)
