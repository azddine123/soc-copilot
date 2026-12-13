"""Route d'analyse en flux SSE : étapes, rapports, erreurs, file d'attente et déconnexion."""

import asyncio
import json
import threading
import time
import uuid
from typing import Any

import pytest
from sqlalchemy import func, select, update

from api import deps
from api.routes.analysis import analysis_work
from api.sse import stream_worker
from src.analysis.analyzer import AnalysisResult
from src.analysis.case_store import load_case_alert
from src.knowledge.embeddings import EmbeddingQuotaExhaustedError
from src.llm import wait_notice
from src.llm.groq_client import DailyQuotaExceededError
from src.storage.models import (
    AnalysisMode,
    Conversation,
    Report,
    ReportStatus,
)
from tests.api_fixtures import whoami_json

pytestmark = pytest.mark.integration

STAGES = ("prompt", "llm", "verification", "graph", "storage")


class FakeReport:
    """Tient lieu d'``IncidentReport`` : seul ``model_dump`` sert à la route."""

    def __init__(self, mode: str) -> None:
        self.mode = mode

    def model_dump(self, **_kwargs: Any) -> dict[str, Any]:
        return {"mode": self.mode, "output": {"summary": "résumé"}}


class FakeLLM:
    """Client factice : seul le compteur de requêtes restantes sert à la route."""

    def remaining_requests_today(self, _model: str) -> int:
        return 41


class FakeAnalyzer:
    """Analyseur factice : mêmes rappels que le vrai, rapport écrit en base."""

    def __init__(self, session_factory, behaviour: dict[str, Any] | None = None) -> None:
        self.session_factory = session_factory
        self.llm = FakeLLM()
        self.behaviour = behaviour or {}
        self.calls: list[tuple[str, str]] = []
        self.running = 0
        self.max_running = 0
        self.gate: threading.Event | None = None
        self.started = threading.Event()
        self._lock = threading.Lock()

    def _persist(self, alert, mode: AnalysisMode, model: str, status: str) -> uuid.UUID:
        with self.session_factory() as session:
            report = Report(
                conversation_id=alert.case_id,
                mode=mode,
                status=ReportStatus(status),
                provider="groq",
                model=model,
                prompt_version="test",
                prompt_hash="0" * 64,
            )
            session.add(report)
            session.commit()
            return report.id

    def run(self, alert, use_rag, *, model=None, repetition=0, on_stage=None):
        mode = AnalysisMode.RAG if use_rag else AnalysisMode.LLM
        with self._lock:
            self.running += 1
            self.max_running = max(self.max_running, self.running)
        try:
            self.calls.append((mode.value, model))
            self.started.set()
            if self.gate is not None:
                self.gate.wait(5)
            failure = self.behaviour.get(mode.value)
            if isinstance(failure, Exception):
                raise failure
            stages = (("retrieval",) if use_rag else ()) + STAGES
            for name in stages:
                on_stage(name, "start")
                if name == "llm" and self.behaviour.get("wait"):
                    wait_notice.notify(model, self.behaviour["wait"])
                if name == "storage" and self.behaviour.get("slow_storage"):
                    time.sleep(self.behaviour["slow_storage"])
                on_stage(name, "done")
            status = failure or "ok"
            report_id = self._persist(alert, mode, model, status)
            report = FakeReport(mode.value) if status == "ok" else None
            error = "Post-traitement impossible (boom)" if status == "error" else None
            return AnalysisResult(
                status, report, report_id, [], {"from_cache": False}, error  # type: ignore[arg-type]
            )
        finally:
            with self._lock:
                self.running -= 1


def parse_sse(text: str) -> list[tuple[str, dict[str, Any]]]:
    events = []
    for frame in text.strip().split("\n\n"):
        name_line, data_line = frame.split("\n")
        events.append((name_line.removeprefix("event: "), json.loads(data_line[6:])))
    return events


@pytest.fixture
def setup(api_env):
    def make(behaviour: dict[str, Any] | None = None):
        client = api_env()
        fake = FakeAnalyzer(deps.get_session_factory(), behaviour)
        client.app.dependency_overrides[deps.get_analyzer] = lambda: fake
        case = client.post(
            "/api/cases", files=[("files", ("whoami.json", whoami_json(), "application/json"))]
        ).json()
        return client, fake, case["id"]

    return make


def analyze(client, case_id: str, mode: str = "llm", model: str = "analysis"):
    response = client.post(f"/api/cases/{case_id}/analyze", json={"mode": mode, "model": model})
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/event-stream")
    return parse_sse(response.text)


def test_analyze_streams_stages_with_labels_and_durations_then_report_then_done(setup):
    client, fake, case_id = setup()
    events = analyze(client, case_id)
    names = [name for name, _ in events]
    assert names[-2:] == ["report", "done"]
    stages = [data for name, data in events if name == "stage"]
    assert [(s["id"], s["status"]) for s in stages[:2]] == [
        ("prompt", "running"),
        ("prompt", "done"),
    ]
    assert stages[2]["label"] == "Analyse par le LLM…"
    assert all(s["mode"] == "llm" for s in stages)
    assert stages[0]["duration_ms"] is None
    assert isinstance(stages[1]["duration_ms"], int)
    report = events[-2][1]
    assert report["mode"] == "llm"
    assert report["status"] == "ok"
    assert report["from_cache"] is False
    assert report["report"]["output"]["summary"] == "résumé"
    assert uuid.UUID(report["report_id"])
    settings = deps.get_settings()
    assert fake.calls == [("llm", settings.llm.analysis_model)]


def test_dev_model_is_used_on_request(setup):
    client, fake, case_id = setup()
    analyze(client, case_id, model="dev")
    assert fake.calls == [("llm", deps.get_settings().llm.dev_model)]


def test_compare_runs_mode_a_then_mode_b(setup):
    client, fake, case_id = setup()
    events = analyze(client, case_id, mode="compare")
    assert [d["mode"] for n, d in events if n == "report"] == ["llm", "rag"]
    assert [m for m, _ in fake.calls] == ["llm", "rag"]
    assert {d["id"] for n, d in events if n == "stage" and d["mode"] == "rag"} >= {"retrieval"}
    assert events[-1][0] == "done"


def test_rate_limit_event_is_streamed_during_a_wait(setup):
    client, _, case_id = setup({"wait": 12.34})
    events = analyze(client, case_id)
    waits = [data for name, data in events if name == "rate_limit"]
    assert len(waits) == 1
    assert waits[0]["wait_seconds"] == 12.3
    assert waits[0]["model"] == deps.get_settings().llm.analysis_model
    assert waits[0]["remaining_requests_today"] == 41


def test_invalid_output_streams_error_with_report_id_then_done(setup):
    client, _, case_id = setup({"llm": "invalid"})
    events = analyze(client, case_id)
    assert [name for name, _ in events][-2:] == ["error", "done"]
    error = events[-2][1]
    assert error["message"].startswith("Sortie du modèle invalide après 2 tentatives")
    assert error["action"] == "Relancer l'analyse."
    assert error["mode"] == "llm"
    assert uuid.UUID(error["report_id"])


def test_postprocess_error_streams_its_message(setup):
    client, _, case_id = setup({"llm": "error"})
    error = next(d for n, d in analyze(client, case_id) if n == "error")
    assert error["message"] == "Post-traitement impossible (boom)"
    assert error["action"] == "Réessayer."


def test_daily_quota_stops_compare_after_mode_a(setup):
    client, fake, case_id = setup({"llm": DailyQuotaExceededError("quota")})
    events = analyze(client, case_id, mode="compare")
    errors = [d for n, d in events if n == "error"]
    assert len(errors) == 1
    assert errors[0]["message"] == "Quota Groq du jour épuisé."
    assert errors[0]["report_id"] is None
    assert [m for m, _ in fake.calls] == ["llm"]  # le mode B n'est pas lancé
    assert events[-1][0] == "done"


def test_embedding_quota_makes_mode_b_unavailable(setup):
    client, _, case_id = setup({"rag": EmbeddingQuotaExhaustedError("quota")})
    events = analyze(client, case_id, mode="compare")
    assert [d["mode"] for n, d in events if n == "report"] == ["llm"]
    error = next(d for n, d in events if n == "error")
    assert error["message"] == "Quota Gemini du jour épuisé : le mode B est indisponible."
    assert error["action"] == "Lancer le mode A."


def test_second_analysis_waits_for_the_first(setup):
    client, fake, case_id = setup()
    fake.gate = threading.Event()
    results: dict[str, list] = {}

    def run(name: str) -> None:
        results[name] = analyze(client, case_id)

    first = threading.Thread(target=run, args=("first",))
    first.start()
    assert fake.started.wait(5)
    second = threading.Thread(target=run, args=("second",))
    second.start()
    time.sleep(0.3)
    fake.gate.set()
    first.join(10)
    second.join(10)
    queue = [d for n, d in results["second"] if n == "stage" and d["id"] == "queue"]
    assert [q["status"] for q in queue] == ["running", "done"]
    assert queue[0]["label"] == "En attente de la fin de l'analyse en cours…"
    assert not any(d["id"] == "queue" for n, d in results["first"] if n == "stage")
    assert fake.max_running == 1
    assert [n for n, _ in results["second"]][-2:] == ["report", "done"]


def test_client_disconnect_still_persists_and_releases_lock(setup):
    _client, fake, case_id = setup({"slow_storage": 0.3})
    alert_case = uuid.UUID(case_id)
    with deps.get_session_factory()() as session:
        alert = load_case_alert(session, alert_case, deps.get_settings())
    work = analysis_work(fake, alert, ["llm"], deps.get_settings().llm.analysis_model)

    async def read_first_then_close() -> str:
        stream = stream_worker(work)
        first = await stream.__anext__()
        await stream.aclose()  # le client ferme le flux au milieu de l'analyse
        return first

    assert asyncio.run(read_first_then_close()).startswith("event: stage")
    assert deps.ANALYSIS_LOCK.acquire(timeout=5)  # libéré une fois le travail fini
    deps.ANALYSIS_LOCK.release()
    with deps.get_session_factory()() as session:
        count = session.scalar(
            select(func.count()).select_from(Report).where(Report.conversation_id == alert_case)
        )
    assert count == 1


def test_analyze_unknown_case_is_404_and_drifted_case_is_409(setup):
    client, fake, case_id = setup()
    unknown = client.post(f"/api/cases/{uuid.uuid4()}/analyze", json={"mode": "llm"})
    assert unknown.status_code == 404
    with deps.get_session_factory()() as session:
        session.execute(
            update(Conversation)
            .where(Conversation.id == uuid.UUID(case_id))
            .values(selection_hash="0" * 64)
        )
        session.commit()
    drifted = client.post(f"/api/cases/{case_id}/analyze", json={"mode": "llm"})
    assert drifted.status_code == 409
    assert "réimporter" in drifted.json()["detail"]
    assert fake.calls == []


def test_missing_api_key_is_503(api_env):
    client = api_env()
    case = client.post(
        "/api/cases", files=[("files", ("w.json", whoami_json(), "application/json"))]
    ).json()
    response = client.post(f"/api/cases/{case['id']}/analyze", json={"mode": "llm"})
    assert response.status_code == 503
    assert "GROQ_API_KEY" in response.json()["detail"]


def test_unknown_mode_is_422(setup):
    client, _, case_id = setup()
    assert client.post(f"/api/cases/{case_id}/analyze", json={"mode": "x"}).status_code == 422
