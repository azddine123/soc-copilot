"""Routes de l'évaluation : campagnes, résumé, exports, calibration humaine à l'aveugle."""

import json
import uuid

import pytest

from api import deps
from src.knowledge.attack import AttackCatalog
from src.llm.prompts import CaseView, build_messages
from src.storage.models import (
    AnalysisMode,
    AnnotationSource,
    Conversation,
    EvalCase,
    EvalCorpus,
    EvalItemStatus,
    Evaluation,
    EvaluationRun,
    JudgeSource,
    JudgeStatus,
    Judgment,
    LLMCall,
    LLMCallPurpose,
    LLMCallStatus,
    Report,
    ReportStatus,
    Verdict,
)
from tests.test_analyzer import good_output
from tests.test_attack import BUNDLE

pytestmark = pytest.mark.integration

VIEW = CaseView(summary={"hosts": ["WS1"]}, lines=['{"ref":"E001","CommandLine":"whoami /user"}'])


@pytest.fixture
def client(api_env, tmp_path):
    path = tmp_path / "attack.json"
    path.write_text(json.dumps(BUNDLE), encoding="utf-8")
    catalog = AttackCatalog.from_stix(path)
    made = api_env()
    made.app.dependency_overrides[deps.get_attack_catalog] = lambda: catalog
    return made


def _seed(official: bool = False) -> uuid.UUID:
    """Une campagne : un cas Mordor jugé A et B, un humain en attente de calibration."""
    with deps.get_session_factory()() as session:
        conversation = Conversation(title="cas")
        run = EvaluationRun(name=f"run-{uuid.uuid4().hex[:6]}", config={"official": official})
        case = EvalCase(
            corpus=EvalCorpus.MORDOR,
            source_ref=f"SDWIN-{uuid.uuid4().hex[:8]}",
            expected_techniques=["T1059.001"],
            expected_tactics=["TA0002"],
            expected_verdict=Verdict.TP,
            annotation_source=AnnotationSource.DATASET,
            raw_labels={},
        )
        session.add_all([conversation, run, case])
        session.flush()
        call = LLMCall(
            cache_key=uuid.uuid4().hex,
            purpose=LLMCallPurpose.ANALYSIS,
            provider="groq",
            model="m",
            status=LLMCallStatus.OK,
            request={"body": {"messages": build_messages(VIEW, None)}},
        )
        session.add(call)
        session.flush()
        for mode in (AnalysisMode.LLM, AnalysisMode.RAG):
            report = Report(
                conversation_id=conversation.id,
                mode=mode,
                status=ReportStatus.OK,
                provider="groq",
                model="m",
                prompt_version="analysis-v2",
                prompt_hash="0" * 64,
                llm_call_id=call.id,
                output={"output": good_output(), "mode": mode.value},
                verification={"evidence": [], "rates": {}},
                prompt_tokens=1000,
                completion_tokens=200,
            )
            session.add(report)
            session.flush()
            session.add(
                Evaluation(
                    run_id=run.id,
                    case_id=case.id,
                    mode=mode,
                    status=EvalItemStatus.DONE,
                    report_id=report.id,
                    metrics={"server_latency_ms": 900},
                )
            )
        session.add(
            Judgment(
                run_id=run.id,
                case_id=case.id,
                source=JudgeSource.HUMAN,
                reversed=False,
                x_mode=AnalysisMode.RAG,
                status=JudgeStatus.PENDING,
            )
        )
        session.commit()
        return run.id


def test_runs_list_labels_dev(client):
    run_id = _seed()
    runs = client.get("/api/evaluation/runs").json()
    mine = next(r for r in runs if r["id"] == str(run_id))
    assert mine["official"] is False and mine["label"] == "campagne de développement"
    assert mine["counts"] == {"done": 2, "failed": 0, "pending": 0}


def test_summary_matches_aggregate(client):
    run_id = _seed()
    summary = client.get(f"/api/evaluation/runs/{run_id}").json()
    assert summary["run"]["official"] is False
    assert summary["by_mode"]["llm"]["valid_json"]["mean"] == 1.0
    assert summary["by_mode"]["rag"]["prompt_tokens"]["mean"] == 1000.0
    assert summary["judge"]["pairs"] == 0
    assert {m["key"] for m in summary["metrics"]} >= {"f1_technique", "recall@5"}
    assert client.get(f"/api/evaluation/runs/{uuid.uuid4()}").status_code == 404


def test_cases_list(client):
    run_id = _seed()
    cases = client.get(f"/api/evaluation/runs/{run_id}/cases").json()
    assert [c["mode"] for c in cases] == ["llm", "rag"]
    assert "f1_technique" in cases[0]["metrics"]


def test_export_csv(client):
    run_id = _seed()
    response = client.get(f"/api/evaluation/runs/{run_id}/export?format=csv")
    assert response.headers["content-type"].startswith("text/csv")
    assert "attachment" in response.headers["content-disposition"]
    assert response.text.splitlines()[0].startswith("metric,label,higher_is_better")
    markdown = client.get(f"/api/evaluation/runs/{run_id}/export?format=md")
    assert "ne compte pas" in markdown.text


def test_calibration_is_blind(client):
    run_id = _seed()
    pair = client.get(f"/api/evaluation/calibration/next?run={run_id}").json()
    assert pair["remaining"] == 1
    text = json.dumps(pair)
    assert "x_mode" not in text and '"rag"' not in text and '"llm"' not in text
    assert "references" not in pair["report_x"]
    assert pair["case_text"].startswith("[RÉSUMÉ DU CAS]")
    assert "source_ref" not in pair


def test_calibration_saves_human_judgment(client):
    run_id = _seed()
    pair = client.get(f"/api/evaluation/calibration/next?run={run_id}").json()
    scores = {"summary": 4, "hypotheses": 4, "recommendations": 3}
    body = {"x": scores, "y": scores, "preference": "tie", "justification": "Équivalents."}
    saved = client.post(f"/api/evaluation/calibration/{pair['judgment_id']}", json=body)
    assert saved.status_code == 200
    assert client.get(f"/api/evaluation/calibration/next?run={run_id}").json() is None
    again = client.post(f"/api/evaluation/calibration/{pair['judgment_id']}", json=body)
    assert again.status_code == 409
    bad = {**body, "x": {**scores, "summary": 9}}
    url = f"/api/evaluation/calibration/{pair['judgment_id']}"
    assert client.post(url, json=bad).status_code == 422
