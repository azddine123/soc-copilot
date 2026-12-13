"""Routes des rapports : détail, sources RAG, retours de l'analyste et exports."""

import uuid

import pytest
from sqlalchemy import select

from api import deps
from src.storage.models import (
    AnalysisMode,
    AnalystFeedback,
    Conversation,
    Report,
    ReportStatus,
    Retrieval,
)
from tests.api_fixtures import whoami_json
from tests.test_analyzer import good_output

pytestmark = pytest.mark.integration


def _case_and_report(client, status: ReportStatus = ReportStatus.OK) -> tuple[str, str]:
    case = client.post(
        "/api/cases", files=[("files", ("w.json", whoami_json(), "application/json"))]
    ).json()
    with deps.get_session_factory()() as session:
        report = Report(
            conversation_id=uuid.UUID(case["id"]),
            mode=AnalysisMode.RAG,
            status=status,
            provider="groq",
            model="openai/gpt-oss-120b",
            prompt_version="analysis-v2",
            prompt_hash="0" * 64,
            output={"output": good_output(), "mode": "rag"} if status == ReportStatus.OK else None,
            verification={"evidence": []},
            prompt_tokens=1200,
            completion_tokens=300,
            attempts=1,
            llm_latency_ms=900,
            total_latency_ms=1100,
        )
        session.add(report)
        session.flush()
        session.add_all(
            [
                Retrieval(
                    report_id=report.id,
                    rank=1,
                    chunk_id="attack:T1033#0",
                    doc_id="attack:T1033",
                    source="attack",
                    score=0.91,
                    excerpt="System Owner/User Discovery",
                    in_context=True,
                ),
                Retrieval(
                    report_id=report.id,
                    rank=2,
                    chunk_id="sigma:x#0",
                    doc_id="sigma:x",
                    source="sigma",
                    score=0.5,
                    excerpt="règle",
                    in_context=False,
                ),
            ]
        )
        session.commit()
        return case["id"], str(report.id)


def test_report_detail_includes_retrievals_with_in_context(api_env):
    client = api_env()
    case_id, report_id = _case_and_report(client)
    body = client.get(f"/api/reports/{report_id}").json()
    assert body["case_id"] == case_id
    assert body["mode"] == "rag"
    assert body["report"]["output"]["ttp_mapping"][0]["technique_id"] == "T1033"
    assert body["metrics"]["prompt_tokens"] == 1200
    assert body["metrics"]["attempts"] == 1
    assert [(r["rank"], r["in_context"]) for r in body["retrievals"]] == [(1, True), (2, False)]
    assert body["retrievals"][0]["doc_id"] == "attack:T1033"
    assert body["feedback"] is None


def test_unknown_report_is_404(api_env):
    client = api_env()
    assert client.get(f"/api/reports/{uuid.uuid4()}").status_code == 404


def test_feedback_updates_case_status_and_is_kept(api_env):
    client = api_env()
    case_id, report_id = _case_and_report(client)
    first = client.post(f"/api/reports/{report_id}/feedback", json={"action": "validated"})
    second = client.post(
        f"/api/reports/{report_id}/feedback",
        json={"action": "false_positive", "comment": "admin légitime"},
    )
    assert first.status_code == 201
    assert second.status_code == 201
    with deps.get_session_factory()() as session:
        assert session.get(Conversation, uuid.UUID(case_id)).status == "false_positive"
        actions = session.scalars(
            select(AnalystFeedback.action).order_by(AnalystFeedback.created_at)
        ).all()
    assert list(actions) == ["validated", "false_positive"]
    feedback = client.get(f"/api/reports/{report_id}").json()["feedback"]
    assert feedback["action"] == "false_positive"
    assert feedback["comment"] == "admin légitime"


def test_feedback_on_invalid_report_is_409(api_env):
    client = api_env()
    _, report_id = _case_and_report(client, ReportStatus.INVALID)
    response = client.post(f"/api/reports/{report_id}/feedback", json={"action": "validated"})
    assert response.status_code == 409


def test_export_json_is_an_attachment(api_env):
    client = api_env()
    _, report_id = _case_and_report(client)
    response = client.get(f"/api/reports/{report_id}/export", params={"format": "json"})
    assert response.status_code == 200
    short = report_id[:8]
    assert response.headers["content-disposition"] == f'attachment; filename="rapport-{short}.json"'
    assert response.json()["report"]["output"]["executive_summary"]


def test_export_navigator_layer(api_env):
    client = api_env()
    _, report_id = _case_and_report(client)
    response = client.get(f"/api/reports/{report_id}/export", params={"format": "navigator"})
    assert response.status_code == 200
    assert f"navigator-{report_id[:8]}.json" in response.headers["content-disposition"]
    layer = response.json()
    assert layer["domain"] == "enterprise-attack"
    assert [t["techniqueID"] for t in layer["techniques"]] == ["T1033"]


def test_export_of_invalid_report_is_409(api_env):
    client = api_env()
    _, report_id = _case_and_report(client, ReportStatus.INVALID)
    response = client.get(f"/api/reports/{report_id}/export", params={"format": "navigator"})
    assert response.status_code == 409
