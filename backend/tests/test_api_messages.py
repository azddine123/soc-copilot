"""Questions de suivi : prompt sans fuite, flux de tokens, messages enregistrés, erreurs."""

import json
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select

from api import deps
from src.llm.groq_client import DailyQuotaExceededError
from src.storage.models import (
    AnalysisMode,
    Message,
    MessageRole,
    Report,
    ReportStatus,
)
from tests.api_fixtures import whoami_json
from tests.test_analyzer import good_output

pytestmark = pytest.mark.integration


class FakeStreamLLM:
    """Client factice : rejoue des fragments, éventuellement suivis d'une erreur."""

    def __init__(self, fragments: list[str], error: Exception | None = None) -> None:
        self.fragments = fragments
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def stream_chat(self, messages, *, model, params, purpose="followup"):
        self.calls.append({"messages": messages, "model": model, "params": params})
        yield from self.fragments
        if self.error is not None:
            raise self.error

    def remaining_requests_today(self, _model: str) -> None:
        return None


def parse_sse(text: str) -> list[tuple[str, dict[str, Any]]]:
    events = []
    for frame in text.strip().split("\n\n"):
        name_line, data_line = frame.split("\n")
        events.append((name_line.removeprefix("event: "), json.loads(data_line[6:])))
    return events


def _setup(api_env, llm: FakeStreamLLM, *, with_report: bool = True):
    client = api_env()
    client.app.dependency_overrides[deps.get_analyzer] = lambda: SimpleNamespace(
        llm=llm, retriever=None
    )
    case = client.post(
        "/api/cases",
        files=[("files", ("empire_secret_dataset.json", whoami_json(), "application/json"))],
    ).json()
    if with_report:
        with deps.get_session_factory()() as session:
            session.add(
                Report(
                    conversation_id=uuid.UUID(case["id"]),
                    mode=AnalysisMode.LLM,
                    status=ReportStatus.OK,
                    provider="groq",
                    model="m",
                    prompt_version="analysis-v2",
                    prompt_hash="0" * 64,
                    output={"output": good_output(), "mode": "llm"},
                )
            )
            session.commit()
    return client, case["id"]


def _ask(client, case_id: str, question: str = "Qui a lancé whoami ?", mode: str = "llm"):
    return client.post(f"/api/cases/{case_id}/messages", json={"question": question, "mode": mode})


def _messages(case_id: str) -> list[Message]:
    with deps.get_session_factory()() as session:
        return list(
            session.scalars(
                select(Message)
                .where(Message.conversation_id == uuid.UUID(case_id))
                .order_by(Message.created_at)
            ).all()
        )


def test_followup_route_streams_tokens_and_stores_both_messages(api_env):
    llm = FakeStreamLLM(["Le compte ", "**alice** (E001)."])
    client, case_id = _setup(api_env, llm)
    response = _ask(client, case_id)
    assert response.status_code == 200
    events = parse_sse(response.text)
    names = [name for name, _ in events]
    stages = [(d["id"], d["status"]) for n, d in events if n == "stage"]
    assert stages == [("llm", "running"), ("llm", "done")]
    assert names.index("token") < names.index("stage", 1)  # tokens pendant l'étape llm
    assert [d["text"] for n, d in events if n == "token"] == ["Le compte ", "**alice** (E001)."]
    assert "report" not in names
    assert names[-1] == "done"
    message_id = events[-1][1]["message_id"]
    stored = _messages(case_id)
    assert [(m.role, m.content) for m in stored] == [
        (MessageRole.USER, "Qui a lancé whoami ?"),
        (MessageRole.ASSISTANT, "Le compte **alice** (E001)."),
    ]
    assert str(stored[1].id) == message_id
    assert stored[1].mode == AnalysisMode.LLM
    params = llm.calls[0]["params"]
    assert params["max_completion_tokens"] == deps.get_settings().followup.max_completion_tokens


def test_followup_prompt_never_leaks_rule_titles_or_filenames(api_env):
    llm = FakeStreamLLM(["ok"])
    client, case_id = _setup(api_env, llm)
    _ask(client, case_id)
    prompt = json.dumps(llm.calls[0]["messages"], ensure_ascii=False)
    for forbidden in ("Whoami With User Flag", "empire_secret_dataset", "attack.t1033"):
        assert forbidden not in prompt
    assert "T1033" in prompt  # technique citée par le rapport, pas par une règle
    assert "Qui a lancé whoami ?" in prompt


def test_followup_history_feeds_the_next_question(api_env):
    llm = FakeStreamLLM(["réponse"])
    client, case_id = _setup(api_env, llm)
    _ask(client, case_id, "première question")
    _ask(client, case_id, "seconde question")
    second_prompt = llm.calls[1]["messages"][1]["content"]
    assert "première question" in second_prompt
    assert "Copilote : réponse" in second_prompt


def test_followup_without_ok_report_is_409(api_env):
    client, case_id = _setup(api_env, FakeStreamLLM(["x"]), with_report=False)
    response = _ask(client, case_id)
    assert response.status_code == 409
    assert "lancer d'abord une analyse" in response.json()["detail"].lower()
    assert _messages(case_id) == []


def test_quota_during_stream_sends_error_and_keeps_no_partial_answer(api_env):
    llm = FakeStreamLLM(["Le compte "], DailyQuotaExceededError("quota"))
    client, case_id = _setup(api_env, llm)
    events = parse_sse(_ask(client, case_id).text)
    assert [n for n, _ in events][-3:] == ["token", "error", "done"]
    assert events[-2][1]["message"] == "Quota Groq du jour épuisé."
    assert events[-1][1] == {"message_id": None}
    assert [m.role for m in _messages(case_id)] == [MessageRole.USER]


def test_followup_mode_b_without_retriever_is_503(api_env):
    client, case_id = _setup(api_env, FakeStreamLLM(["x"]))
    assert _ask(client, case_id, mode="rag").status_code == 503
