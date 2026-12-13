"""Orchestrateur ``analyzer.run`` : modes A et B, relance, champs calculés, anonymisation."""

import copy
import json
import re
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from src.analysis.analyzer import Analyzer
from src.analysis.case_alert import CaseAlert
from src.core.config import get_settings
from src.detection.sigma_compiler import compile_rules
from src.llm.cache import LLMResponse
from src.llm.prompts import ALERT_HEADER, RAG_HEADER, SUMMARY_HEADER
from src.pipeline.case_import import prepare_case
from src.rag.retriever import RetrievedChunk
from src.storage.models import (
    CaseOrigin,
    Conversation,
    Message,
    Report,
    ReportStatus,
    Retrieval,
)
from src.storage.repository import save_case
from tests.test_case_import import SYSMON, source
from tests.test_migrations import engine_for, fresh_url, migrated_url  # noqa: F401
from tests.test_schemas import EXAMPLE
from tests.test_sigma import WHOAMI

RECORD = {
    "EventID": "1",
    "Channel": SYSMON,
    "Computer": "WS1.lab.local",
    "UtcTime": "2026-01-01 10:00:00.000",
    "User": "LAB\\alice",
    "ProcessGuid": "{W}",
    "ParentProcessGuid": "{C}",
    "Image": "C:\\Windows\\System32\\whoami.exe",
    "ParentImage": "C:\\Windows\\System32\\cmd.exe",
    "CommandLine": "whoami /user",
}


def make_alert(case_id=None) -> CaseAlert:
    ruleset = compile_rules([("whoami.yml", WHOAMI)], release="test")
    prepared = prepare_case([source("secret_name.json", RECORD)], ruleset, get_settings())
    return CaseAlert.from_prepared(prepared, case_id)


def good_output(host: str = "WS1.lab.local", account: str = "alice") -> dict[str, Any]:
    data = copy.deepcopy(EXAMPLE)
    data["scope"] = {
        "affected_hosts": [host],
        "affected_accounts": [account],
        "blast_radius": "",
    }
    data["iocs"] = {"ipv4": [], "fqdn": [], "file_hashes_sha256": [], "urls": []}
    data["observables"] = {"command_lines": [{"event_ref": "E001", "value": "whoami /user"}]}
    data["timeline"] = [
        {
            "timestamp": "2026-01-01T10:00:00Z",
            "event_code": "1",
            "event_ref": "E001",
            "action": "",
        }
    ]
    data["ttp_mapping"] = [
        {
            "technique_id": "T1033",
            "technique": "System Owner/User Discovery",
            "tactic": "discovery",
            "evidence": [
                {
                    "event_ref": "E001",
                    "field": "CommandLine",
                    "value": "whoami /user",
                    "explanation": "",
                }
            ],
        }
    ]
    data["references"] = [{"type": "mitre", "id": "T1033", "title": ""}]
    return data


class FakeLLM:
    def __init__(self, contents: list[str] | None = None, finish: str = "stop") -> None:
        self.contents = contents
        self.finish = finish
        self.calls: list[dict[str, Any]] = []

    def chat(self, messages, *, model, schema, params, repetition, attempt=0) -> LLMResponse:
        self.calls.append(
            {
                "messages": messages,
                "model": model,
                "schema": schema,
                "params": params,
                "repetition": repetition,
                "attempt": attempt,
            }
        )
        if self.contents is not None:
            content = self.contents[min(len(self.calls) - 1, len(self.contents) - 1)]
        else:
            content = json.dumps(good_output())
        return LLMResponse(
            content=content,
            finish_reason=self.finish,
            prompt_tokens=1000,
            completion_tokens=300,
            cached_tokens=200,
            reasoning_tokens=40,
            latency_ms=900,
            server_latency_ms=400,
            cost_usd_equivalent=0.001,
        )


class FakeRetriever:
    def __init__(self) -> None:
        self.queries: list[str] = []
        self.last_embedding_tokens = 12
        self.last_embedding_from_cache = False

    def search(self, query: str) -> list[RetrievedChunk]:
        self.queries.append(query)
        return [
            RetrievedChunk(
                rank=1,
                chunk_id="T1033#0",
                doc_id="T1033",
                source="attack",
                title="System Owner/User Discovery",
                text="Adversaries may attempt to identify the primary user.",
                score=0.81,
                metadata={"source": "attack", "doc_id": "T1033"},
            )
        ]


def analyzer(llm=None, retriever=None, session_factory=None, settings=None) -> Analyzer:
    return Analyzer(
        settings or get_settings(),
        llm or FakeLLM(),
        retriever if retriever is not None else FakeRetriever(),
        session_factory,
    )


def test_mode_a_never_calls_retriever() -> None:
    retriever = FakeRetriever()
    llm = FakeLLM()
    result = analyzer(llm, retriever).run(make_alert(), use_rag=False)
    assert result.status == "ok"
    assert retriever.queries == []
    assert result.retrieved == []
    assert RAG_HEADER not in llm.calls[0]["messages"][1]["content"]
    assert result.report is not None and result.report.mode == "llm"


def test_mode_b_injects_context_and_records_retrievals() -> None:
    retriever = FakeRetriever()
    llm = FakeLLM()
    result = analyzer(llm, retriever).run(make_alert(), use_rag=True)
    assert result.status == "ok"
    assert len(retriever.queries) == 1
    assert "whoami.exe" in retriever.queries[0]
    user = llm.calls[0]["messages"][1]["content"]
    assert user.startswith(RAG_HEADER)
    assert "[T1033] System Owner/User Discovery (attack)" in user
    assert [c.doc_id for c in result.retrieved] == ["T1033"]
    assert result.metrics["embedding_tokens"] == 12
    assert result.metrics["context_chunks"] == 1
    assert result.report.mode == "rag"


def test_analyzer_retries_once_then_records_invalid() -> None:
    llm = FakeLLM(contents=['{"triage": tronqué', "{}"], finish="length")
    result = analyzer(llm).run(make_alert(), use_rag=False, repetition=2)
    assert result.status == "invalid"
    assert result.report is None
    assert [(c["attempt"], c["repetition"]) for c in llm.calls] == [(0, 2), (1, 2)]
    # La relance change de graine (seed = attempt), même règle dans les deux modes.
    assert [c["params"]["seed"] for c in llm.calls] == [0, 1]
    assert result.metrics["attempts"] == 2
    assert result.metrics["prompt_tokens"] == 2000  # les deux tentatives sont comptées
    assert "length" in result.error


def test_valid_retry_after_invalid_first_answer_is_ok() -> None:
    llm = FakeLLM(contents=["pas du json", json.dumps(good_output())])
    result = analyzer(llm).run(make_alert(), use_rag=False)
    assert result.status == "ok"
    assert result.metrics["attempts"] == 2


def test_report_contains_computed_fields() -> None:
    llm = FakeLLM()
    result = analyzer(llm).run(make_alert(), use_rag=False)
    report = result.report
    assert report.kill_chain == {"T1033": "Actions on Objectives"}
    assert report.process_tree[0]["id"] == "{C}"
    assert report.process_tree[0]["children"][0]["id"] == "{W}"
    assert report.graph["main_path"] == ["{C}", "{W}"]
    whoami = next(n for n in report.graph["nodes"] if n["id"] == "{W}")
    assert whoami["badges"] == [{"technique": "T1033", "verified": True}]
    assert report.verification["evidence"][0]["status"] == "verified"
    assert report.verification["rates"]["scope"]["selected"]["verified_rate"] == 1.0
    assert report.alert_source == "Sigma : 1 règle déclenchée"
    assert report.prompt_version == "analysis-v3"
    assert report.model == get_settings().llm.analysis_model
    assert report.clipped == {}
    metrics = result.metrics
    assert metrics["prompt_tokens"] == 1000
    assert metrics["cached_tokens"] == 200
    assert metrics["reasoning_tokens"] == 40
    assert metrics["server_latency_ms"] == 400
    assert metrics["from_cache"] is False
    assert metrics["attempts"] == 1
    assert len(metrics["prompt_hash"]) == 64
    params = llm.calls[0]["params"]
    assert params == {
        "temperature": 0.0,
        "reasoning_effort": "low",
        "seed": 0,
        "max_completion_tokens": 2700,
    }
    assert llm.calls[0]["schema"]["type"] == "object"


def test_dev_model_override_is_used() -> None:
    llm = FakeLLM()
    result = analyzer(llm).run(make_alert(), use_rag=False, model="openai/gpt-oss-20b")
    assert llm.calls[0]["model"] == "openai/gpt-oss-20b"
    assert result.report.model == "openai/gpt-oss-20b"


def _case_part(messages: list[dict[str, str]]) -> str:
    user = messages[1]["content"]
    return user[user.index(SUMMARY_HEADER) :]


def test_same_case_same_events_in_both_modes() -> None:
    llm = FakeLLM()
    engine = analyzer(llm)
    alert = make_alert()
    engine.run(alert, use_rag=False)
    engine.run(alert, use_rag=True)
    mode_a, mode_b = (call["messages"] for call in llm.calls)
    assert mode_a[0] == mode_b[0]
    assert _case_part(mode_a) == _case_part(mode_b)
    assert ALERT_HEADER in _case_part(mode_a)
    assert llm.calls[0]["params"] == llm.calls[1]["params"]


def test_alert_never_contains_rule_title_or_filename() -> None:
    llm = FakeLLM()
    analyzer(llm).run(make_alert(), use_rag=True)
    sent = json.dumps(llm.calls[0]["messages"], ensure_ascii=False).lower()
    assert "whoami with user flag" not in sent
    assert "secret_name" not in sent


def test_prompt_budget_error_never_calls_llm(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKEN_BUDGET__CASE_ALERT", "10")
    get_settings.cache_clear()
    llm = FakeLLM()
    result = analyzer(llm, settings=get_settings()).run(make_alert(), use_rag=False)
    assert result.status == "error"
    assert "case_alert" in result.error
    assert llm.calls == []


def test_anonymized_run_deanonymizes_before_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANONYMIZATION__ENABLED", "true")
    monkeypatch.setenv("ANONYMIZATION_SALT", "sel-de-test")
    get_settings.cache_clear()
    settings = get_settings()

    class EchoLLM(FakeLLM):
        """Reprend les pseudonymes vus dans le prompt, comme le ferait le modèle."""

        def chat(self, messages, **kwargs) -> LLMResponse:
            user = messages[1]["content"]
            host = re.search(r"HOST_[0-9a-f]{8}", user).group(0)
            account = re.search(r"USER_[0-9a-f]{8}", user).group(0)
            self.contents = [json.dumps(good_output(host=host, account=account))]
            return super().chat(messages, **kwargs)

    llm = EchoLLM()
    retriever = FakeRetriever()
    result = analyzer(llm, retriever, settings=settings).run(make_alert(), use_rag=True)
    sent = json.dumps(llm.calls[0]["messages"], ensure_ascii=False)
    assert "WS1" not in sent and "alice" not in sent
    assert "WS1" not in retriever.queries[0] and "alice" not in retriever.queries[0]
    assert result.status == "ok"
    assert result.report.output.scope.affected_hosts == ["WS1.lab.local"]
    assert result.report.output.scope.affected_accounts == ["alice"]
    statuses = [item["status"] for item in result.report.verification["scope"]]
    assert statuses == ["verified", "verified"]


@pytest.mark.integration
def test_analyzer_persists_report_retrievals_and_message(migrated_url, engine_for):  # noqa: F811
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    ruleset = compile_rules([("whoami.yml", WHOAMI)], release="test")
    prepared = prepare_case([source("x.json", RECORD)], ruleset, get_settings())
    with factory() as session:
        case_id = save_case(session, prepared, title="cas", origin=CaseOrigin.UI)
        session.commit()
    alert = CaseAlert.from_prepared(prepared, case_id)
    result = analyzer(FakeLLM(), FakeRetriever(), factory).run(alert, use_rag=True)
    assert result.report_id is not None
    with factory() as session:
        report = session.get(Report, result.report_id)
        assert report.status == ReportStatus.OK
        assert report.mode == "rag"
        assert report.prompt_tokens == 1000
        assert report.embedding_tokens == 12
        assert report.output["output"]["ttp_mapping"][0]["technique_id"] == "T1033"
        assert report.verification["rates"]["evidence"]["selected"]["verified"] == 1
        rows = session.scalars(select(Retrieval).where(Retrieval.report_id == report.id)).all()
        assert [(r.rank, r.doc_id) for r in rows] == [(1, "T1033")]
        message = session.scalars(select(Message).where(Message.report_id == report.id)).one()
        assert message.role == "assistant"
        conversation = session.get(Conversation, case_id)
        assert conversation.status == "analyzed"
        assert conversation.severity == "High"


def test_create_analyzer_requires_groq_key() -> None:
    from src.analysis.factory import MissingApiKeyError, create_analyzer

    with pytest.raises(MissingApiKeyError, match="GROQ_API_KEY"):
        create_analyzer(get_settings(), session_factory=lambda: None, with_rag=False)


def test_create_analyzer_without_rag_has_no_retriever(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.analysis.factory import create_analyzer

    monkeypatch.setenv("GROQ_API_KEY", "gsk_test")
    get_settings.cache_clear()
    engine = create_analyzer(get_settings(), session_factory=lambda: None, with_rag=False)
    assert engine.retriever is None
    assert "gsk_test" not in repr(engine.llm)


def test_schema_rejection_by_provider_is_retried_then_invalid() -> None:
    from src.llm.groq_client import InvalidOutputError

    class RejectingLLM(FakeLLM):
        def chat(self, messages, **kwargs) -> LLMResponse:
            self.calls.append(kwargs)
            raise InvalidOutputError("HTTP 400 json_validate_failed", 400, "{")

    llm = RejectingLLM()
    result = analyzer(llm).run(make_alert(), use_rag=False, repetition=1)
    assert result.status == "invalid"
    assert [(c["attempt"], c["repetition"]) for c in llm.calls] == [(0, 1), (1, 1)]
    assert result.metrics["attempts"] == 2
    assert "json_validate_failed" in result.error


def test_anonymization_covers_non_ascii_names_in_summary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANONYMIZATION__ENABLED", "true")
    monkeypatch.setenv("ANONYMIZATION_SALT", "sel-de-test")
    get_settings.cache_clear()
    record = {**RECORD, "User": "LAB\\élodie", "Computer": "PC-ÉLODIE"}
    prepared = prepare_case([source("x.json", record)], None, get_settings())
    llm = FakeLLM()
    analyzer(llm, settings=get_settings()).run(CaseAlert.from_prepared(prepared, None), False)
    sent = json.dumps(llm.calls[0]["messages"], ensure_ascii=False).lower()
    assert "élodie" not in sent
    assert "\\u00e9lodie" not in sent


def test_postprocessing_failure_keeps_the_paid_call(monkeypatch: pytest.MonkeyPatch) -> None:
    import src.analysis.analyzer as module

    def broken_graph(*args, **kwargs):
        raise KeyError("ip:10.0.0.5")

    monkeypatch.setattr(module, "build_graph", broken_graph)
    llm = FakeLLM()
    result = analyzer(llm).run(make_alert(), use_rag=False)
    assert result.status == "error"
    assert "Post-traitement" in result.error and "KeyError" in result.error
    assert result.metrics["attempts"] == 1
    assert result.metrics["prompt_tokens"] == 1000  # l'appel payé reste compté
    assert len(llm.calls) == 1


def test_anonymized_case_near_the_budget_still_fits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANONYMIZATION__ENABLED", "true")
    monkeypatch.setenv("ANONYMIZATION_SALT", "sel-de-test")
    get_settings.cache_clear()
    settings = get_settings()
    records = [
        {
            **RECORD,
            "Computer": "WS1",
            "User": "LAB\\bob",
            "UtcTime": f"2026-01-01 10:{i // 60:02d}:{i % 60:02d}.000",
            "ProcessGuid": f"{{P{i}}}",
            "CommandLine": f"cmd.exe /c echo {i} " + "x " * 30,
        }
        for i in range(80)
    ]
    prepared = prepare_case([source("x.json", *records)], None, settings)
    assert prepared.selection.tokens > settings.token_budget.case_alert - 150  # budget plein
    llm = FakeLLM()
    result = analyzer(llm, settings=settings).run(CaseAlert.from_prepared(prepared, None), False)
    assert result.status == "ok", result.error
    assert "WS1" not in llm.calls[0]["messages"][1]["content"]


@pytest.mark.integration
def test_retrievals_record_which_chunks_were_in_the_prompt(migrated_url, engine_for):  # noqa: F811
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    prepared = prepare_case([source("x.json", RECORD)], None, get_settings())
    with factory() as session:
        case_id = save_case(session, prepared, title="cas", origin=CaseOrigin.UI)
        session.commit()

    class TwoChunks(FakeRetriever):
        def search(self, query: str) -> list[RetrievedChunk]:
            first = super().search(query)[0]
            huge = RetrievedChunk(2, "T1087#0", "T1087", "attack", "Account", "mot " * 3000, 0.7)
            return [first, huge]

    alert = CaseAlert.from_prepared(prepared, case_id)
    result = analyzer(FakeLLM(), TwoChunks(), factory).run(alert, use_rag=True)
    with factory() as session:
        rows = session.scalars(
            select(Retrieval)
            .where(Retrieval.report_id == result.report_id)
            .order_by(Retrieval.rank)
        ).all()
        assert [(r.rank, r.in_context) for r in rows] == [(1, True), (2, False)]
