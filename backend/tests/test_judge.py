"""Juge par paires (cadrage § 6.4) : aveuglement, échantillon, sortie, file reprenable."""

import json

import httpx
import pytest
from pydantic import SecretStr

from src.evaluation.judge import (
    JudgeTask,
    SampleCase,
    case_block,
    judge_messages,
    judge_sample,
    judge_summary,
    parse_verdict,
    reversed_refs,
    run_queue,
    strip_references,
    unblind,
    x_mode_for,
)
from src.llm.cache import LLMResponse
from src.llm.gemini_client import GeminiJudgeClient, JudgeQuotaExhaustedError
from src.llm.prompts import JUDGE_SYSTEM_PROMPT, CaseView, build_messages

VIEW = CaseView(summary={"hosts": ["WS1"]}, lines=['{"ref":"E001","CommandLine":"whoami"}'])
VERDICT = {
    "x": {"summary": 4, "hypotheses": 3, "recommendations": 5},
    "y": {"summary": 2, "hypotheses": 2, "recommendations": 3},
    "preference": "X",
    "justification": "X est plus précis.",
}


def test_order_is_reproducible():
    refs = [f"case-{i}" for i in range(200)]
    first = [x_mode_for("camp", r) for r in refs]
    assert first == [x_mode_for("camp", r) for r in refs]
    assert set(first) == {"llm", "rag"}  # les deux ordres existent
    assert x_mode_for("camp", "case-1", reversed=True) != x_mode_for("camp", "case-1")


def test_references_removed_and_labels_neutral():
    report = {"executive_summary": "s", "references": [{"type": "sigma", "id": "r", "title": "T"}]}
    assert "references" not in strip_references(report)
    assert "references" in report  # l'original n'est pas modifié
    messages = judge_messages("[RÉSUMÉ DU CAS]\n{}", [("T1003.006", "DCSync")], report, report)
    user = messages[1]["content"]
    assert "[RAPPORT X]" in user and "[RAPPORT Y]" in user
    assert '"references"' not in user
    assert "rag" not in user.lower() and "llm" not in user.lower()
    assert messages[0]["content"] == JUDGE_SYSTEM_PROMPT


def test_prompt_contains_no_rule_title_or_filename():
    # Le cas vient de la requête d'analyse ; le contexte RAG (titres Sigma) est retiré.
    rag = build_messages(VIEW, "[sigma rule-1] Mimikatz Detection (titre de règle)")
    request = {"body": {"messages": rag}}
    block = case_block(request)
    assert block.startswith("[RÉSUMÉ DU CAS]")
    assert "Mimikatz Detection" not in block and "[CONTEXTE RAG]" not in block
    assert '"CommandLine":"whoami"' in block


def test_judge_sample_strata():
    cases = (
        [SampleCase(f"m{i}", "mordor", ["T1"], [f"TA000{i % 3}"]) for i in range(60)]
        + [SampleCase(f"e{i}", "evtx", ["T1"] if i < 30 else [], ["TA0006"]) for i in range(40)]
        + [SampleCase(f"b{i}", "benign", [], []) for i in range(9)]
    )
    sample = judge_sample(cases)
    corpora = [ref[0] for ref in sample]
    assert (corpora.count("m"), corpora.count("e"), corpora.count("b")) == (36, 18, 6)
    assert all(int(ref[1:]) < 30 for ref in sample if ref[0] == "e")  # C2 au niveau technique
    assert sample == judge_sample(list(reversed(cases)))  # déterministe


def test_reversed_pairs():
    sample = [f"c{i}" for i in range(60)]
    picked = reversed_refs(sample)
    assert len(picked) == 10 and set(picked) <= set(sample)
    assert picked == reversed_refs(list(reversed(sample)))


def test_judge_output_schema():
    verdict = parse_verdict(json.dumps(VERDICT))
    assert verdict.preference == "X" and verdict.x.recommendations == 5
    with pytest.raises(ValueError):
        parse_verdict(json.dumps({**VERDICT, "x": {**VERDICT["x"], "summary": 6}}))
    with pytest.raises(ValueError):
        parse_verdict("pas du JSON")


def test_unblind_maps_labels_back_to_modes():
    result = unblind(parse_verdict(json.dumps(VERDICT)), x_mode="rag")
    assert result["winner"] == "rag"
    assert result["rag"]["summary"] == 4 and result["llm"]["summary"] == 2


def test_judge_summary_win_rate_position_and_kappa():
    def outcome(winner, rag=4, llm=2):
        return {
            "winner": winner,
            "rag": {"summary": rag, "hypotheses": rag, "recommendations": rag},
            "llm": {"summary": llm, "hypotheses": llm, "recommendations": llm},
        }

    main = {
        "c1": outcome("rag"),
        "c2": outcome("rag"),
        "c3": outcome("llm", 2, 4),
        "c4": outcome("tie", 3, 3),
    }
    swapped = {"c1": outcome("rag"), "c3": outcome("rag")}
    human = {"c1": outcome("rag"), "c2": outcome("llm", 2, 4)}
    summary = judge_summary(main, swapped, human)
    assert summary["pairs"] == 4
    assert summary["sign_test"]["wins"] == 2 and summary["sign_test"]["losses"] == 1
    assert summary["position_consistency"] == {"pairs": 2, "consistent": 1, "rate": 0.5}
    assert summary["calibration"]["pairs"] == 2
    assert summary["calibration"]["preference_agreement"] == 0.5


class FakeCache:
    def __init__(self):
        self.rows, self.errors = {}, []

    def get(self, key):
        return self.rows.get(key)

    def put(self, key, purpose, request, response):
        assert purpose == "judge" and "x-goog-api-key" not in json.dumps(request)
        self.rows[key] = LLMResponse(**{**response.__dict__, "from_cache": True})
        return None

    def log_error(self, key, purpose, request, *, error, http_status=None, latency_ms=None):
        self.errors.append((http_status, error))


def _client(handler, cache):
    return GeminiJudgeClient(
        SecretStr("secret-key"),
        "gemini-test",
        temperature=0.0,
        cache=cache,
        rpm=5,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
    )


def test_gemini_client_sends_schema_and_caches():
    calls = []

    def handler(request):
        calls.append(request)
        assert request.headers["x-goog-api-key"] == "secret-key"
        body = json.loads(request.content)
        assert body["generationConfig"]["responseMimeType"] == "application/json"
        assert "responseJsonSchema" in body["generationConfig"]
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {"content": {"parts": [{"text": json.dumps(VERDICT)}]}, "finishReason": "STOP"}
                ],
                "usageMetadata": {
                    "promptTokenCount": 100,
                    "candidatesTokenCount": 20,
                    "thoughtsTokenCount": 7,
                },
            },
        )

    cache = FakeCache()
    client = _client(handler, cache)
    first = client.generate(
        [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}], {"type": "object"}
    )
    assert json.loads(first.content)["preference"] == "X"
    assert (first.prompt_tokens, first.completion_tokens, first.reasoning_tokens) == (100, 20, 7)
    again = client.generate(
        [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}], {"type": "object"}
    )
    assert again.from_cache and len(calls) == 1


def test_gemini_daily_quota_stops():
    def handler(request):
        return httpx.Response(
            429,
            json={
                "error": {
                    "message": "quota",
                    "details": [
                        {
                            "violations": [
                                {"quotaId": "GenerateRequestsPerDayPerProjectPerModel-FreeTier"}
                            ]
                        }
                    ],
                }
            },
        )

    cache = FakeCache()
    with pytest.raises(JudgeQuotaExhaustedError):
        _client(handler, cache).generate([{"role": "user", "content": "u"}], {"type": "object"})
    assert cache.errors and cache.errors[0][0] == 429


def test_quota_stops_queue_and_resume():
    tasks = [JudgeTask(judgment_id=i, source_ref=f"c{i}") for i in range(4)]
    done = []

    def call(task):
        if task.judgment_id == 2:
            raise JudgeQuotaExhaustedError("quota")
        return {"ok": task.judgment_id}

    progress = run_queue(tasks, call, lambda task, result: done.append(task.judgment_id), budget=10)
    assert done == [0, 1] and progress == {
        "done": 2,
        "failed": 0,
        "pending": 2,
        "stopped_on_quota": True,
    }
    progress = run_queue(tasks[2:], lambda t: {}, lambda t, r: done.append(t.judgment_id), budget=1)
    assert done == [0, 1, 2] and progress["pending"] == 1 and progress["stopped_on_quota"] is True
