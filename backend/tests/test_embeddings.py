"""Client d'embeddings Gemini : lots, ordre, débit, relances et secret (aucun appel réel)."""

import json
import logging

import httpx
import pytest
from pydantic import SecretStr

from src.knowledge.embeddings import EmbeddingError, EmbeddingQuotaExhaustedError, GeminiEmbedder

API_KEY = "AIza-test-secret-key-123"
DIMENSIONS = 4


class FakeClock:
    """Horloge et sommeil simulés : ``sleep`` avance le temps sans attendre."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _vector(text: str) -> list[float]:
    return [float(len(text)), 0.0, 0.0, 1.0]


def _ok(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    return httpx.Response(
        200,
        json={
            "embeddings": [
                {"values": _vector(r["content"]["parts"][0]["text"])} for r in body["requests"]
            ]
        },
    )


def _quota_error(quota_id: str, delay: str = "7s") -> httpx.Response:
    return httpx.Response(
        429,
        json={
            "error": {
                "code": 429,
                "status": "RESOURCE_EXHAUSTED",
                "message": "Quota exceeded.",
                "details": [
                    {
                        "@type": "type.googleapis.com/google.rpc.QuotaFailure",
                        "violations": [{"quotaId": quota_id}],
                    },
                    {"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": delay},
                ],
            }
        },
    )


def _embedder(handler, clock: FakeClock | None = None, **kwargs) -> GeminiEmbedder:
    clock = clock or FakeClock()
    options = {"rpm": 100, "tpm": 30000} | kwargs
    return GeminiEmbedder(
        SecretStr(API_KEY),
        "gemini-embedding-2",
        DIMENSIONS,
        transport=httpx.MockTransport(handler),
        clock=clock.time,
        sleep=clock.sleep,
        **options,
    )


def test_embed_batches_and_preserves_order():
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            {
                "headers": request.headers,
                "url": str(request.url),
                "body": json.loads(request.content),
            }
        )
        return _ok(request)

    texts = ["x" * (i + 1) for i in range(250)]
    vectors = _embedder(handler, rpm=1000).embed(texts, "RETRIEVAL_DOCUMENT")
    assert vectors == [_vector(text) for text in texts]
    assert [len(call["body"]["requests"]) for call in seen] == [100, 100, 50]
    first = seen[0]
    assert first["url"].endswith("/models/gemini-embedding-2:batchEmbedContents")
    assert first["headers"]["x-goog-api-key"] == API_KEY
    assert API_KEY not in first["url"]
    request = first["body"]["requests"][0]
    assert request["model"] == "models/gemini-embedding-2"
    assert request["taskType"] == "RETRIEVAL_DOCUMENT"
    assert request["outputDimensionality"] == DIMENSIONS


def test_rate_limit_counts_each_text_as_a_request():
    # Offre gratuite : chaque texte d'un lot compte pour une requête dans la limite par minute.
    clock = FakeClock()
    calls: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(clock.now)
        return _ok(request)

    _embedder(handler, clock, rpm=100).embed(["t"] * 150, "RETRIEVAL_DOCUMENT")
    assert len(calls) == 2
    assert calls[1] - calls[0] >= 60  # le 2e lot attend que la fenêtre d'une minute se libère


def test_rate_limit_respects_tokens_per_minute():
    clock = FakeClock()
    calls: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(clock.now)
        return _ok(request)

    text = "word " * 100  # environ 100 tokens
    _embedder(handler, clock, rpm=1000, tpm=1000).embed([text] * 12, "RETRIEVAL_DOCUMENT")
    assert len(calls) >= 2
    assert calls[-1] - calls[0] >= 60


def test_embedder_retries_on_429():
    clock = FakeClock()
    responses = [_quota_error("EmbedContentRequestsPerMinutePerUserPerProjectPerModel-FreeTier")]

    def handler(request: httpx.Request) -> httpx.Response:
        return responses.pop(0) if responses else _ok(request)

    vectors = _embedder(handler, clock).embed(["abc"], "RETRIEVAL_DOCUMENT")
    assert vectors == [_vector("abc")]
    assert 7 in clock.sleeps  # délai indiqué par le serveur (RetryInfo)


def test_retry_after_header_is_respected():
    clock = FakeClock()
    responses = [httpx.Response(429, headers={"Retry-After": "13"}, json={})]

    def handler(request: httpx.Request) -> httpx.Response:
        return responses.pop(0) if responses else _ok(request)

    _embedder(handler, clock).embed(["abc"], "RETRIEVAL_DOCUMENT")
    assert 13 in clock.sleeps


def test_embedder_gives_up_after_five_attempts():
    attempts: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        return httpx.Response(503, json={"error": {"message": "unavailable"}})

    with pytest.raises(EmbeddingError, match="503"):
        _embedder(handler).embed(["abc"], "RETRIEVAL_DOCUMENT")
    assert len(attempts) == 5


def test_daily_quota_stops_without_retrying():
    attempts: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        return _quota_error("EmbedContentRequestsPerDayPerUserPerProjectPerModel-FreeTier")

    with pytest.raises(EmbeddingQuotaExhaustedError):
        _embedder(handler).embed(["abc"], "RETRIEVAL_DOCUMENT")
    assert len(attempts) == 1


def test_embedder_errors_do_not_leak_api_key(caplog):
    def handler(request: httpx.Request) -> httpx.Response:
        # Un serveur (ou un proxy) qui renverrait la clé dans son message d'erreur.
        return httpx.Response(400, json={"error": {"message": f"API key not valid: {API_KEY}"}})

    caplog.set_level(logging.DEBUG)
    with pytest.raises(EmbeddingError) as excinfo:
        _embedder(handler).embed(["abc"], "RETRIEVAL_DOCUMENT")
    error = excinfo.value
    assert API_KEY not in str(error)
    assert API_KEY not in repr(error)
    assert error.__cause__ is None
    assert error.__context__ is None or error.__suppress_context__
    assert API_KEY not in caplog.text


def test_network_errors_do_not_leak_api_key():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"boom {request.headers['x-goog-api-key']}", request=request)

    with pytest.raises(EmbeddingError) as excinfo:
        _embedder(handler).embed(["abc"], "RETRIEVAL_DOCUMENT")
    assert API_KEY not in str(excinfo.value)
    assert excinfo.value.__cause__ is None


def test_dimension_mismatch_raises():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"embeddings": [{"values": [0.1, 0.2]}]})

    with pytest.raises(EmbeddingError, match="dimension"):
        _embedder(handler).embed(["abc"], "RETRIEVAL_DOCUMENT")


def test_count_mismatch_raises():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"embeddings": []})

    with pytest.raises(EmbeddingError, match="1"):
        _embedder(handler).embed(["abc"], "RETRIEVAL_DOCUMENT")


def test_empty_input_makes_no_call():
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("aucun appel attendu")

    assert _embedder(handler).embed([], "RETRIEVAL_QUERY") == []


def test_quota_errors_name_the_quota():
    def handler(request: httpx.Request) -> httpx.Response:
        return _quota_error("EmbedContentRequestsPerDayPerUserPerProjectPerModel-FreeTier")

    with pytest.raises(EmbeddingQuotaExhaustedError, match="PerDayPerUser"):
        _embedder(handler).embed(["abc"], "RETRIEVAL_DOCUMENT")
