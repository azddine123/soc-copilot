"""Cache strict des appels d'API dans PostgreSQL (llm_calls) : jamais deux paiements."""

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from src.llm.cache import CallCache
from src.llm.groq_client import GroqClient, PromptTooLargeError
from src.llm.query_embedder import QueryEmbedder
from src.storage.models import LLMCall, LLMCallPurpose, LLMCallStatus
from tests.test_groq_client import API_KEY, LIMITS, MESSAGES, MODEL, PARAMS, completion
from tests.test_migrations import engine_for, fresh_url, migrated_url  # noqa: F401


class CountingEmbedder:
    model = "gemini-embedding-2"
    dimensions = 3

    def __init__(self) -> None:
        self.calls: list[tuple[list[str], str]] = []

    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        self.calls.append((texts, task_type))
        return [[0.1, 0.2, 0.3] for _ in texts]


@pytest.mark.integration
def test_second_identical_call_is_served_from_cache(migrated_url, engine_for):  # noqa: F811
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=completion())

    def client() -> GroqClient:  # deux instances : le cache survit au processus
        return GroqClient(
            SecretStr(API_KEY),
            rate_limits=LIMITS,
            cache=CallCache(factory),
            transport=httpx.MockTransport(handler),
        )

    first = client().chat(MESSAGES, model=MODEL, schema=None, params=PARAMS, repetition=0)
    second = client().chat(MESSAGES, model=MODEL, schema=None, params=PARAMS, repetition=0)
    assert len(calls) == 1
    assert first.from_cache is False
    assert second.from_cache is True
    assert second.content == first.content
    assert second.prompt_tokens == first.prompt_tokens == 1000
    assert second.latency_ms == first.latency_ms
    assert second.call_id == first.call_id is not None
    with factory() as session:
        row = session.scalars(select(LLMCall)).one()
        assert row.status == LLMCallStatus.OK
        assert row.purpose == LLMCallPurpose.ANALYSIS
        assert row.cached_tokens == 600
        assert row.server_latency_ms == 420
        assert API_KEY not in str(row.request)


@pytest.mark.integration
def test_failed_calls_are_logged_and_never_served(migrated_url, engine_for):  # noqa: F811
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    client = GroqClient(
        SecretStr(API_KEY),
        rate_limits=LIMITS,
        cache=CallCache(factory),
        transport=httpx.MockTransport(lambda _: httpx.Response(413, json={"error": {}})),
    )
    for _ in range(2):
        with pytest.raises(PromptTooLargeError):
            client.chat(MESSAGES, model=MODEL, schema=None, params=PARAMS, repetition=0)
    with factory() as session:
        statuses = session.scalars(select(LLMCall.status)).all()
        assert statuses == [LLMCallStatus.ERROR, LLMCallStatus.ERROR]
        assert session.scalar(select(func.count()).select_from(LLMCall)) == 2


@pytest.mark.integration
def test_query_embedding_is_cached(migrated_url, engine_for):  # noqa: F811
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    embedder = CountingEmbedder()
    first = QueryEmbedder(embedder, CallCache(factory))
    assert first.embed_query("dump lsass") == [0.1, 0.2, 0.3]
    assert first.last_from_cache is False
    assert first.last_tokens > 0
    second = QueryEmbedder(embedder, CallCache(factory))
    assert second.embed_query("dump lsass") == [0.1, 0.2, 0.3]
    assert second.last_from_cache is True
    assert second.last_tokens == 0
    assert embedder.calls == [(["dump lsass"], "RETRIEVAL_QUERY")]
    with factory() as session:
        row = session.scalars(select(LLMCall)).one()
        assert row.purpose == LLMCallPurpose.EMBEDDING
        assert row.provider == "gemini"


@pytest.mark.integration
def test_logged_error_keeps_the_whole_rejected_generation(migrated_url, engine_for):  # noqa: F811
    factory = sessionmaker(bind=engine_for(migrated_url), expire_on_commit=False)
    error = "Sortie non conforme\nfailed_generation : " + "x" * 4000
    CallCache(factory).log_error("k", "analysis", {"provider": "groq"}, error=error)
    with factory() as session:
        assert session.scalars(select(LLMCall.error)).one() == error


def test_query_embedding_failures_are_logged():
    from src.knowledge.embeddings import EmbeddingError

    class Failing(CountingEmbedder):
        def embed(self, texts, task_type):
            raise EmbeddingError("Embeddings refusés : HTTP 400")

    class Recorder:
        def __init__(self):
            self.errors = []

        def get(self, key):
            return None

        def log_error(self, key, purpose, request, **kwargs):
            self.errors.append((purpose, request["provider"], kwargs["error"]))

    cache = Recorder()
    with pytest.raises(EmbeddingError):
        QueryEmbedder(Failing(), cache).embed_query("dump lsass")
    assert cache.errors == [("embedding", "gemini", "Embeddings refusés : HTTP 400")]
