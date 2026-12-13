"""Client Groq : requête stricte, quotas, relances, mesures et secret (aucun appel réel)."""

import dataclasses
import json
import logging
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from src.core.config import Price, RateLimit
from src.llm.cache import cache_key
from src.llm.groq_client import (
    DailyQuotaExceededError,
    GroqClient,
    GroqError,
    InvalidOutputError,
    LLMResponse,
    PromptTooLargeError,
)
from src.llm.schemas import strict_json_schema

API_KEY = "gsk_test_secret_key_123"
MODEL = "openai/gpt-oss-20b"
MESSAGES = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
PARAMS = {"temperature": 0.0, "reasoning_effort": "low", "seed": 0, "max_completion_tokens": 50}
LIMITS = {MODEL: RateLimit(rpm=30, rpd=1000, tpm=8000, tpd=200000)}


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class MemoryCache:
    """Cache en mémoire, même interface que ``CallCache``."""

    def __init__(self) -> None:
        self.ok: dict[str, LLMResponse] = {}
        self.errors: list[dict[str, Any]] = []

    def get(self, key: str) -> LLMResponse | None:
        cached = self.ok.get(key)
        return dataclasses.replace(cached, from_cache=True) if cached else None

    def put(self, key: str, purpose: str, request: dict[str, Any], response: LLMResponse) -> None:
        self.ok[key] = response

    def log_error(self, key: str, purpose: str, request: dict[str, Any], **kwargs: Any) -> None:
        self.errors.append({"key": key, **kwargs})


def completion(content: str = '{"ok": true}', finish: str = "stop") -> dict[str, Any]:
    return {
        "choices": [{"message": {"content": content}, "finish_reason": finish}],
        "usage": {
            "prompt_tokens": 1000,
            "completion_tokens": 200,
            "total_time": 0.42,
            "prompt_tokens_details": {"cached_tokens": 600},
            "completion_tokens_details": {"reasoning_tokens": 80},
        },
    }


def make_client(handler, cache: MemoryCache | None = None, clock: FakeClock | None = None):
    clock = clock or FakeClock()
    client = GroqClient(
        SecretStr(API_KEY),
        rate_limits=LIMITS,
        cache=cache if cache is not None else MemoryCache(),
        pricing={MODEL: Price(input=0.075, output=0.30)},
        transport=httpx.MockTransport(handler),
        clock=clock.time,
        sleep=clock.sleep,
    )
    return client, clock


def chat(client: GroqClient, **kwargs: Any) -> LLMResponse:
    return client.chat(
        MESSAGES,
        model=MODEL,
        schema=strict_json_schema(),
        params=PARAMS,
        repetition=kwargs.pop("repetition", 0),
        **kwargs,
    )


def test_request_uses_strict_json_schema_and_params() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=completion())

    client, _ = make_client(handler)
    chat(client)
    request = seen[0]
    assert str(request.url) == "https://api.groq.com/openai/v1/chat/completions"
    assert request.headers["authorization"] == f"Bearer {API_KEY}"
    body = json.loads(request.content)
    assert body["model"] == MODEL
    assert body["messages"] == MESSAGES
    assert body["temperature"] == 0.0
    assert body["reasoning_effort"] == "low"
    assert body["seed"] == 0
    assert body["max_completion_tokens"] == 50
    assert "stream" not in body or body["stream"] is False
    fmt = body["response_format"]
    assert fmt["type"] == "json_schema"
    assert fmt["json_schema"]["strict"] is True
    assert fmt["json_schema"]["schema"] == strict_json_schema()
    assert fmt["json_schema"]["name"]


def test_groq_429_respects_retry_after() -> None:
    responses = iter(
        [
            httpx.Response(429, headers={"retry-after": "3"}, json={"error": {"message": "slow"}}),
            httpx.Response(200, json=completion()),
        ]
    )
    client, clock = make_client(lambda _: next(responses))
    result = chat(client)
    assert result.content == '{"ok": true}'
    assert 3.0 in clock.sleeps


def test_groq_5xx_is_retried_then_fails() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(503, json={"error": {"message": "busy"}})

    cache = MemoryCache()
    client, _ = make_client(handler, cache)
    with pytest.raises(GroqError, match="503"):
        chat(client)
    assert len(calls) == 5
    assert cache.errors and cache.errors[-1]["http_status"] == 503


def test_groq_413_is_not_retried() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(413, json={"error": {"message": "Request too large"}})

    cache = MemoryCache()
    client, _ = make_client(handler, cache)
    with pytest.raises(PromptTooLargeError):
        chat(client)
    assert len(calls) == 1
    assert cache.errors[0]["http_status"] == 413


def test_daily_quota_raises_without_retry() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(
            429,
            headers={"retry-after": "7200", "x-ratelimit-remaining-requests": "0"},
            json={"error": {"message": "Rate limit reached for requests per day (RPD)"}},
        )

    client, clock = make_client(handler)
    with pytest.raises(DailyQuotaExceededError):
        chat(client)
    assert len(calls) == 1
    assert clock.sleeps == []


def test_exhausted_daily_requests_header_stops_next_call() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(
            200,
            headers={"x-ratelimit-remaining-requests": "0", "x-ratelimit-reset-requests": "2h"},
            json=completion(),
        )

    client, _ = make_client(handler)
    chat(client)
    with pytest.raises(DailyQuotaExceededError):
        chat(client, repetition=1)  # autre clé de cache : un vrai appel serait nécessaire
    assert len(calls) == 1


def test_local_rpd_window_blocks_before_calling() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=completion())

    clock = FakeClock()
    client = GroqClient(
        SecretStr(API_KEY),
        rate_limits={MODEL: RateLimit(rpm=30, rpd=2, tpm=8000, tpd=200000)},
        cache=MemoryCache(),
        transport=httpx.MockTransport(handler),
        clock=clock.time,
        sleep=clock.sleep,
    )
    chat(client, repetition=0)
    chat(client, repetition=1)
    with pytest.raises(DailyQuotaExceededError):
        chat(client, repetition=2)
    assert len(calls) == 2


def test_tpm_window_waits_for_the_next_minute() -> None:
    heavy = completion()
    heavy["usage"].update(prompt_tokens=4000, completion_tokens=1000)
    heavy["usage"]["prompt_tokens_details"]["cached_tokens"] = 0
    client, clock = make_client(lambda _: httpx.Response(200, json=heavy))
    big = {**PARAMS, "max_completion_tokens": 5000}
    client.chat(MESSAGES, model=MODEL, schema=None, params=big, repetition=0)
    client.chat(MESSAGES, model=MODEL, schema=None, params=big, repetition=1)
    assert clock.sleeps and clock.sleeps[0] == pytest.approx(60.0)


def test_usage_and_cost_are_parsed() -> None:
    client, _ = make_client(lambda _: httpx.Response(200, json=completion(finish="length")))
    result = chat(client)
    assert result.finish_reason == "length"
    assert result.prompt_tokens == 1000
    assert result.completion_tokens == 200
    assert result.cached_tokens == 600
    assert result.reasoning_tokens == 80
    assert result.server_latency_ms == 420
    assert result.http_status == 200
    assert result.from_cache is False
    assert result.latency_ms >= 0
    assert result.cost_usd_equivalent == pytest.approx((1000 * 0.075 + 200 * 0.30) / 1e6)


def test_second_identical_call_is_served_from_memory_cache() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=completion())

    client, _ = make_client(handler)
    first = chat(client)
    second = chat(client)
    assert len(calls) == 1
    assert second.from_cache is True
    assert second.prompt_tokens == first.prompt_tokens
    third = chat(client, attempt=1)
    assert third.from_cache is False
    assert len(calls) == 2


def test_errors_do_not_leak_api_key(caplog: pytest.LogCaptureFixture) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": {"message": f"Invalid API Key {API_KEY}"}})

    cache = MemoryCache()
    client, _ = make_client(handler, cache)
    caplog.set_level(logging.DEBUG)
    with pytest.raises(GroqError) as caught:
        chat(client)
    assert API_KEY not in str(caught.value)
    assert caught.value.__cause__ is None
    assert API_KEY not in caplog.text
    assert API_KEY not in json.dumps(cache.errors, default=str)
    assert API_KEY not in repr(client)


def test_network_errors_do_not_leak_api_key() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"boom {request.headers['authorization']}")

    client, _ = make_client(handler)
    with pytest.raises(GroqError) as caught:
        chat(client)
    assert API_KEY not in str(caught.value)


def test_cache_key_separates_attempt_from_repetition() -> None:
    def key(repetition: int, attempt: int) -> str:
        return cache_key("groq", MODEL, PARAMS, MESSAGES, "1", repetition, attempt)

    keys = {key(1, 0), key(0, 1), key(0, 0)}
    assert len(keys) == 3
    assert key(0, 0) == key(0, 0)
    assert len(key(0, 0)) == 64
    other_params = cache_key("groq", MODEL, {**PARAMS, "seed": 1}, MESSAGES, "1", 0, 0)
    assert other_params != key(0, 0)


def test_schema_rejection_is_an_invalid_output_not_retried() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(
            400,
            json={
                "error": {
                    "message": "Generated JSON does not match the expected schema.",
                    "type": "invalid_request_error",
                    "code": "json_validate_failed",
                    "failed_generation": '{"triage": {"verdict": "FP"',
                }
            },
        )

    cache = MemoryCache()
    client, _ = make_client(handler, cache)
    with pytest.raises(InvalidOutputError) as caught:
        chat(client)
    assert len(calls) == 1
    assert "json_validate_failed" in str(caught.value)
    assert caught.value.failed_generation == '{"triage": {"verdict": "FP"'
    assert cache.errors[0]["http_status"] == 400
    assert '{"triage": {"verdict": "FP"' in cache.errors[0]["error"]  # gardée pour diagnostic


def test_remaining_requests_today_follows_ratelimit_headers() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json=completion(), headers={"x-ratelimit-remaining-requests": "41"}
        )

    client, _ = make_client(handler)
    assert client.remaining_requests_today(MODEL) is None  # rien de connu avant un appel
    chat(client)
    assert client.remaining_requests_today(MODEL) == 41


def test_remaining_requests_today_falls_back_to_local_count() -> None:
    client, _ = make_client(lambda _r: httpx.Response(200, json=completion()))
    chat(client)
    assert client.remaining_requests_today(MODEL) == 999  # rpd 1000, une requête comptée


def _sse_body(*texts: str) -> bytes:
    lines = []
    for text in texts:
        chunk = {"choices": [{"delta": {"content": text}, "finish_reason": None}]}
        lines.append(f"data: {json.dumps(chunk)}\n\n")
    last = {
        "choices": [{"delta": {}, "finish_reason": "stop"}],
        "x_groq": {"usage": {"prompt_tokens": 500, "completion_tokens": 20, "total_time": 0.2}},
    }
    lines.append(f"data: {json.dumps(last)}\n\n")
    lines.append("data: [DONE]\n\n")
    return "".join(lines).encode("utf-8")


FOLLOWUP_PARAMS = {"temperature": 0.0, "seed": 0, "max_completion_tokens": 100}


def test_stream_chat_yields_fragments_and_caches_the_full_text() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, content=_sse_body("Bon", "jour, ", "E001."))

    cache = MemoryCache()
    client, _ = make_client(handler, cache=cache)
    fragments = list(client.stream_chat(MESSAGES, model=MODEL, params=FOLLOWUP_PARAMS))
    assert fragments == ["Bon", "jour, ", "E001."]
    assert bodies[0]["stream"] is True
    assert "response_format" not in bodies[0]
    key = cache_key("groq", MODEL, FOLLOWUP_PARAMS, MESSAGES, None, 0, 0)
    assert cache.ok[key].content == "Bonjour, E001."
    assert cache.ok[key].prompt_tokens == 500
    assert cache.ok[key].completion_tokens == 20


def test_stream_chat_replays_the_cache_without_calling_the_api() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, content=_sse_body("x" * 30, "y" * 20))

    cache = MemoryCache()
    client, _ = make_client(handler, cache=cache)
    list(client.stream_chat(MESSAGES, model=MODEL, params=FOLLOWUP_PARAMS))
    replay = list(client.stream_chat(MESSAGES, model=MODEL, params=FOLLOWUP_PARAMS))
    assert len(calls) == 1
    assert "".join(replay) == "x" * 30 + "y" * 20
    assert [len(f) for f in replay] == [24, 24, 2]


def test_stream_chat_retries_before_the_first_fragment_only() -> None:
    responses = [httpx.Response(503), httpx.Response(200, content=_sse_body("ok"))]
    client, _ = make_client(lambda _r: responses.pop(0))
    assert list(client.stream_chat(MESSAGES, model=MODEL, params=FOLLOWUP_PARAMS)) == ["ok"]


def test_stream_chat_cut_after_a_fragment_raises_and_caches_nothing() -> None:
    chunk = {"choices": [{"delta": {"content": "Bon"}, "finish_reason": None}]}
    body = f"data: {json.dumps(chunk)}\n\n".encode()  # ni fin, ni [DONE]
    cache = MemoryCache()
    client, _ = make_client(lambda _r: httpx.Response(200, content=body), cache=cache)
    received: list[str] = []
    with pytest.raises(GroqError):
        for fragment in client.stream_chat(MESSAGES, model=MODEL, params=FOLLOWUP_PARAMS):
            received.append(fragment)
    assert received == ["Bon"]
    assert cache.ok == {}
    assert cache.errors
