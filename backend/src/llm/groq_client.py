"""Client Groq (``chat/completions``, REST via httpx) : cache strict, quotas et relances (§ 5.8).

- **JSON strict** : ``response_format = json_schema`` avec ``strict: true`` ; pas de streaming.
- **Cache** : une réponse déjà payée (même clé) est servie sans appel HTTP.
- **Quotas locaux par modèle** : requêtes et tokens par minute (fenêtre glissante, on attend),
  requêtes et tokens par jour (au-delà, ``DailyQuotaExceededError`` sans appel). Ils sont
  recalés sur les en-têtes ``x-ratelimit-*`` de Groq : ``remaining-requests`` compte les
  requêtes du **jour**, ``remaining-tokens`` les tokens de la **minute**.
- **Relances** (tenacity, 5 tentatives) : 429 par minute, 5xx et erreurs réseau, en respectant
  ``retry-after``, sinon délai exponentiel avec aléa.
- **Jamais de relance** : 413 (``PromptTooLargeError`` : c'est un bug du budget de tokens),
  quota journalier épuisé (en-tête à 0 ou délai de plus d'une heure), autres erreurs 4xx.
- **Secret** : la clé ne passe que dans l'en-tête ``Authorization``. Les messages d'erreur et
  de log sont nettoyés, et les exceptions d'origine ne sont pas chaînées.
"""

import hashlib
import json
import logging
import random
import re
import time
from collections import deque
from collections.abc import Callable, Iterator
from typing import Any, Protocol

import httpx
from pydantic import SecretStr
from tenacity import RetryCallState, Retrying, retry_if_exception_type, stop_after_attempt

from src.core.config import Price, RateLimit
from src.core.tokens import count_tokens
from src.llm.cache import LLMResponse, cache_key
from src.llm.schemas import SCHEMA_VERSION

__all__ = [
    "DailyQuotaExceededError",
    "GroqClient",
    "GroqError",
    "InvalidOutputError",
    "LLMClient",
    "LLMResponse",
    "PromptTooLargeError",
]

logger = logging.getLogger(__name__)

GROQ_API_BASE = "https://api.groq.com/openai/v1"
PROVIDER = "groq"
SCHEMA_NAME = "incident_report"
MAX_ATTEMPTS = 5
REPLAY_CHUNK = 24  # caractères par fragment quand une réponse en cache est rejouée
MAX_BACKOFF_SECONDS = 60.0
DAILY_DELAY_SECONDS = 3600.0  # un 429 qui demande d'attendre plus d'une heure : quota du jour
MINUTE = 60.0
DAY = 86400.0
_DURATION_PART = re.compile(r"([\d.]+)(ms|h|m|s)")


class GroqError(RuntimeError):
    """Échec d'un appel à Groq ; le message ne contient jamais la clé d'API."""

    def __init__(self, message: str, http_status: int | None = None) -> None:
        super().__init__(message)
        self.http_status = http_status


class PromptTooLargeError(GroqError):
    """Erreur 413 : la requête dépasse la limite du modèle (bug du budget, jamais relancé)."""


class DailyQuotaExceededError(GroqError):
    """Quota journalier épuisé : arrêt propre, reprise le lendemain."""


class InvalidOutputError(GroqError):
    """Sortie refusée par Groq car non conforme au schéma (HTTP 400 ``json_validate_failed``).

    Constaté le 26/11/2026 sur gpt-oss-20b : le mode strict n'empêche pas toujours une sortie
    non conforme, il la rejette. C'est une **sortie invalide** (une relance par l'analyseur,
    puis statut ``invalid``), pas une erreur de requête.
    """

    def __init__(
        self, message: str, http_status: int | None = None, failed_generation: str = ""
    ) -> None:
        super().__init__(message, http_status)
        self.failed_generation = failed_generation


class _RetryableError(Exception):
    """Erreur passagère (429 par minute, 5xx, réseau), avec le délai conseillé s'il existe."""

    def __init__(self, reason: str, http_status: int | None, delay: float | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.http_status = http_status
        self.delay = delay


class LLMClient(Protocol):
    """Interface d'un client de modèle de langage (Groq aujourd'hui, un autre demain)."""

    def chat(
        self,
        messages: list[dict[str, str]],
        *,
        model: str,
        schema: dict[str, Any] | None,
        params: dict[str, Any],
        repetition: int,
        attempt: int = 0,
    ) -> LLMResponse:
        """Réponse du modèle (servie par le cache si elle a déjà été payée)."""
        ...


class CacheBackend(Protocol):
    """Ce que le client attend du cache (``CallCache`` en production)."""

    def get(self, key: str) -> LLMResponse | None:
        """Réponse réussie déjà enregistrée, ou ``None``."""
        ...

    def put(
        self, key: str, purpose: str, request: dict[str, Any], response: LLMResponse
    ) -> Any:  # noqa: ANN401 — identifiant de la ligne, ou None pour un cache en mémoire
        """Enregistre une réponse réussie."""
        ...

    def log_error(
        self,
        key: str,
        purpose: str,
        request: dict[str, Any],
        *,
        error: str,
        http_status: int | None = None,
        latency_ms: int | None = None,
    ) -> None:
        """Journalise un échec."""
        ...


def parse_duration(value: str) -> float | None:
    """Durée au format de Groq (``7.66s``, ``2m59.56s``, ``1h2m``, ``250ms``), en secondes."""
    text = value.strip()
    try:
        return float(text)
    except ValueError:
        pass
    parts = _DURATION_PART.findall(text)
    if not parts or "".join(n + u for n, u in parts) != text:
        return None
    factors = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}
    return sum(float(number) * factors[unit] for number, unit in parts)


class _ModelBudget:
    """Compteurs locaux d'un modèle : minute (on attend) et jour (on s'arrête)."""

    def __init__(
        self,
        limit: RateLimit,
        clock: Callable[[], float],
        sleep: Callable[[float], None],
        on_wait: Callable[[str, float], None] | None,
        model: str,
    ) -> None:
        self._limit = limit
        self._clock = clock
        self._sleep = sleep
        self._on_wait = on_wait
        self._model = model
        self._minute: deque[list[float]] = deque()  # [instant, tokens]
        self._day: deque[list[float]] = deque()
        self._day_remaining: int | None = None  # dernier x-ratelimit-remaining-requests
        self._day_reset_at = 0.0
        self._minute_tokens_remaining: int | None = None  # dernier x-ratelimit-remaining-tokens
        self._minute_reset_at = 0.0

    def _purge(self, now: float) -> None:
        while self._minute and now - self._minute[0][0] >= MINUTE:
            self._minute.popleft()
        while self._day and now - self._day[0][0] >= DAY:
            self._day.popleft()

    def _wait(self, seconds: float) -> None:
        if self._on_wait is not None:
            self._on_wait(self._model, seconds)
        logger.info("Quota Groq (%s) : attente de %.1f s", self._model, seconds)
        self._sleep(seconds)

    def acquire(self, tokens: int) -> None:
        """Réserve une requête de ``tokens`` tokens ; attend ou lève ``DailyQuotaExceededError``."""
        limit = self._limit
        while True:
            now = self._clock()
            self._purge(now)
            if self._day_remaining == 0 and now < self._day_reset_at:
                raise DailyQuotaExceededError(
                    f"Quota journalier de requêtes épuisé pour {self._model} (en-têtes Groq)."
                )
            day_tokens = sum(event[1] for event in self._day)
            if (limit.rpd and len(self._day) >= limit.rpd) or (
                limit.tpd and day_tokens + tokens > limit.tpd
            ):
                raise DailyQuotaExceededError(
                    f"Quota journalier local atteint pour {self._model} "
                    f"({len(self._day)} requêtes, {day_tokens} tokens)."
                )
            if (
                self._minute_tokens_remaining is not None
                and now < self._minute_reset_at
                and self._minute_tokens_remaining < tokens
            ):
                self._minute_tokens_remaining = None  # une seule attente par recalage
                self._wait(self._minute_reset_at - now)
                continue
            minute_tokens = sum(event[1] for event in self._minute)
            fits = (not limit.rpm or len(self._minute) < limit.rpm) and (
                not limit.tpm or minute_tokens + tokens <= limit.tpm
            )
            if fits or not self._minute:
                event = [now, float(tokens)]
                self._minute.append(event)
                self._day.append(event)
                return
            self._wait(self._minute[0][0] + MINUTE - now)

    def settle(self, tokens: int) -> None:
        """Remplace l'estimation de la dernière requête par les tokens réellement décomptés."""
        if self._minute:
            self._minute[-1][1] = float(tokens)

    def remaining_today(self) -> int | None:
        """Requêtes restantes aujourd'hui : en-tête Groq récent, sinon compteur local."""
        now = self._clock()
        if self._day_remaining is not None and now < self._day_reset_at:
            return self._day_remaining
        self._purge(now)
        if self._limit.rpd:
            return max(0, self._limit.rpd - len(self._day))
        return None

    def sync(self, headers: httpx.Headers) -> None:
        """Recale les compteurs sur les en-têtes ``x-ratelimit-*`` de Groq."""
        now = self._clock()
        remaining = headers.get("x-ratelimit-remaining-requests")
        if remaining is not None and remaining.strip().isdigit():
            self._day_remaining = int(remaining)
            reset = parse_duration(headers.get("x-ratelimit-reset-requests", "")) or DAY
            self._day_reset_at = now + reset
        tokens = headers.get("x-ratelimit-remaining-tokens")
        if tokens is not None and tokens.strip().isdigit():
            self._minute_tokens_remaining = int(tokens)
            reset = parse_duration(headers.get("x-ratelimit-reset-tokens", "")) or MINUTE
            self._minute_reset_at = now + reset


class GroqClient:
    """Appels ``chat/completions`` de Groq, avec cache strict et respect des quotas."""

    def __init__(
        self,
        api_key: SecretStr,
        *,
        rate_limits: dict[str, RateLimit],
        cache: CacheBackend,
        pricing: dict[str, Price] | None = None,
        timeout: float = 60.0,
        max_attempts: int = MAX_ATTEMPTS,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        on_wait: Callable[[str, float], None] | None = None,
    ) -> None:
        self._secret = api_key.get_secret_value()
        self._rate_limits = rate_limits
        self._cache = cache
        self._pricing = pricing or {}
        self._max_attempts = max_attempts
        self._clock = clock
        self._sleep = sleep
        self._on_wait = on_wait
        self._budgets: dict[str, _ModelBudget] = {}
        self._client = httpx.Client(
            base_url=GROQ_API_BASE,
            headers={"Authorization": f"Bearer {self._secret}"},
            timeout=timeout,
            transport=transport,
        )

    def __repr__(self) -> str:
        return f"GroqClient(models={sorted(self._rate_limits)})"

    def close(self) -> None:
        """Ferme le client HTTP."""
        self._client.close()

    def _budget(self, model: str) -> _ModelBudget:
        if model not in self._budgets:
            limit = self._rate_limits.get(model) or RateLimit()
            self._budgets[model] = _ModelBudget(
                limit, self._clock, self._sleep, self._on_wait, model
            )
        return self._budgets[model]

    def remaining_requests_today(self, model: str) -> int | None:
        """Requêtes restantes aujourd'hui pour ``model`` ; ``None`` si rien n'est connu."""
        budget = self._budgets.get(model)
        return budget.remaining_today() if budget is not None else None

    # --- Appel ------------------------------------------------------------------------------

    def chat(
        self,
        messages: list[dict[str, str]],
        *,
        model: str,
        schema: dict[str, Any] | None,
        params: dict[str, Any],
        repetition: int,
        attempt: int = 0,
        purpose: str = "analysis",
    ) -> LLMResponse:
        """Réponse du modèle ; servie par le cache si la même requête a déjà été payée.

        Args:
            messages: messages ``system`` / ``user``.
            model: identifiant exact du modèle.
            schema: schéma JSON strict de la sortie, ou ``None`` (réponse libre).
            params: ``temperature``, ``reasoning_effort``, ``seed``, ``max_completion_tokens``.
            repetition: indice de répétition de variance (§ 6.5).
            attempt: 0, puis 1 pour la relance après une sortie invalide.
            purpose: raison de l'appel (``analysis``, ``followup``…), pour le journal.

        Raises:
            PromptTooLargeError: erreur 413.
            DailyQuotaExceededError: quota du jour épuisé.
            GroqError: autre échec, après relances s'il était passager.
        """
        schema_version = None
        if schema is not None:
            digest = hashlib.sha256(json.dumps(schema, sort_keys=True).encode()).hexdigest()
            schema_version = f"{SCHEMA_VERSION}:{digest[:16]}"
        key = cache_key(PROVIDER, model, params, messages, schema_version, repetition, attempt)
        cached = self._cache.get(key)
        if cached is not None:
            return cached

        body: dict[str, Any] = {"model": model, "messages": messages, **params}
        if schema is not None:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": SCHEMA_NAME, "strict": True, "schema": schema},
            }
        request = {
            "provider": PROVIDER,
            "model": model,
            "body": body,
            "repetition": repetition,
            "attempt": attempt,
        }
        estimate = (
            sum(count_tokens(m["content"]) for m in messages)
            + (count_tokens(json.dumps(schema)) if schema is not None else 0)
            + int(params.get("max_completion_tokens", 0))
        )
        budget = self._budget(model)
        try:
            budget.acquire(estimate)
            started = time.perf_counter()
            payload, response = self._send(body, budget)
        except GroqError as exc:
            error = str(exc)
            if isinstance(exc, InvalidOutputError) and exc.failed_generation:
                error += f"\nfailed_generation : {exc.failed_generation}"
            self._cache.log_error(key, purpose, request, error=error, http_status=exc.http_status)
            raise
        latency_ms = round((time.perf_counter() - started) * 1000)
        result = self._parse(payload, response.status_code, latency_ms, model)
        budget.settle(result.prompt_tokens - result.cached_tokens + result.completion_tokens)
        call_id = self._cache.put(key, purpose, request, result)
        return LLMResponse(**{**result.__dict__, "call_id": call_id})

    def stream_chat(
        self,
        messages: list[dict[str, str]],
        *,
        model: str,
        params: dict[str, Any],
        purpose: str = "followup",
    ) -> Iterator[str]:
        """Réponse libre streamée, fragment par fragment (questions de suivi).

        Même clé de cache que ``chat`` sans schéma : une réponse en cache est rejouée par
        morceaux de ``REPLAY_CHUNK`` caractères, sans appel. Les relances (429, 5xx) n'ont lieu
        qu'avant le premier fragment ; une coupure ensuite lève ``GroqError`` et rien n'est mis
        en cache.

        Raises:
            DailyQuotaExceededError: quota du jour épuisé.
            GroqError: autre échec.
        """
        key = cache_key(PROVIDER, model, params, messages, None, 0, 0)
        cached = self._cache.get(key)
        if cached is not None:
            for start in range(0, len(cached.content), REPLAY_CHUNK):
                yield cached.content[start : start + REPLAY_CHUNK]
            return

        body: dict[str, Any] = {"model": model, "messages": messages, **params, "stream": True}
        request = {"provider": PROVIDER, "model": model, "body": body, "repetition": 0}
        estimate = sum(count_tokens(m["content"]) for m in messages) + int(
            params.get("max_completion_tokens", 0)
        )
        budget = self._budget(model)
        parts: list[str] = []
        try:
            budget.acquire(estimate)
            started = time.perf_counter()
            response = self._open_stream(body, budget)
            usage: dict[str, Any] = {}
            finish = ""
            done = False
            try:
                for line in response.iter_lines():
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        done = True
                        break
                    chunk = json.loads(data)
                    usage = (chunk.get("x_groq") or {}).get("usage") or chunk.get("usage") or usage
                    choice = (chunk.get("choices") or [{}])[0]
                    finish = str(choice.get("finish_reason") or finish)
                    text = (choice.get("delta") or {}).get("content")
                    if text:
                        parts.append(text)
                        yield text
            except (httpx.HTTPError, ValueError) as exc:
                reason = self._clean(f"{type(exc).__name__} {exc}")
                raise GroqError(f"Groq : flux interrompu ({reason}).") from None
            finally:
                response.close()
            if not done:
                raise GroqError("Groq : flux interrompu avant la fin de la réponse.")
        except GroqError as exc:
            self._cache.log_error(
                key, purpose, request, error=str(exc), http_status=exc.http_status
            )
            raise
        latency_ms = round((time.perf_counter() - started) * 1000)
        payload = {
            "choices": [{"message": {"content": "".join(parts)}, "finish_reason": finish}],
            "usage": usage,
        }
        result = self._parse(payload, httpx.codes.OK, latency_ms, model)
        budget.settle(result.prompt_tokens - result.cached_tokens + result.completion_tokens)
        self._cache.put(key, purpose, request, result)

    def _open_stream(self, body: dict[str, Any], budget: _ModelBudget) -> httpx.Response:
        retrying = Retrying(
            stop=stop_after_attempt(self._max_attempts),
            wait=self._wait,
            retry=retry_if_exception_type(_RetryableError),
            sleep=self._sleep,
            before_sleep=self._log_retry,
            reraise=True,
        )
        try:
            return retrying(self._post_stream, body, budget)
        except _RetryableError as exc:
            message = f"Groq : échec après {self._max_attempts} tentatives ({exc.reason})"
            raise GroqError(message, exc.http_status) from None

    def _post_stream(self, body: dict[str, Any], budget: _ModelBudget) -> httpx.Response:
        try:
            response = self._client.send(
                self._client.build_request("POST", "/chat/completions", json=body), stream=True
            )
        except httpx.TransportError as exc:
            reason = f"réseau : {self._clean(f'{type(exc).__name__} {exc}')}"
            raise _RetryableError(reason, None) from None
        budget.sync(response.headers)
        if response.status_code == httpx.codes.OK:
            return response
        response.read()
        response.close()
        self._raise_for_status(response)
        raise AssertionError  # pragma: no cover — _raise_for_status lève toujours

    def _send(
        self, body: dict[str, Any], budget: _ModelBudget
    ) -> tuple[dict[str, Any], httpx.Response]:
        retrying = Retrying(
            stop=stop_after_attempt(self._max_attempts),
            wait=self._wait,
            retry=retry_if_exception_type(_RetryableError),
            sleep=self._sleep,
            before_sleep=self._log_retry,
            reraise=True,
        )
        try:
            return retrying(self._post, body, budget)
        except _RetryableError as exc:
            message = f"Groq : échec après {self._max_attempts} tentatives ({exc.reason})"
            raise GroqError(message, exc.http_status) from None

    def _post(
        self, body: dict[str, Any], budget: _ModelBudget
    ) -> tuple[dict[str, Any], httpx.Response]:
        try:
            response = self._client.post("/chat/completions", json=body)
        except httpx.TransportError as exc:
            reason = f"réseau : {self._clean(f'{type(exc).__name__} {exc}')}"
            raise _RetryableError(reason, None) from None
        budget.sync(response.headers)
        status = response.status_code
        if status == httpx.codes.OK:
            try:
                return response.json(), response
            except ValueError:
                raise _RetryableError("réponse illisible", status) from None
        self._raise_for_status(response)
        raise AssertionError  # pragma: no cover — _raise_for_status lève toujours

    def _raise_for_status(self, response: httpx.Response) -> None:
        """Traduit une réponse en échec : relançable (429, 5xx) ou définitif."""
        status = response.status_code
        reason = f"HTTP {status} : {self._clean(self._error_message(response))}"
        if status == httpx.codes.REQUEST_ENTITY_TOO_LARGE:
            raise PromptTooLargeError(f"Requête trop grosse ({reason}) : bug du budget.", status)
        if status == httpx.codes.TOO_MANY_REQUESTS:
            delay = parse_duration(response.headers.get("retry-after", ""))
            remaining = response.headers.get("x-ratelimit-remaining-requests", "").strip()
            if remaining == "0" or (delay is not None and delay > DAILY_DELAY_SECONDS):
                raise DailyQuotaExceededError(f"Quota journalier Groq épuisé ({reason}).", status)
            raise _RetryableError(reason, status, delay)
        if status >= httpx.codes.INTERNAL_SERVER_ERROR:
            raise _RetryableError(
                reason, status, parse_duration(response.headers.get("retry-after", ""))
            )
        error = self._error(response)
        if status == httpx.codes.BAD_REQUEST and (
            error.get("code") == "json_validate_failed"
            or "does not match the expected schema" in str(error.get("message", ""))
        ):
            generation = self._clean_long(str(error.get("failed_generation", "")))
            raise InvalidOutputError(
                f"Sortie non conforme au schéma ({reason} ; code {error.get('code')}).",
                status,
                generation,
            )
        raise GroqError(f"Groq a refusé la requête ({reason}).", status)

    def _parse(
        self, payload: dict[str, Any], status: int, latency_ms: int, model: str
    ) -> LLMResponse:
        choice = (payload.get("choices") or [{}])[0]
        usage = payload.get("usage") or {}
        prompt = int(usage.get("prompt_tokens") or 0)
        completion = int(usage.get("completion_tokens") or 0)
        total_time = usage.get("total_time")
        price = self._pricing.get(model)
        cost = (prompt * price.input + completion * price.output) / 1e6 if price else 0.0
        return LLMResponse(
            content=str((choice.get("message") or {}).get("content") or ""),
            finish_reason=str(choice.get("finish_reason") or ""),
            prompt_tokens=prompt,
            completion_tokens=completion,
            cached_tokens=int((usage.get("prompt_tokens_details") or {}).get("cached_tokens") or 0),
            reasoning_tokens=int(
                (usage.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0
            ),
            latency_ms=latency_ms,
            server_latency_ms=round(float(total_time) * 1000) if total_time is not None else None,
            http_status=status,
            from_cache=False,
            cost_usd_equivalent=cost,
        )

    # --- Relances et messages d'erreur ------------------------------------------------------

    @staticmethod
    def _wait(state: RetryCallState) -> float:
        exception = state.outcome.exception() if state.outcome else None
        if isinstance(exception, _RetryableError) and exception.delay is not None:
            return exception.delay
        jitter = random.uniform(0, 1)  # noqa: S311 — aléa de relance, pas de cryptographie
        return min(MAX_BACKOFF_SECONDS, 2.0**state.attempt_number + jitter)

    @staticmethod
    def _log_retry(state: RetryCallState) -> None:
        exception = state.outcome.exception() if state.outcome else None
        reason = exception.reason if isinstance(exception, _RetryableError) else "?"
        logger.warning("Groq : tentative %d échouée (%s)", state.attempt_number, reason)

    def _clean(self, text: str) -> str:
        """Retire la clé d'API d'un texte venant de l'extérieur, et le tronque."""
        return text.replace(self._secret, "***")[:300]

    def _clean_long(self, text: str) -> str:
        """Comme ``_clean``, pour une sortie refusée (gardée en entier jusqu'à 4 000 car.)."""
        return text.replace(self._secret, "***")[:4000]

    @staticmethod
    def _error(response: httpx.Response) -> dict[str, Any]:
        try:
            body = response.json()
        except ValueError:
            return {}
        error = body.get("error") if isinstance(body, dict) else None
        return error if isinstance(error, dict) else {}

    def _error_message(self, response: httpx.Response) -> str:
        return str(self._error(response).get("message") or "") or response.reason_phrase
