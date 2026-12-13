"""Client Gemini ``generateContent`` pour le juge (cadrage § 4.6 et § 6.4).

- **JSON imposé** : ``responseMimeType = application/json`` et ``responseJsonSchema`` ; la
  sortie est revalidée de notre côté (``judge.parse_verdict``), le schéma ne la garantit pas.
- **Cache strict** : même table ``llm_calls`` que l'analyse (purpose ``judge``) ; une réponse
  déjà payée n'est jamais redemandée.
- **Quotas** : un intervalle minimal de 60/RPM secondes entre deux appels ; un 429 sur le
  quota **journalier** arrête tout (``JudgeQuotaExhaustedError``), un 429 par minute ou une
  erreur 5xx est relancé (3 tentatives) après le délai du serveur.
- **Secret** : la clé ne passe que dans l'en-tête ``x-goog-api-key``, jamais dans le journal.
"""

import logging
import re
import time
from collections.abc import Callable
from typing import Any

import httpx
from pydantic import SecretStr

from src.knowledge.embeddings import GEMINI_API_BASE
from src.llm.cache import LLMResponse, cache_key
from src.llm.groq_client import CacheBackend
from src.llm.prompts import JUDGE_PROMPT_VERSION

logger = logging.getLogger(__name__)

PROVIDER = "gemini"
PURPOSE = "judge"
MAX_ATTEMPTS = 3
_DELAY = re.compile(r"^\s*([\d.]+)\s*s?\s*$")


class GeminiError(RuntimeError):
    """Appel au juge refusé ou réponse inutilisable."""


class JudgeQuotaExhaustedError(GeminiError):
    """Quota journalier du juge atteint : reprendre le lendemain."""


class GeminiJudgeClient:
    """Appels ``generateContent`` au modèle juge, avec cache et quotas."""

    def __init__(
        self,
        api_key: SecretStr,
        model: str,
        *,
        temperature: float,
        cache: CacheBackend,
        rpm: int,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.model = model
        self._temperature = temperature
        self._cache = cache
        self._interval = 60.0 / rpm
        self._clock = clock
        self._sleep = sleep
        self._last: float | None = None
        self._secret = api_key.get_secret_value()
        self._client = httpx.Client(
            base_url=GEMINI_API_BASE,
            headers={"x-goog-api-key": self._secret},
            timeout=300.0,  # le juge raisonne : 96 s constatées le 06/12
            transport=transport,
        )

    def close(self) -> None:
        """Ferme le client HTTP."""
        self._client.close()

    def generate(
        self, messages: list[dict[str, str]], schema: dict[str, Any], *, repetition: int = 0
    ) -> LLMResponse:
        """Réponse JSON du juge (servie par le cache si elle a déjà été payée)."""
        params = {"temperature": self._temperature, "schema": schema}
        key = cache_key(PROVIDER, self.model, params, messages, JUDGE_PROMPT_VERSION, repetition, 0)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        system = [m["content"] for m in messages if m["role"] == "system"]
        body: dict[str, Any] = {
            "contents": [
                {"role": "user", "parts": [{"text": m["content"]}]}
                for m in messages
                if m["role"] != "system"
            ],
            "generationConfig": {
                "temperature": self._temperature,
                "responseMimeType": "application/json",
                "responseJsonSchema": schema,
            },
        }
        if system:
            body["systemInstruction"] = {"parts": [{"text": "\n\n".join(system)}]}
        request = {"provider": PROVIDER, "model": self.model, "body": body}
        for attempt in range(1, MAX_ATTEMPTS + 1):
            self._throttle()
            started = time.monotonic()
            try:
                response = self._client.post(f"/models/{self.model}:generateContent", json=body)
            except httpx.TransportError as exc:
                error = f"réseau : {self._clean(type(exc).__name__)}"
                self._cache.log_error(key, PURPOSE, request, error=error)
                if attempt == MAX_ATTEMPTS:
                    raise GeminiError(error) from None
                self._sleep(2.0**attempt)
                continue
            latency = int((time.monotonic() - started) * 1000)
            if response.status_code == httpx.codes.OK:
                result = self._parse(response.json(), latency)
                call_id = self._cache.put(key, PURPOSE, request, result)
                return LLMResponse(**{**result.__dict__, "call_id": call_id})
            quotas = self._quota_ids(response)
            reason = f"HTTP {response.status_code} : {', '.join(quotas) or self._message(response)}"
            self._cache.log_error(
                key,
                PURPOSE,
                request,
                error=reason,
                http_status=response.status_code,
                latency_ms=latency,
            )
            if response.status_code == httpx.codes.TOO_MANY_REQUESTS and any(
                "PerDay" in q for q in quotas
            ):
                raise JudgeQuotaExhaustedError(f"Quota journalier du juge atteint ({reason}).")
            retryable = response.status_code == httpx.codes.TOO_MANY_REQUESTS or (
                response.status_code >= httpx.codes.INTERNAL_SERVER_ERROR
            )
            if not retryable or attempt == MAX_ATTEMPTS:
                raise GeminiError(f"Juge : {reason}")
            delay = self._server_delay(response) or 2.0**attempt
            logger.warning(
                "Juge : tentative %d échouée (%s), attente %.0f s", attempt, reason, delay
            )
            self._sleep(delay)
        raise GeminiError("Juge : tentatives épuisées")  # pragma: no cover

    def _throttle(self) -> None:
        now = self._clock()
        if self._last is not None and now - self._last < self._interval:
            self._sleep(self._interval - (now - self._last))
        self._last = self._clock()

    @staticmethod
    def _parse(payload: dict[str, Any], latency: int) -> LLMResponse:
        candidates = payload.get("candidates") or []
        if not candidates:
            raise GeminiError("Juge : réponse sans candidat (filtrée ?)")
        candidate = candidates[0]
        parts = (candidate.get("content") or {}).get("parts") or []
        text = "".join(str(p.get("text", "")) for p in parts if not p.get("thought"))
        usage = payload.get("usageMetadata") or {}
        return LLMResponse(
            content=text,
            finish_reason=str(candidate.get("finishReason", "")),
            prompt_tokens=int(usage.get("promptTokenCount") or 0),
            completion_tokens=int(usage.get("candidatesTokenCount") or 0),
            cached_tokens=int(usage.get("cachedContentTokenCount") or 0),
            reasoning_tokens=int(usage.get("thoughtsTokenCount") or 0),
            latency_ms=latency,
        )

    def _clean(self, text: str) -> str:
        return text.replace(self._secret, "***")[:300]

    @staticmethod
    def _error(response: httpx.Response) -> dict[str, Any]:
        try:
            body = response.json()
        except ValueError:
            return {}
        error = body.get("error") if isinstance(body, dict) else None
        return error if isinstance(error, dict) else {}

    def _message(self, response: httpx.Response) -> str:
        return self._clean(str(self._error(response).get("message", "")) or response.reason_phrase)

    def _quota_ids(self, response: httpx.Response) -> list[str]:
        return [
            str(violation.get("quotaId", ""))
            for detail in self._error(response).get("details", [])
            if isinstance(detail, dict)
            for violation in detail.get("violations", [])
            if isinstance(violation, dict) and violation.get("quotaId")
        ]

    def _server_delay(self, response: httpx.Response) -> float | None:
        header = response.headers.get("Retry-After")
        if header and (match := _DELAY.match(header)):
            return float(match.group(1))
        for detail in self._error(response).get("details", []):
            if (
                isinstance(detail, dict)
                and str(detail.get("@type", "")).endswith("RetryInfo")
                and (match := _DELAY.match(str(detail.get("retryDelay", ""))))
            ):
                return float(match.group(1))
        return None
