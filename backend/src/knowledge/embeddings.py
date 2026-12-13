"""Client d'embeddings Gemini (``batchEmbedContents``, REST via httpx).

- **Lots** : 100 textes au plus par appel, et pas plus que ce que les quotas d'une minute
  autorisent.
- **Débit** : fenêtre glissante d'une minute sur deux compteurs. Sur l'offre gratuite, chaque
  texte d'un lot compte pour une requête (constaté le 26/11/2026 : un lot de 100 textes
  dépasse la limite de 100 requêtes par minute) ; les tokens sont estimés avec l'encodeur
  local, avec une marge, car Gemini ne compte pas exactement comme lui.
- **Relances** (tenacity, 5 tentatives) : 429 par minute, 5xx et erreurs réseau. Le délai est
  celui du serveur (en-tête ``Retry-After`` ou ``RetryInfo``), sinon exponentiel. Un 429 sur
  le quota **journalier** arrête tout de suite (``EmbeddingQuotaExhaustedError``) : relancer
  ne servirait à rien avant le lendemain.
- **Secret** : la clé ne passe que dans l'en-tête ``x-goog-api-key``. Les messages d'erreur
  et de log sont nettoyés, et les exceptions d'origine ne sont pas chaînées.
"""

import logging
import math
import re
import time
from collections import deque
from collections.abc import Callable
from typing import Any, Literal, Self

import httpx
from pydantic import SecretStr
from tenacity import RetryCallState, Retrying, retry_if_exception_type, stop_after_attempt

from src.core.tokens import count_tokens

logger = logging.getLogger(__name__)

TaskType = Literal["RETRIEVAL_DOCUMENT", "RETRIEVAL_QUERY"]
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"
MAX_BATCH_TEXTS = 100  # limite de l'API batchEmbedContents
MAX_ATTEMPTS = 5
MAX_BACKOFF_SECONDS = 60.0
WINDOW_SECONDS = 60.0
TOKEN_ESTIMATE_MARGIN = 1.25  # l'encodeur local n'est pas celui de Gemini
_DELAY = re.compile(r"^\s*([\d.]+)\s*s?\s*$")


class EmbeddingError(RuntimeError):
    """Échec d'un appel d'embeddings ; le message ne contient jamais la clé d'API."""


class EmbeddingQuotaExhaustedError(EmbeddingError):
    """Quota journalier atteint : l'indexation reprendra le lendemain."""


class _RetryableError(Exception):
    """Erreur passagère (429 par minute, 5xx, réseau), avec le délai conseillé s'il existe."""

    def __init__(self, reason: str, delay: float | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.delay = delay


class _MinuteWindow:
    """Fenêtre glissante d'une minute : unités (requêtes) et tokens consommés."""

    def __init__(
        self, rpm: int, tpm: int, clock: Callable[[], float], sleep: Callable[[float], None]
    ) -> None:
        self._rpm = rpm
        self._tpm = tpm
        self._clock = clock
        self._sleep = sleep
        self._events: deque[tuple[float, int, int]] = deque()

    def acquire(self, units: int, tokens: int) -> None:
        """Attend que ``units`` requêtes et ``tokens`` tokens tiennent dans la minute."""
        while True:
            now = self._clock()
            while self._events and now - self._events[0][0] >= WINDOW_SECONDS:
                self._events.popleft()
            used_units = sum(event[1] for event in self._events)
            used_tokens = sum(event[2] for event in self._events)
            fits = used_units + units <= self._rpm and used_tokens + tokens <= self._tpm
            if fits or not self._events:
                self._events.append((now, units, tokens))
                return
            self._sleep(self._events[0][0] + WINDOW_SECONDS - now)


class GeminiEmbedder:
    """Embeddings ``gemini-embedding-2`` par lots, dans les quotas de l'offre gratuite."""

    def __init__(
        self,
        api_key: SecretStr,
        model: str,
        dimensions: int,
        *,
        rpm: int,
        tpm: int,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.model = model
        self.dimensions = dimensions
        self._secret = api_key.get_secret_value()
        self._sleep = sleep
        self._tpm = tpm
        self._batch_size = max(1, min(MAX_BATCH_TEXTS, rpm))
        self._window = _MinuteWindow(rpm, tpm, clock, sleep)
        self._client = httpx.Client(
            base_url=GEMINI_API_BASE,
            headers={"x-goog-api-key": self._secret},
            timeout=60.0,
            transport=transport,
        )

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Ferme le client HTTP."""
        self._client.close()

    def embed(self, texts: list[str], task_type: TaskType) -> list[list[float]]:
        """Vecteurs de ``texts``, dans le même ordre."""
        vectors: list[list[float]] = []
        for batch, tokens in self._batches(texts):
            self._window.acquire(len(batch), tokens)
            vectors.extend(self._embed_batch(batch, task_type))
        return vectors

    # --- Découpage en lots -----------------------------------------------------------------

    def _batches(self, texts: list[str]) -> list[tuple[list[str], int]]:
        """Lots de ``_batch_size`` textes au plus, dont l'estimation tient dans le TPM."""
        batches: list[tuple[list[str], int]] = []
        current: list[str] = []
        current_tokens = 0
        for text in texts:
            tokens = math.ceil(count_tokens(text) * TOKEN_ESTIMATE_MARGIN) + 1
            full = len(current) >= self._batch_size or current_tokens + tokens > self._tpm
            if current and full:
                batches.append((current, current_tokens))
                current, current_tokens = [], 0
            current.append(text)
            current_tokens += tokens
        if current:
            batches.append((current, current_tokens))
        return batches

    # --- Appel et relances -----------------------------------------------------------------

    def _embed_batch(self, batch: list[str], task_type: TaskType) -> list[list[float]]:
        body = {
            "requests": [
                {
                    "model": f"models/{self.model}",
                    "content": {"parts": [{"text": text}]},
                    "taskType": task_type,
                    "outputDimensionality": self.dimensions,
                }
                for text in batch
            ]
        }
        retrying = Retrying(
            stop=stop_after_attempt(MAX_ATTEMPTS),
            wait=self._wait,
            retry=retry_if_exception_type(_RetryableError),
            sleep=self._sleep,
            before_sleep=self._log_retry,
            reraise=True,
        )
        try:
            payload = retrying(self._post, body)
        except _RetryableError as exc:
            message = f"Embeddings : échec après {MAX_ATTEMPTS} tentatives ({exc.reason})"
            raise EmbeddingError(message) from None
        return self._vectors(payload, expected=len(batch))

    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        try:
            response = self._client.post(f"/models/{self.model}:batchEmbedContents", json=body)
        except httpx.TransportError as exc:
            raise _RetryableError(
                f"réseau : {self._clean(f'{type(exc).__name__} {exc}')}"
            ) from None
        if response.status_code == httpx.codes.OK:
            return response.json()
        quotas = self._quota_ids(response)
        detail = ", ".join(quotas) if quotas else self._error_message(response)
        reason = f"HTTP {response.status_code} : {self._clean(detail)}"
        if response.status_code == httpx.codes.TOO_MANY_REQUESTS:
            if any("PerDay" in quota for quota in quotas):
                raise EmbeddingQuotaExhaustedError(
                    f"Quota journalier d'embeddings atteint ({reason}) : reprendre demain."
                )
            raise _RetryableError(reason, self._server_delay(response))
        if response.status_code >= httpx.codes.INTERNAL_SERVER_ERROR:
            raise _RetryableError(reason, self._server_delay(response))
        raise EmbeddingError(f"Embeddings refusés : {reason}")

    def _vectors(self, payload: dict[str, Any], *, expected: int) -> list[list[float]]:
        embeddings = payload.get("embeddings") or []
        if len(embeddings) != expected:
            raise EmbeddingError(
                f"Embeddings : {len(embeddings)} vecteurs reçus pour {expected} textes"
            )
        vectors = [list(map(float, item.get("values") or [])) for item in embeddings]
        for vector in vectors:
            if len(vector) != self.dimensions:
                raise EmbeddingError(
                    f"Embeddings : dimension {len(vector)} reçue, {self.dimensions} attendue"
                )
        return vectors

    @staticmethod
    def _wait(state: RetryCallState) -> float:
        exception = state.outcome.exception() if state.outcome else None
        if isinstance(exception, _RetryableError) and exception.delay is not None:
            return exception.delay
        return min(MAX_BACKOFF_SECONDS, 2.0**state.attempt_number)

    @staticmethod
    def _log_retry(state: RetryCallState) -> None:
        exception = state.outcome.exception() if state.outcome else None
        reason = exception.reason if isinstance(exception, _RetryableError) else "?"
        logger.warning("Embeddings : tentative %d échouée (%s)", state.attempt_number, reason)

    # --- Lecture des réponses d'erreur -----------------------------------------------------

    def _clean(self, text: str) -> str:
        """Retire la clé d'API d'un texte venant de l'extérieur, et le tronque."""
        return text.replace(self._secret, "***")[:300]

    @staticmethod
    def _error(response: httpx.Response) -> dict[str, Any]:
        try:
            body = response.json()
        except ValueError:
            return {}
        error = body.get("error") if isinstance(body, dict) else None
        return error if isinstance(error, dict) else {}

    def _error_message(self, response: httpx.Response) -> str:
        return str(self._error(response).get("message", "")) or response.reason_phrase

    def _quota_ids(self, response: httpx.Response) -> list[str]:
        """Quotas dépassés (« …PerMinute… », « …PerDay… »), lus dans ``QuotaFailure``."""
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
            if isinstance(detail, dict) and detail.get("@type", "").endswith("RetryInfo"):
                match = _DELAY.match(str(detail.get("retryDelay", "")))
                if match:
                    return float(match.group(1))
        return None
