"""Cache strict et journal des appels d'API dans ``llm_calls`` (cadrage § 5.8).

- **Clé** : SHA-256 du JSON canonique de (fournisseur, modèle, paramètres, messages, version
  du schéma, répétition, tentative). ``repetition`` sert aux répétitions de variance (§ 6.5) ;
  ``attempt`` (0, puis 1 pour la relance après une sortie invalide) est un champ **séparé**,
  pour qu'une relance n'entre jamais en collision avec une répétition.
- **Lecture** : seule une ligne de statut ``ok`` est servie. Elle garde la latence et les
  tokens d'origine, et elle est marquée « issue du cache ».
- **Écriture** : plusieurs échecs possibles par clé, une seule réussite (index unique partiel
  ``uq_llm_calls_cache_key_ok``).
"""

import hashlib
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from src.storage.models import LLMCall, LLMCallPurpose, LLMCallStatus


@dataclass(frozen=True)
class LLMResponse:
    """Réponse d'un appel d'API et ses mesures (servie par l'API ou par le cache)."""

    content: str
    finish_reason: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    reasoning_tokens: int = 0
    latency_ms: int = 0  # à l'horloge, côté client
    server_latency_ms: int | None = None  # temps de traitement annoncé par le fournisseur
    http_status: int | None = 200
    from_cache: bool = False
    cost_usd_equivalent: float = 0.0  # au tarif payant (le coût réel est nul)
    call_id: uuid.UUID | None = None  # ligne ``llm_calls`` correspondante


def cache_key(
    provider: str,
    model: str,
    params: dict[str, Any],
    messages: list[dict[str, str]],
    schema_version: str | None,
    repetition: int,
    attempt: int,
) -> str:
    """Clé de cache : SHA-256 du JSON canonique de tout ce qui détermine la réponse."""
    payload = {
        "provider": provider,
        "model": model,
        "params": params,
        "messages": messages,
        "schema_version": schema_version,
        "repetition": repetition,
        "attempt": attempt,
    }
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class CallCache:
    """Cache et journal des appels, adossés à la table ``llm_calls``."""

    def __init__(self, session_factory: Callable[[], Session]) -> None:
        self._session_factory = session_factory

    def get(self, key: str) -> LLMResponse | None:
        """Réponse réussie déjà payée pour cette clé, ou ``None``."""
        with self._session_factory() as session:
            row = session.scalars(
                select(LLMCall).where(LLMCall.cache_key == key, LLMCall.status == LLMCallStatus.OK)
            ).first()
            if row is None:
                return None
            response = row.response or {}
            return LLMResponse(
                content=str(response.get("content", "")),
                finish_reason=str(response.get("finish_reason", "")),
                prompt_tokens=row.prompt_tokens or 0,
                completion_tokens=row.completion_tokens or 0,
                cached_tokens=row.cached_tokens or 0,
                reasoning_tokens=row.reasoning_tokens or 0,
                latency_ms=row.latency_ms or 0,
                server_latency_ms=row.server_latency_ms,
                http_status=row.http_status,
                from_cache=True,
                cost_usd_equivalent=float(row.cost_usd_equivalent or 0),
                call_id=row.id,
            )

    def put(
        self, key: str, purpose: str, request: dict[str, Any], response: LLMResponse
    ) -> uuid.UUID:
        """Enregistre une réponse réussie ; renvoie l'identifiant de la ligne.

        ``request`` contient ``provider`` et ``model`` (jamais de clé d'API). Si une autre
        exécution a déjà enregistré cette clé, la ligne existante est gardée.
        """
        row = LLMCall(
            cache_key=key,
            purpose=LLMCallPurpose(purpose),
            provider=str(request.get("provider", "")),
            model=str(request.get("model", "")),
            status=LLMCallStatus.OK,
            request=request,
            response={"content": response.content, "finish_reason": response.finish_reason},
            http_status=response.http_status,
            prompt_tokens=response.prompt_tokens,
            completion_tokens=response.completion_tokens,
            cached_tokens=response.cached_tokens,
            reasoning_tokens=response.reasoning_tokens,
            latency_ms=response.latency_ms,
            server_latency_ms=response.server_latency_ms,
            cost_usd_equivalent=Decimal(str(round(response.cost_usd_equivalent, 6))),
        )
        with self._session_factory() as session:
            session.add(row)
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                existing = self.get(key)
                if existing is None or existing.call_id is None:
                    raise
                return existing.call_id
            return row.id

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
        """Journalise un échec (plusieurs échecs possibles par clé, jamais servis)."""
        with self._session_factory() as session:
            session.add(
                LLMCall(
                    cache_key=key,
                    purpose=LLMCallPurpose(purpose),
                    provider=str(request.get("provider", "")),
                    model=str(request.get("model", "")),
                    status=LLMCallStatus.ERROR,
                    request=request,
                    response=None,
                    http_status=http_status,
                    error=error[:8000],  # garde une sortie refusée entière
                    latency_ms=latency_ms,
                )
            )
            session.commit()
