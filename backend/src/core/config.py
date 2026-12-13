"""Chargement et validation de la configuration du copilote.

Deux sources, une seule vérité :

- ``config/settings.yaml`` contient tout ce qui n'est pas secret (modèles, limites, budgets…) ;
- l'environnement fournit les secrets (``DATABASE_URL``, clés d'API…) et les surcharges
  ponctuelles, avec ``__`` comme séparateur (``CHROMA__HOST=chromadb``).

Tout est validé au démarrage. Une configuration incohérente, par exemple un budget de tokens
supérieur à la limite du fournisseur, empêche l'application de démarrer avec un message clair,
plutôt que de produire des erreurs 413 de l'API au milieu d'une évaluation.
"""

import os
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    StringConstraints,
    model_validator,
)
from pydantic_settings import (
    BaseSettings,
    InitSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

SETTINGS_ENV_VAR = "SOC_SETTINGS_FILE"
# Chemins essayés quand SOC_SETTINGS_FILE n'est pas défini : depuis la racine du dépôt,
# puis depuis backend/.
_DEFAULT_CANDIDATES = (Path("config/settings.yaml"), Path("../config/settings.yaml"))
# Champs qui ne doivent venir que de l'environnement, jamais d'un fichier versionné.
_SECRET_FIELDS = frozenset({"database_url", "groq_api_key", "gemini_api_key", "anonymization_salt"})


class _Section(BaseModel):
    """Base des sections : toute clé inconnue est refusée (protège des fautes de frappe)."""

    model_config = ConfigDict(extra="forbid")


class AppSection(_Section):
    """Identité et comportement général de l'application."""

    name: str
    environment: Literal["development", "demo", "evaluation"]
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"]
    cors_origins: list[str]


class DatabaseSection(_Section):
    """Réglages du pool de connexions PostgreSQL (l'URL, secrète, vient de l'environnement)."""

    pool_size: int = Field(ge=1, le=20)
    echo_sql: bool


class ChromaSection(_Section):
    """Adresse du serveur ChromaDB et nom de la collection de la base de connaissances."""

    host: str
    port: int = Field(ge=1, le=65535)
    collection: str


class LLMSection(_Section):
    """Modèle d'analyse et paramètres d'appel, identiques dans les deux modes comparés."""

    provider: Literal["groq"]
    analysis_model: str
    dev_model: str
    temperature: float = Field(ge=0.0, le=2.0)
    reasoning_effort: Literal["low", "medium", "high"]
    max_completion_tokens: int = Field(gt=0)
    timeout_seconds: float = Field(gt=0)
    max_retries: int = Field(ge=0, le=10)


class EmbeddingsSection(_Section):
    """Modèle d'embedding de la base de connaissances et des requêtes."""

    provider: Literal["gemini"]
    model: str
    dimensions: int = Field(ge=128, le=3072)
    # Extraits indexés par jour au plus : le reste du quota quotidien est réservé aux
    # requêtes du développement (RETRIEVAL_QUERY).
    index_daily_budget: int = Field(gt=0)


class JudgeSection(_Section):
    """Modèle juge de l'évaluation (d'une autre famille que le modèle évalué)."""

    provider: Literal["gemini"]
    model: str
    temperature: float = Field(ge=0.0, le=2.0)


class RateLimit(_Section):
    """Limites d'une offre gratuite ; ``None`` signifie « inconnue »."""

    rpm: int | None = Field(default=None, gt=0)
    rpd: int | None = Field(default=None, gt=0)
    tpm: int | None = Field(default=None, gt=0)
    tpd: int | None = Field(default=None, gt=0)


class TokenBudgetSection(_Section):
    """Taille maximale de chaque bloc d'une requête d'analyse, en tokens."""

    system_prompt: int = Field(gt=0)
    rag_context: int = Field(gt=0)
    case_alert: int = Field(gt=0)


class FollowupSection(_Section):
    """Questions de suivi : historique gardé, extraits récupérés et taille de la réponse."""

    history_exchanges: int = Field(ge=0, le=10)
    rag_top_k: int = Field(ge=1)
    max_completion_tokens: int = Field(gt=0)


class RagSection(_Section):
    """Paramètres de la recherche documentaire."""

    top_k: int = Field(ge=1, le=5)
    max_chunks_per_doc: int = Field(ge=1)
    chunk_max_tokens: int = Field(gt=0)
    query_max_tokens: int = Field(gt=0)


class AnonymizationSection(_Section):
    """Pseudonymisation des IP, comptes et hôtes avant tout envoi à une API."""

    enabled: bool


class Price(_Section):
    """Tarif d'un modèle, en dollars par million de tokens."""

    input: float = Field(ge=0)
    output: float = Field(ge=0)


class PathsSection(_Section):
    """Emplacements des données sur le disque."""

    data_dir: Path


class KnowledgeSection(_Section):
    """Versions figées des sources de la base de connaissances et malwares ATT&CK retenus."""

    attack_version: str | None
    sigma_release: str | None
    # Les 95 outils ATT&CK sont toujours indexés ; parmi les malwares, seulement ceux-ci.
    attack_malware: list[Annotated[str, StringConstraints(pattern=r"^S\d{4}$")]] = []


class SourcesSection(_Section):
    """Commits figés des dépôts de données d'évaluation."""

    mordor_commit: str
    evtx_commit: str


class IngestionSection(_Section):
    """Limites d'import : au-delà, l'import est refusé avec un message clair."""

    max_file_bytes: int = Field(gt=0)
    max_events: int = Field(gt=0)
    zip_max_members: int = Field(gt=0)
    zip_max_ratio: int = Field(gt=1)


class SelectionSection(_Section):
    """Sélection des événements envoyés au LLM (cadrage § 5.4)."""

    max_events: int = Field(gt=0)
    context_per_process: int = Field(ge=0)
    value_max_chars: int = Field(ge=50)
    min_fields: int = Field(ge=0)  # repli de la vue compacte (sélection v2)
    fallback_value_chars: int = Field(ge=20)


class Settings(BaseSettings):
    """Configuration complète, validée au chargement."""

    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="forbid")

    app: AppSection
    database: DatabaseSection
    chroma: ChromaSection
    llm: LLMSection
    embeddings: EmbeddingsSection
    judge: JudgeSection
    rate_limits: dict[str, RateLimit]
    token_budget: TokenBudgetSection
    rag: RagSection
    anonymization: AnonymizationSection
    pricing_usd_per_million: dict[str, Price]
    paths: PathsSection
    knowledge: KnowledgeSection
    sources: SourcesSection
    ingestion: IngestionSection
    selection: SelectionSection
    followup: FollowupSection

    # Secrets : uniquement depuis l'environnement (voir _read_settings_yaml).
    database_url: str
    groq_api_key: SecretStr | None = None
    gemini_api_key: SecretStr | None = None
    anonymization_salt: SecretStr | None = None

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        """Ordre de priorité : arguments explicites, puis environnement, puis settings.yaml."""
        yaml_values = _read_settings_yaml(resolve_settings_path())
        return (init_settings, env_settings, InitSettingsSource(settings_cls, yaml_values))

    @property
    def analysis_request_budget(self) -> int:
        """Taille maximale d'une requête d'analyse : blocs du prompt et sortie maximale."""
        budget = self.token_budget
        return (
            budget.system_prompt
            + budget.rag_context
            + budget.case_alert
            + self.llm.max_completion_tokens
        )

    @property
    def analysis_tpm_limit(self) -> int | None:
        """Limite de tokens par minute du modèle d'analyse, ou ``None`` si elle est inconnue."""
        limit = self.rate_limits.get(self.llm.analysis_model)
        return limit.tpm if limit else None

    @model_validator(mode="after")
    def _resolve_data_dir(self) -> Self:
        """Un ``data_dir`` relatif part de la racine du dépôt (parent du dossier ``config/``)."""
        if not self.paths.data_dir.is_absolute():
            repo_root = resolve_settings_path().parent.parent
            self.paths.data_dir = (repo_root / self.paths.data_dir).resolve()
        return self

    @model_validator(mode="after")
    def _check_token_budget(self) -> Self:
        """Refuse un budget qui ne tiendrait pas dans une requête (cadrage § 3.4)."""
        rag_needed = self.rag.top_k * self.rag.chunk_max_tokens
        if rag_needed > self.token_budget.rag_context:
            msg = (
                f"token_budget.rag_context ({self.token_budget.rag_context}) est inférieur à "
                f"rag.top_k × rag.chunk_max_tokens ({rag_needed})."
            )
            raise ValueError(msg)
        limit = self.analysis_tpm_limit
        if limit is not None and self.analysis_request_budget > limit:
            msg = (
                f"Budget de tokens d'une requête d'analyse ({self.analysis_request_budget}) "
                f"supérieur à la limite TPM ({limit}) du modèle {self.llm.analysis_model} : "
                "réduire token_budget ou llm.max_completion_tokens."
            )
            raise ValueError(msg)
        return self

    @property
    def followup_request_budget(self) -> int:
        """Part fixe d'une question de suivi : prompt système, extraits, cas et réponse.

        Le reste de la limite TPM revient à l'historique et à la question, rognés à l'appel.
        """
        return (
            self.token_budget.system_prompt
            + self.followup.rag_top_k * self.rag.chunk_max_tokens
            + self.token_budget.case_alert
            + self.followup.max_completion_tokens
        )

    @model_validator(mode="after")
    def _check_followup(self) -> Self:
        """``followup.rag_top_k`` ≤ ``rag.top_k`` et requête de suivi sous la limite TPM."""
        if self.followup.rag_top_k > self.rag.top_k:
            msg = (
                f"followup.rag_top_k ({self.followup.rag_top_k}) doit rester inférieur ou égal "
                f"à rag.top_k ({self.rag.top_k})."
            )
            raise ValueError(msg)
        limit = self.analysis_tpm_limit
        if limit is not None and self.followup_request_budget > limit:
            msg = (
                f"Budget des questions de suivi ({self.followup_request_budget}) supérieur à la "
                f"limite TPM ({limit}) : réduire followup.max_completion_tokens ou rag_top_k."
            )
            raise ValueError(msg)
        return self


def resolve_settings_path() -> Path:
    """Trouve settings.yaml : ``$SOC_SETTINGS_FILE``, sinon ``config/`` ou ``../config/``.

    Returns:
        Le chemin absolu du fichier.

    Raises:
        FileNotFoundError: aucun fichier trouvé ; le message liste les chemins essayés.
    """
    explicit = os.environ.get(SETTINGS_ENV_VAR)
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            msg = f"Fichier de configuration introuvable : {path} (variable {SETTINGS_ENV_VAR})."
            raise FileNotFoundError(msg)
        return path.resolve()
    for candidate in _DEFAULT_CANDIDATES:
        if candidate.is_file():
            return candidate.resolve()
    tried = ", ".join(str(candidate.resolve()) for candidate in _DEFAULT_CANDIDATES)
    msg = f"Fichier de configuration introuvable (essayés : {tried}). Définir {SETTINGS_ENV_VAR}."
    raise FileNotFoundError(msg)


def _read_settings_yaml(path: Path) -> dict[str, Any]:
    """Lit settings.yaml en nommant le fichier dans chaque erreur ; refuse les secrets."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        msg = f"YAML invalide dans {path} : {exc}"
        raise ValueError(msg) from exc
    if not isinstance(data, dict):
        msg = f"{path} doit contenir un dictionnaire de sections, pas {type(data).__name__}."
        raise ValueError(msg)
    leaked = sorted(_SECRET_FIELDS & data.keys())
    if leaked:
        msg = f"Secrets interdits dans {path} : {', '.join(leaked)}. Les mettre dans .env."
        raise ValueError(msg)
    return data


def load_settings() -> Settings:
    """Charge et valide la configuration (sans cache : utile aux tests et aux scripts)."""
    return Settings()  # type: ignore[call-arg]  # les valeurs viennent des sources


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Configuration de l'application, chargée une seule fois par processus."""
    return load_settings()
