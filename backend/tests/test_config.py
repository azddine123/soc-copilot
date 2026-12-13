"""Chargement et validation de la configuration (settings.yaml + environnement)."""

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from src.core.config import load_settings, resolve_settings_path
from tests.conftest import PROJECT_SETTINGS


def write_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutate: Callable[[dict[str, Any]], None]
) -> Path:
    """Copie settings.yaml du projet, applique `mutate` et fait pointer SOC_SETTINGS_FILE dessus."""
    data = yaml.safe_load(PROJECT_SETTINGS.read_text(encoding="utf-8"))
    mutate(data)
    path = tmp_path / "settings.yaml"
    path.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    monkeypatch.setenv("SOC_SETTINGS_FILE", str(path))
    return path


def test_project_settings_file_is_valid():
    # Le fichier du dépôt respecte toutes les règles : il se charge et tient le budget TPM.
    settings = load_settings()
    assert settings.analysis_request_budget <= settings.analysis_tpm_limit


def test_request_budget_sums_prompt_blocks_and_output(tmp_path, monkeypatch):
    def mutate(d):
        d["token_budget"] = {"system_prompt": 1000, "rag_context": 1500, "case_alert": 2000}
        d["llm"]["max_completion_tokens"] = 3000

    write_settings(tmp_path, monkeypatch, mutate)
    assert load_settings().analysis_request_budget == 7500


def test_tpm_limit_follows_the_analysis_model(tmp_path, monkeypatch):
    def mutate(d):
        d["llm"]["analysis_model"] = "openai/gpt-oss-20b"
        d["rate_limits"]["openai/gpt-oss-20b"]["tpm"] = 9000

    write_settings(tmp_path, monkeypatch, mutate)
    assert load_settings().analysis_tpm_limit == 9000


def test_unknown_model_has_no_tpm_limit(monkeypatch):
    monkeypatch.setenv("LLM__ANALYSIS_MODEL", "test/model-without-limits")
    assert load_settings().analysis_tpm_limit is None


def test_env_overrides_nested_value_and_keeps_siblings(monkeypatch):
    monkeypatch.setenv("CHROMA__HOST", "chromadb")
    settings = load_settings()
    assert settings.chroma.host == "chromadb"
    assert settings.chroma.collection == "soc_knowledge"  # valeur du YAML conservée


def test_rejects_budget_above_tpm(monkeypatch):
    monkeypatch.setenv("LLM__MAX_COMPLETION_TOKENS", "5000")  # 1200+1500+2200+5000 = 9900 > 8000
    with pytest.raises(ValidationError, match="Budget"):
        load_settings()


def test_rejects_top_k_above_5(monkeypatch):
    monkeypatch.setenv("RAG__TOP_K", "6")
    with pytest.raises(ValidationError, match="top_k"):
        load_settings()


def test_rejects_rag_context_smaller_than_k_chunks(monkeypatch):
    monkeypatch.setenv("RAG__CHUNK_MAX_TOKENS", "400")  # 5 × 400 = 2000 > 1500
    with pytest.raises(ValidationError, match="rag_context"):
        load_settings()


def test_secrets_are_read_from_env_and_masked(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk-test-secret")
    settings = load_settings()
    assert settings.groq_api_key.get_secret_value() == "gsk-test-secret"
    assert "gsk-test-secret" not in repr(settings)


def test_secrets_in_yaml_are_refused(tmp_path, monkeypatch):
    write_settings(tmp_path, monkeypatch, lambda d: d.update(groq_api_key="gsk-in-yaml"))
    with pytest.raises(ValueError, match="groq_api_key"):
        load_settings()


def test_missing_database_url_is_reported(monkeypatch):
    monkeypatch.delenv("DATABASE_URL")
    with pytest.raises(ValidationError, match="database_url"):
        load_settings()


def test_missing_settings_file_names_the_path(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_SETTINGS_FILE", str(tmp_path / "absent.yaml"))
    with pytest.raises(FileNotFoundError, match=r"absent\.yaml"):
        load_settings()


def test_invalid_yaml_names_the_file(tmp_path, monkeypatch):
    bad = tmp_path / "bad.yaml"
    bad.write_text("llm: [unclosed", encoding="utf-8")
    monkeypatch.setenv("SOC_SETTINGS_FILE", str(bad))
    with pytest.raises(ValueError, match=r"bad\.yaml"):
        load_settings()


def test_unknown_key_is_rejected(tmp_path, monkeypatch):
    write_settings(tmp_path, monkeypatch, lambda d: d["rag"].update(topk=3))
    with pytest.raises(ValidationError, match="topk"):
        load_settings()


@pytest.mark.parametrize("cwd_parts", [(), ("backend",)])
def test_settings_path_found_from_repo_root_or_backend(tmp_path, monkeypatch, cwd_parts):
    monkeypatch.delenv("SOC_SETTINGS_FILE")
    settings_file = tmp_path / "config" / "settings.yaml"
    settings_file.parent.mkdir()
    settings_file.write_text("{}", encoding="utf-8")
    cwd = tmp_path.joinpath(*cwd_parts)
    cwd.mkdir(exist_ok=True)
    monkeypatch.chdir(cwd)
    assert resolve_settings_path() == settings_file.resolve()


def test_relative_data_dir_is_resolved_from_repo_root(tmp_path, monkeypatch):
    path = write_settings(tmp_path, monkeypatch, lambda d: d["paths"].update(data_dir="data"))
    repo_root = tmp_path / "repo"
    (repo_root / "config").mkdir(parents=True)
    moved = repo_root / "config" / "settings.yaml"
    path.rename(moved)
    monkeypatch.setenv("SOC_SETTINGS_FILE", str(moved))
    assert load_settings().paths.data_dir == (repo_root / "data").resolve()


def test_absolute_data_dir_is_kept(tmp_path, monkeypatch):
    absolute = tmp_path / "elsewhere"
    write_settings(tmp_path, monkeypatch, lambda d: d["paths"].update(data_dir=str(absolute)))
    assert load_settings().paths.data_dir == absolute


def test_attack_malware_list_is_loaded():
    malware = load_settings().knowledge.attack_malware
    assert "S0154" in malware  # Cobalt Strike, classé malware dans ATT&CK
    assert len(malware) == len(set(malware))


def test_attack_malware_rejects_non_software_ids(tmp_path, monkeypatch):
    write_settings(tmp_path, monkeypatch, lambda d: d["knowledge"].update(attack_malware=["T1003"]))
    with pytest.raises(ValidationError, match="attack_malware"):
        load_settings()


def test_index_daily_budget_keeps_a_reserve_below_the_embedding_rpd():
    settings = load_settings()
    budget = settings.embeddings.index_daily_budget
    rpd = settings.rate_limits[settings.embeddings.model].rpd
    assert 0 < budget < rpd  # réserve pour le développement (requêtes RETRIEVAL_QUERY)


def test_followup_settings_are_validated(monkeypatch):
    settings = load_settings()
    assert settings.followup.history_exchanges == 3
    assert settings.followup.rag_top_k == 3
    assert settings.followup.max_completion_tokens == 1000
    monkeypatch.setenv("FOLLOWUP__RAG_TOP_K", "6")
    with pytest.raises(ValidationError, match=r"followup\.rag_top_k"):
        load_settings()
    monkeypatch.setenv("FOLLOWUP__RAG_TOP_K", "3")
    monkeypatch.setenv("FOLLOWUP__MAX_COMPLETION_TOKENS", "6000")
    with pytest.raises(ValidationError, match="questions de suivi"):
        load_settings()
