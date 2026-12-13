"""Scénario de démo (Phase 7) : fichiers versionnés, flux SSE de l'API relu par le script."""

from src.core.config import get_settings
from src.pipeline.demo import load_scenario, parse_sse


def test_demo_scenario_files_exist():
    scenario = load_scenario(get_settings())
    assert scenario.title.startswith("Démo")
    assert len(scenario.paths) == 3 and all(p.is_file() for p in scenario.paths)
    assert scenario.questions and all(q.mode in {"llm", "rag"} for q in scenario.questions)


def test_demo_scenario_hides_dataset_names_from_title():
    # Le titre du cas est visible dans l'interface ; il ne doit pas donner la réponse.
    scenario = load_scenario(get_settings())
    assert "dcsync" not in scenario.title.lower() and ".zip" not in scenario.title


def test_parse_sse_events():
    lines = [
        "event: stage",
        'data: {"name": "llm", "status": "running"}',
        "",
        ": commentaire de maintien",
        "event: report",
        'data: {"mode": "rag",',
        'data: "status": "ok"}',
        "",
        "event: done",
        "data: {}",
        "",
    ]
    events = list(parse_sse(lines))
    assert [name for name, _ in events] == ["stage", "report", "done"]
    assert events[1][1] == {"mode": "rag", "status": "ok"}
