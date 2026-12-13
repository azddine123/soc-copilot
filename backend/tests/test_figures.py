"""Graphiques PNG du rapport de PFE, tirés du résumé d'une campagne."""

from src.evaluation.aggregate import summarize
from src.evaluation.figures import write_figures
from tests.test_aggregate import ITEMS


def test_figures_are_written(tmp_path):
    summary = summarize(ITEMS, run_name="dev-x", official=False)
    paths = write_figures(summary, tmp_path)
    names = {p.name for p in paths}
    assert {
        "metrics_by_mode.png",
        "recall_at_k.png",
        "confusion_llm.png",
        "confusion_rag.png",
    } <= names
    for path in paths:
        assert path.parent == tmp_path
        assert path.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n" and path.stat().st_size > 1000


def test_judge_figure_only_when_judged(tmp_path):
    summary = summarize(ITEMS, run_name="dev-x", official=False)
    judge = {
        "pairs": 3,
        "ties": 1,
        "sign_test": {"wins": 1, "losses": 1, "win_rate": 0.5},
    }
    names = {p.name for p in write_figures({**summary, "judge": judge}, tmp_path)}
    assert "judge_win_rate.png" in names
    names = {p.name for p in write_figures({**summary, "judge": {"pairs": 0}}, tmp_path / "b")}
    assert "judge_win_rate.png" not in names
