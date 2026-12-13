"""Agrégation d'une campagne : appariement des modes, IC, matrice de confusion, galerie."""

import pytest

from src.evaluation.aggregate import ScoredItem, flatten, summarize, summary_markdown


def item(
    ref,
    mode,
    f1,
    main,
    *,
    corpus="mordor",
    rep=0,
    verdict=("TP", "TP"),
    artifact=False,
    status="done",
):
    expected, predicted = verdict
    correct = predicted in ({"FP", "BTP"} if expected == "benign" else {expected})
    metrics = {
        "f1_technique": f1,
        "main_detected": float(main),
        "valid_json": 1.0,
        "verdict_correct": float(correct),
    }
    counts = {"technique": {"tp": int(main), "fp": 1 - int(main), "fn": 1 - int(main)}}
    return ScoredItem(
        source_ref=ref,
        corpus=corpus,
        mode=mode,
        repetition=rep,
        status=status,
        artifact=artifact,
        metrics=metrics,
        counts=counts,
        verdict_expected=verdict[0],
        verdict_predicted=verdict[1],
    )


ITEMS = [
    item("c1", "llm", 0.0, False),
    item("c1", "rag", 1.0, True),
    item("c2", "llm", 1.0, True),
    item("c2", "rag", 1.0, True),
    item("c3", "llm", 1.0, True, artifact=True),
    item("c3", "rag", 0.0, False, artifact=True),
    item("b1", "llm", None, False, corpus="benign", verdict=("benign", "TP")),
    item("b1", "rag", None, False, corpus="benign", verdict=("benign", "BTP")),
]


def test_summary_pairs_modes_by_case():
    summary = summarize(ITEMS, run_name="dev-x", official=False)
    assert summary["by_mode"]["rag"]["f1_technique"]["mean"] == pytest.approx(2 / 3)
    assert summary["by_mode"]["llm"]["f1_technique"]["n"] == 3  # le cas bénin n'a pas de F1
    tests = summary["tests"]
    assert tests["main_detected"]["a_only"] == 1 and tests["main_detected"]["b_only"] == 1
    assert tests["f1_technique"]["n"] == 2
    assert summary["micro"]["rag"]["technique"]["tp"] == 2


def test_without_artifacts_excludes_flagged():
    summary = summarize(ITEMS, run_name="dev-x", official=False)
    clean = summary["without_artifacts"]["by_mode"]
    assert clean["rag"]["f1_technique"]["mean"] == 1.0
    assert clean["llm"]["f1_technique"]["n"] == 2


def test_confusion_matrix():
    summary = summarize(ITEMS, run_name="dev-x", official=False)
    assert summary["confusion"]["llm"]["benign"]["TP"] == 1
    assert summary["confusion"]["rag"]["benign"]["BTP"] == 1
    assert summary["confusion"]["rag"]["TP"]["TP"] == 3


def test_gallery_lists_corrections_and_regressions():
    gallery = summarize(ITEMS, run_name="dev-x", official=False)["gallery"]
    assert [g["source_ref"] for g in gallery["corrections"]] == ["c1", "b1"]
    assert [g["source_ref"] for g in gallery["regressions"]] == ["c3"]


def test_dev_run_is_labelled():
    summary = summarize(ITEMS, run_name="dev-x", official=False)
    assert summary["run"] == {
        "name": "dev-x",
        "official": False,
        "label": "campagne de développement",
    }
    assert "ne compte pas" in summary_markdown(summary)


def test_pending_items_are_ignored_and_counted():
    summary = summarize(
        [*ITEMS, item("c4", "llm", None, False, status="pending")], run_name="r", official=True
    )
    assert summary["counts"]["llm"]["pending"] == 1
    assert summary["by_mode"]["llm"]["f1_technique"]["n"] == 3


def test_variance_over_repetitions():
    items = [
        item("c1", "llm", 1.0, True),
        item("c1", "llm", 0.0, False, rep=1),
        item("c1", "llm", 1.0, True, rep=2),
    ]
    variance = summarize(items, run_name="r", official=True)["variance"]["llm"]
    assert variance["cases"] == 1
    assert variance["f1_technique_std"] == pytest.approx(0.4714, abs=1e-4)


def test_flatten_invalid_report_counts_as_failure():
    flat, counts = flatten(None, has_techniques=True)
    assert (
        flat["f1_technique"] == 0.0 and flat["main_detected"] == 0.0 and flat["valid_json"] == 0.0
    )
    assert flat["ref_valid_rate"] is None  # indéfini, pas un zéro
    assert counts == {}


def test_flatten_keeps_recall_at_each_k():
    scores = {
        "valid": True,
        "mapping": {"predicted": 0, "tactic": None, "technique": None},
        "retrieval": {
            "recall@1": 0.0,
            "recall@2": 0.5,
            "recall@3": 1.0,
            "recall@4": 1.0,
            "recall@5": 1.0,
            "mrr": 0.5,
        },
        "verdict": {"correct": True},
        "completeness": {"filled_rate": 1.0},
        "cost": {},
    }
    flat, _ = flatten(scores, has_techniques=True)
    assert [flat[f"recall@{k}"] for k in range(1, 6)] == [0.0, 0.5, 1.0, 1.0, 1.0]
