"""Statistiques de l'évaluation (cadrage § 6.5) : valeurs calculées à la main."""

import pytest

from src.evaluation.stats import (
    bootstrap_ci,
    mcnemar_exact,
    sign_test,
    weighted_kappa,
    wilcoxon_paired,
)


def test_mcnemar_exact():
    # Discordances : A seul réussit 1 fois, B seul 8 fois → p = 2 × (1 + 9) / 2⁹.
    a = [True] * 3 + [True] + [False] * 8 + [False] * 2
    b = [True] * 3 + [False] + [True] * 8 + [False] * 2
    result = mcnemar_exact(a, b)
    assert (result["a_only"], result["b_only"]) == (1, 8)
    assert result["p_value"] == pytest.approx(20 / 512)


def test_mcnemar_without_discordance():
    assert mcnemar_exact([True, False], [True, False])["p_value"] == 1.0


def test_sign_test():
    result = sign_test(wins=8, losses=2)
    assert result["p_value"] == pytest.approx(112 / 1024)
    assert result["win_rate"] == 0.8


def test_wilcoxon_paired():
    # Dix écarts positifs distincts : p exact bilatéral = 2 / 2¹⁰.
    a = [0.0] * 10
    b = [float(i) for i in range(1, 11)]
    result = wilcoxon_paired(a, b)
    assert result["p_value"] == pytest.approx(2 / 1024)
    assert result["n"] == 10
    assert result["median_difference"] == 5.5


def test_wilcoxon_all_ties_is_undefined():
    assert wilcoxon_paired([1.0, 2.0], [1.0, 2.0])["p_value"] is None


def test_bootstrap_ci_is_reproducible():
    values = [0.1, 0.4, 0.5, 0.9, 0.3, 0.7]
    first = bootstrap_ci(values)
    assert first == bootstrap_ci(values)  # graine fixe
    low, high = first
    assert low <= sum(values) / len(values) <= high
    assert bootstrap_ci([]) == (None, None)


def test_weighted_kappa():
    assert weighted_kappa([1, 2, 3, 4], [1, 2, 3, 4]) == pytest.approx(1.0)
    assert weighted_kappa([1, 1, 2, 2], [1, 2, 1, 2]) == pytest.approx(0.0)
    assert weighted_kappa([1, 2], [2, 1]) == pytest.approx(-1.0)
