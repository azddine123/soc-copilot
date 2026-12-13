"""Tests statistiques de l'évaluation (cadrage § 6.5 et § 6.4).

- McNemar exact (binomial sur les discordances) : détection de la technique principale ;
- Wilcoxon apparié : F1 et notes du juge, cas par cas ;
- test du signe : taux de victoire de B face au juge, égalités exclues ;
- IC à 95 % par bootstrap, graine fixe (résultats reproductibles) ;
- kappa de Cohen pondéré (quadratique) : accord entre le juge et l'humain.
"""

from collections.abc import Sequence

import numpy as np
from scipy import stats

BOOTSTRAP_SEED = 20261206
BOOTSTRAP_RESAMPLES = 10_000


def mcnemar_exact(a: Sequence[bool], b: Sequence[bool]) -> dict[str, float | int]:
    """Test de McNemar exact sur des succès appariés (A et B sur les mêmes cas)."""
    a_only = sum(1 for x, y in zip(a, b, strict=True) if x and not y)
    b_only = sum(1 for x, y in zip(a, b, strict=True) if y and not x)
    n = a_only + b_only
    p_value = stats.binomtest(a_only, n, 0.5).pvalue if n else 1.0
    return {"a_only": a_only, "b_only": b_only, "p_value": float(p_value)}


def sign_test(wins: int, losses: int) -> dict[str, float | int | None]:
    """Test du signe (binomial bilatéral) sur les paires sans égalité."""
    n = wins + losses
    if not n:
        return {"wins": wins, "losses": losses, "win_rate": None, "p_value": None}
    p_value = stats.binomtest(wins, n, 0.5).pvalue
    return {"wins": wins, "losses": losses, "win_rate": wins / n, "p_value": float(p_value)}


def wilcoxon_paired(a: Sequence[float], b: Sequence[float]) -> dict[str, float | int | None]:
    """Test de Wilcoxon apparié sur B - A ; les écarts nuls sont écartés."""
    diffs = [y - x for x, y in zip(a, b, strict=True)]
    nonzero = [d for d in diffs if d != 0]
    median = float(np.median(diffs)) if diffs else None
    if not nonzero:
        return {"n": 0, "median_difference": median, "statistic": None, "p_value": None}
    result = stats.wilcoxon(nonzero, zero_method="wilcox")
    return {
        "n": len(nonzero),
        "median_difference": median,
        "statistic": float(result.statistic),
        "p_value": float(result.pvalue),
    }


def bootstrap_ci(
    values: Sequence[float], *, confidence: float = 0.95
) -> tuple[float | None, float | None]:
    """IC de la moyenne par bootstrap percentile, graine fixe."""
    if not values:
        return (None, None)
    data = np.asarray(values, dtype=float)
    rng = np.random.default_rng(BOOTSTRAP_SEED)
    means = rng.choice(data, size=(BOOTSTRAP_RESAMPLES, data.size), replace=True).mean(axis=1)
    alpha = (1 - confidence) / 2
    low, high = np.quantile(means, [alpha, 1 - alpha])
    return (float(low), float(high))


def weighted_kappa(
    first: Sequence[int], second: Sequence[int], categories: Sequence[int] | None = None
) -> float | None:
    """Kappa de Cohen à poids quadratiques entre deux notateurs."""
    if not first:
        return None
    labels = list(categories or range(min(*first, *second), max(*first, *second) + 1))
    if len(labels) < 2:
        return None
    index = {label: i for i, label in enumerate(labels)}
    k = len(labels)
    observed = np.zeros((k, k))
    for x, y in zip(first, second, strict=True):
        observed[index[x], index[y]] += 1
    observed /= observed.sum()
    expected = np.outer(observed.sum(axis=1), observed.sum(axis=0))
    grid = np.arange(k)
    weights = (grid[:, None] - grid[None, :]) ** 2 / (k - 1) ** 2
    disagreement = (weights * expected).sum()
    if disagreement == 0:
        return None
    return float(1 - (weights * observed).sum() / disagreement)
