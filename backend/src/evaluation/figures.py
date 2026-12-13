"""Graphiques PNG du rapport de PFE (cadrage § 6.7), aux couleurs d'Argos.

Matplotlib est une dépendance de développement : ce module n'est importé que par
``scripts/export_figures.py``, jamais par l'API.
"""

from pathlib import Path
from typing import Any

import matplotlib as mpl
from matplotlib.figure import Figure

mpl.use("Agg")
import matplotlib.pyplot as plt

from src.evaluation.aggregate import METRICS

# Jetons de frontend/src/theme/tokens.css : A neutre, B orange signal.
INK, MUTED, SIGNAL, LINE, PAPER = "#1b2433", "#5a6372", "#c2410c", "#e2ded5", "#ffffff"
MODE_COLORS = {"llm": MUTED, "rag": SIGNAL}
MODE_NAMES = {"llm": "Mode A (LLM seul)", "rag": "Mode B (LLM + RAG)"}
KEY_METRICS = (
    "f1_technique",
    "f1_tactic",
    "main_detected",
    "ref_valid_rate",
    "valid_json",
    "evidence_verified",
    "verdict_correct",
)
PREDICTED = ("TP", "FP", "BTP", "Undetermined", "invalide")
EXPECTED_NAMES = {"TP": "attaque", "benign": "bénin"}
LABELS = {key: label for key, label, _ in METRICS}


def _style() -> None:
    plt.rcParams.update(
        {
            "figure.facecolor": PAPER,
            "axes.facecolor": PAPER,
            "axes.edgecolor": LINE,
            "axes.labelcolor": INK,
            "text.color": INK,
            "xtick.color": MUTED,
            "ytick.color": MUTED,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "font.size": 10,
        }
    )


def _save(fig: Figure, path: Path) -> Path:
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)
    return path


def _stat(summary: dict[str, Any], mode: str, key: str) -> dict[str, Any]:
    return summary["by_mode"].get(mode, {}).get(key) or {}


def metrics_figure(summary: dict[str, Any], path: Path) -> Path:
    """Barres horizontales des métriques clés, A contre B, avec IC à 95 %."""
    keys = [k for k in KEY_METRICS if any(_stat(summary, m, k).get("n") for m in MODE_COLORS)]
    fig, ax = plt.subplots(figsize=(7.5, 0.55 * max(len(keys), 2) + 1.2))
    height = 0.38
    for offset, mode in ((-height / 2, "llm"), (height / 2, "rag")):
        means, errors = [], [[], []]
        for key in keys:
            stat = _stat(summary, mode, key)
            mean = stat.get("mean") or 0.0
            means.append(mean)
            errors[0].append(max(mean - (stat.get("ci_low") or mean), 0.0))
            errors[1].append(max((stat.get("ci_high") or mean) - mean, 0.0))
        positions = [i + offset for i in range(len(keys))]
        ax.barh(positions, means, height, color=MODE_COLORS[mode], label=MODE_NAMES[mode])
        ax.errorbar(means, positions, xerr=errors, fmt="none", ecolor=INK, capsize=2, lw=0.8)
    ax.set_yticks(range(len(keys)), [LABELS.get(k, k) for k in keys])
    ax.invert_yaxis()
    ax.set_xlim(0, 1)
    ax.set_xlabel("Moyenne (IC à 95 % par bootstrap)")
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2, frameon=False)
    return _save(fig, path)


def recall_figure(summary: dict[str, Any], path: Path) -> Path:
    """Recall@k du mode B pour k de 1 à 5."""
    ks = range(1, 6)
    values = [_stat(summary, "rag", f"recall@{k}").get("mean") or 0.0 for k in ks]
    fig, ax = plt.subplots(figsize=(5, 3.2))
    ax.bar([f"k = {k}" for k in ks], values, color=SIGNAL)
    ax.set_ylim(0, 1)
    ax.set_ylabel("Recall@k (mode B)")
    return _save(fig, path)


def confusion_figure(summary: dict[str, Any], mode: str, path: Path) -> Path:
    """Matrice de confusion des verdicts d'un mode (attendu en lignes, prédit en colonnes)."""
    grid = summary["confusion"].get(mode, {})
    rows = [e for e in ("TP", "benign") if e in grid] or ["TP"]
    values = [[grid.get(e, {}).get(p, 0) for p in PREDICTED] for e in rows]
    fig, ax = plt.subplots(figsize=(6, 1.1 * len(rows) + 1.2))
    cmap = mpl.colors.LinearSegmentedColormap.from_list("argos", [PAPER, MODE_COLORS[mode]])
    top = max(max(r) for r in values) or 1
    ax.imshow(values, cmap=cmap, aspect="auto", vmin=0, vmax=top)
    for i, row in enumerate(values):
        for j, value in enumerate(row):
            color = PAPER if value > top / 2 else INK
            ax.text(j, i, str(value), ha="center", va="center", color=color)
    ax.set_xticks(range(len(PREDICTED)), PREDICTED)
    ax.set_yticks(range(len(rows)), [EXPECTED_NAMES.get(r, r) for r in rows])
    ax.set_xlabel("Verdict prédit")
    ax.set_title(MODE_NAMES[mode], loc="left")
    return _save(fig, path)


def judge_figure(judge: dict[str, Any], path: Path) -> Path:
    """Issues des paires jugées : victoires de B, de A, égalités."""
    sign = judge.get("sign_test") or {}
    counts = [sign.get("wins", 0), sign.get("losses", 0), judge.get("ties", 0)]
    fig, ax = plt.subplots(figsize=(5, 3))
    ax.bar(["B préféré", "A préféré", "Égalité"], counts, color=[SIGNAL, MUTED, LINE])
    ax.set_ylabel("Paires")
    ax.set_title(f"Juge par paires ({judge.get('pairs', 0)} paires)", loc="left")
    return _save(fig, path)


def write_figures(summary: dict[str, Any], out: Path) -> list[Path]:
    """Écrit les graphiques d'une campagne dans ``out`` ; renvoie leurs chemins."""
    _style()
    out.mkdir(parents=True, exist_ok=True)
    paths = [
        metrics_figure(summary, out / "metrics_by_mode.png"),
        recall_figure(summary, out / "recall_at_k.png"),
        *(confusion_figure(summary, m, out / f"confusion_{m}.png") for m in MODE_COLORS),
    ]
    judge = summary.get("judge") or {}
    if judge.get("pairs"):
        paths.append(judge_figure(judge, out / "judge_win_rate.png"))
    return paths
