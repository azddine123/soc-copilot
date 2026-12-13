"""Agrégation d'une campagne : tableaux par mode, tests appariés, galerie (cadrage § 6.5, § 6.7).

- ``flatten`` réduit les métriques d'un élément (``metrics.score_item``) à des nombres ;
- ``summarize`` (pur) agrège les éléments : moyennes et IC (répétition 0), micro, par corpus,
  avec et sans les cas « artefact de simulation », matrice de confusion, tests A contre B,
  variance des répétitions, galerie ;
- ``score_run`` lit une campagne en base et calcule tout, sans aucun appel d'API ;
- ``write_outputs`` écrit ``summary.json``, ``summary.md``, ``summary.csv`` et ``cases.csv``.

Un rapport invalide ou un élément en échec compte comme un échec du système pour le mapping,
la technique principale et le verdict (0), et reste indéfini pour les taux qui n'ont de sens
que sur une sortie (références, explicabilité, fidélité) (D63).
"""

import csv
import json
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np

from src.evaluation.stats import bootstrap_ci, mcnemar_exact, wilcoxon_paired

MODES = ("llm", "rag")
MODE_LABELS = {"llm": "A (LLM seul)", "rag": "B (LLM + RAG)"}
# Clé, libellé, et vrai si la valeur la plus haute est la meilleure.
METRICS: tuple[tuple[str, str, bool], ...] = (
    ("f1_technique", "F1 technique (remappé)", True),
    ("f1_technique_strict", "F1 technique (strict)", True),
    ("f1_subtechnique", "F1 sous-technique", True),
    ("f1_tactic", "F1 tactique", True),
    ("precision_technique", "Précision technique", True),
    ("recall_technique", "Rappel technique", True),
    ("tolerant_precision", "Précision tolérante", True),
    ("main_detected", "Technique principale détectée", True),
    ("ref_valid_rate", "Références valides", True),
    ("hallucination_rate", "Références hallucinées", False),
    ("fidelity", "Fidélité au contexte", True),
    ("valid_json", "JSON valide", True),
    ("filled_rate", "Sections remplies", True),
    ("evidence_verified", "Preuves vérifiées", True),
    ("ioc_verified", "IoC vérifiés", True),
    ("timeline_verified", "Timeline vérifiée", True),
    ("recall@1", "Recall@1", True),
    ("recall@2", "Recall@2", True),
    ("recall@3", "Recall@3", True),
    ("recall@4", "Recall@4", True),
    ("recall@5", "Recall@5", True),
    ("mrr", "MRR", True),
    ("verdict_correct", "Verdict correct", True),
    ("prompt_tokens", "Tokens d'entrée", False),
    ("completion_tokens", "Tokens de sortie", False),
    ("reasoning_tokens", "Tokens de raisonnement", False),
    ("server_latency_ms", "Latence Groq (ms)", False),
    ("cost_usd", "Coût équivalent (USD)", False),
)
_COST_KEYS = {
    "prompt_tokens": "prompt_tokens",
    "completion_tokens": "completion_tokens",
    "reasoning_tokens": "reasoning_tokens",
    "server_latency_ms": "server_latency_ms",
    "cost_usd": "cost_usd_equivalent",
}
_FAILURE_ZERO = ("f1_technique", "f1_technique_strict", "f1_subtechnique", "main_detected")
_GALLERY_DELTA = 0.5


@dataclass(frozen=True)
class ScoredItem:
    """Un élément de campagne réduit à ses nombres."""

    source_ref: str
    corpus: str
    mode: str
    repetition: int
    status: str  # done, failed, pending
    artifact: bool
    metrics: dict[str, float | None]
    counts: dict[str, dict[str, int]]
    verdict_expected: str
    verdict_predicted: str | None


def _get(data: dict[str, Any] | None, *path: str) -> Any:  # noqa: ANN401 (JSON)
    for key in path:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def _num(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return float(value)
    return float(value)  # type: ignore[arg-type]


def flatten(
    scores: dict[str, Any] | None, *, has_techniques: bool, has_tactics: bool = False
) -> tuple[dict[str, float | None], dict[str, dict[str, int]]]:
    """Métriques d'un élément en nombres, et compteurs tp/fp/fn pour le micro."""
    flat: dict[str, float | None] = {key: None for key, _, _ in METRICS}
    counts: dict[str, dict[str, int]] = {}
    flat["valid_json"] = 0.0
    if scores is None or not scores.get("valid"):
        if has_techniques:
            for key in _FAILURE_ZERO:
                flat[key] = 0.0
        if has_tactics:
            flat["f1_tactic"] = 0.0
        flat["verdict_correct"] = 0.0
        if scores is not None:
            flat["filled_rate"] = _num(_get(scores, "completeness", "filled_rate"))
            _cost(flat, scores)
        return flat, counts

    mapping = scores["mapping"] or {}
    technique = mapping.get("technique")
    if technique:
        remapped = technique["remapped"]
        flat["f1_technique"] = remapped["f1"]
        flat["precision_technique"] = remapped["p"]
        flat["recall_technique"] = remapped["r"]
        flat["f1_technique_strict"] = technique["strict"]["f1"]
        flat["tolerant_precision"] = technique["tolerant_precision"]
        flat["f1_subtechnique"] = mapping["subtechnique"]["remapped"]["f1"]
        flat["main_detected"] = float(bool(mapping["main_detected"]))
        counts["technique"] = _counts(remapped)
        counts["technique_strict"] = _counts(technique["strict"])
        counts["subtechnique"] = _counts(mapping["subtechnique"]["remapped"])
    if mapping.get("tactic"):
        flat["f1_tactic"] = mapping["tactic"]["f1"]
        counts["tactic"] = _counts(mapping["tactic"])
    flat["ref_valid_rate"] = _num(_get(scores, "references", "valid_rate"))
    flat["hallucination_rate"] = _num(_get(scores, "references", "hallucination_rate"))
    flat["fidelity"] = _num(scores.get("fidelity"))
    flat["valid_json"] = 1.0
    flat["filled_rate"] = _num(_get(scores, "completeness", "filled_rate"))
    for key, name in (
        ("evidence_verified", "evidence"),
        ("ioc_verified", "iocs"),
        ("timeline_verified", "timeline"),
    ):
        flat[key] = _num(_get(scores, "explainability", name))
    for k in range(1, 6):
        flat[f"recall@{k}"] = _num(_get(scores, "retrieval", f"recall@{k}"))
    flat["mrr"] = _num(_get(scores, "retrieval", "mrr"))
    flat["verdict_correct"] = float(bool(_get(scores, "verdict", "correct")))
    _cost(flat, scores)
    return flat, counts


def _cost(flat: dict[str, float | None], scores: dict[str, Any]) -> None:
    for key, name in _COST_KEYS.items():
        flat[key] = _num(_get(scores, "cost", name))


def _counts(prf: dict[str, Any]) -> dict[str, int]:
    return {"tp": prf["tp"], "fp": prf["fp"], "fn": prf["fn"]}


def _stat(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"mean": None, "ci_low": None, "ci_high": None, "n": 0}
    low, high = bootstrap_ci(values)
    return {"mean": float(np.mean(values)), "ci_low": low, "ci_high": high, "n": len(values)}


def _by_mode(items: list[ScoredItem]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for mode in MODES:
        rows = [i for i in items if i.mode == mode]
        result[mode] = {
            key: _stat([v for i in rows if (v := i.metrics.get(key)) is not None])
            for key, _, _ in METRICS
        }
    return result


def _micro(items: list[ScoredItem]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for mode in MODES:
        levels: dict[str, Counter[str]] = defaultdict(Counter)
        for i in items:
            if i.mode == mode:
                for level, counts in i.counts.items():
                    levels[level].update(counts)
        result[mode] = {}
        for level, c in levels.items():
            p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else 0.0
            r = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else 0.0
            f1 = 2 * p * r / (p + r) if p + r else 0.0
            result[mode][level] = {**dict(c), "p": p, "r": r, "f1": f1}
    return result


def _pairs(items: list[ScoredItem], key: str) -> tuple[list[str], list[float], list[float]]:
    by_case: dict[str, dict[str, float]] = defaultdict(dict)
    for i in items:
        if (value := i.metrics.get(key)) is not None:
            by_case[i.source_ref][i.mode] = value
    refs = sorted(ref for ref, modes in by_case.items() if set(MODES) <= set(modes))
    return refs, [by_case[r]["llm"] for r in refs], [by_case[r]["rag"] for r in refs]


def _tests(items: list[ScoredItem]) -> dict[str, Any]:
    tests: dict[str, Any] = {}
    for key in ("main_detected", "verdict_correct"):
        _, a, b = _pairs(items, key)
        tests[key] = {**mcnemar_exact([x > 0 for x in a], [y > 0 for y in b]), "pairs": len(a)}
    for key in ("f1_technique", "f1_tactic", "evidence_verified"):
        _, a, b = _pairs(items, key)
        tests[key] = wilcoxon_paired(a, b)
    return tests


def _confusion(items: list[ScoredItem]) -> dict[str, dict[str, dict[str, int]]]:
    result: dict[str, dict[str, dict[str, int]]] = {}
    for mode in MODES:
        grid: dict[str, Counter[str]] = defaultdict(Counter)
        for i in items:
            if i.mode == mode:
                grid[i.verdict_expected][i.verdict_predicted or "invalide"] += 1
        result[mode] = {expected: dict(row) for expected, row in grid.items()}
    return result


def _variance(items: list[ScoredItem]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for mode in MODES:
        groups: dict[str, list[float]] = defaultdict(list)
        for i in items:
            if i.mode == mode and (value := i.metrics.get("f1_technique")) is not None:
                groups[i.source_ref].append(value)
        repeated = [values for values in groups.values() if len(values) > 1]
        result[mode] = {
            "cases": len(repeated),
            "f1_technique_std": (
                float(np.mean([np.std(v) for v in repeated])) if repeated else None
            ),
        }
    return result


def _gallery(items: list[ScoredItem]) -> dict[str, list[dict[str, Any]]]:
    corrections: list[dict[str, Any]] = []
    regressions: list[dict[str, Any]] = []
    for key, reason in (("f1_technique", "mapping"), ("verdict_correct", "verdict")):
        refs, a, b = _pairs(items, key)
        for ref, x, y in zip(refs, a, b, strict=True):
            entry = {"source_ref": ref, "reason": reason, "llm": x, "rag": y}
            if reason == "verdict" and any(
                g["source_ref"] == ref for g in corrections + regressions
            ):
                continue
            if y - x >= _GALLERY_DELTA:
                corrections.append(entry)
            elif x - y >= _GALLERY_DELTA:
                regressions.append(entry)
    return {"corrections": corrections, "regressions": regressions}


def _block(items: list[ScoredItem]) -> dict[str, Any]:
    return {
        "by_mode": _by_mode(items),
        "micro": _micro(items),
        "tests": _tests(items),
        "confusion": _confusion(items),
    }


def summarize(items: list[ScoredItem], *, run_name: str, official: bool) -> dict[str, Any]:
    """Résumé d'une campagne (pur : aucun accès à la base)."""
    counts = {mode: Counter(i.status for i in items if i.mode == mode) for mode in MODES}
    scored = [i for i in items if i.status != "pending"]
    first = [i for i in scored if i.repetition == 0]
    corpora = sorted({i.corpus for i in first})
    clean = [i for i in first if not i.artifact]
    return {
        "run": {
            "name": run_name,
            "official": official,
            "label": "campagne officielle" if official else "campagne de développement",
        },
        "counts": {mode: dict(c) for mode, c in counts.items()},
        **_block(first),
        "by_corpus": {c: _by_mode([i for i in first if i.corpus == c]) for c in corpora},
        "without_artifacts": {
            "cases": len({i.source_ref for i in clean}),
            "excluded": sorted({i.source_ref for i in first if i.artifact}),
            "by_mode": _by_mode(clean),
            "tests": _tests(clean),
        },
        "variance": _variance(scored),
        "gallery": _gallery(first),
    }


def _fmt(stat: dict[str, Any]) -> str:
    if stat["mean"] is None:
        return "—"
    return f"{stat['mean']:.3f} [{stat['ci_low']:.3f} ; {stat['ci_high']:.3f}] (n={stat['n']})"


def summary_rows(summary: dict[str, Any]) -> list[dict[str, Any]]:
    """Une ligne par métrique : moyenne et IC de chaque mode."""
    rows = []
    for key, label, higher in METRICS:
        row: dict[str, Any] = {"metric": key, "label": label, "higher_is_better": higher}
        for mode in MODES:
            stat = summary["by_mode"][mode][key]
            row.update({f"{mode}_{k}": stat[k] for k in ("mean", "ci_low", "ci_high", "n")})
        rows.append(row)
    return rows


def summary_markdown(summary: dict[str, Any]) -> str:
    """Tableau comparatif en Markdown."""
    run = summary["run"]
    lines = [f"# Campagne {run['name']} ({run['label']})", ""]
    if not run["official"]:
        lines += [
            "> Campagne de développement : elle ne compte pas dans l'évaluation (D33).",
            "",
        ]
    lines += [
        f"| Métrique | {MODE_LABELS['llm']} | {MODE_LABELS['rag']} |",
        "| --- | --- | --- |",
    ]
    for key, label, _ in METRICS:
        a, b = summary["by_mode"]["llm"][key], summary["by_mode"]["rag"][key]
        if a["n"] or b["n"]:
            lines.append(f"| {label} | {_fmt(a)} | {_fmt(b)} |")
    lines += ["", "Moyennes sur la 1ʳᵉ répétition, IC à 95 % par bootstrap.", ""]
    lines += ["## Tests appariés (A contre B)", ""]
    for key, result in summary["tests"].items():
        p = result.get("p_value")
        lines.append(f"- {key} : p = {p:.4f}" if p is not None else f"- {key} : indéfini")
    gallery = summary["gallery"]
    lines += [
        "",
        "## Galerie",
        "",
        f"- B corrige A : {', '.join(g['source_ref'] for g in gallery['corrections']) or 'aucun'}",
        f"- B induit en erreur : "
        f"{', '.join(g['source_ref'] for g in gallery['regressions']) or 'aucun'}",
    ]
    clean = summary["without_artifacts"]["by_mode"]
    if summary["without_artifacts"]["excluded"]:
        lines += [
            "",
            f"Sans les cas « artefact de simulation » "
            f"({', '.join(summary['without_artifacts']['excluded'])}) : "
            f"F1 technique A {_fmt(clean['llm']['f1_technique'])}, "
            f"B {_fmt(clean['rag']['f1_technique'])}.",
        ]
    return "\n".join(lines) + "\n"


def write_outputs(summary: dict[str, Any], items: list[ScoredItem], out_dir: Path) -> list[Path]:
    """Écrit les livrables d'une campagne dans ``out_dir``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = [out_dir / name for name in ("summary.json", "summary.md", "summary.csv", "cases.csv")]
    paths[0].write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    paths[1].write_text(summary_markdown(summary), encoding="utf-8")
    rows = summary_rows(summary)
    with paths[2].open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    with paths[3].open("w", newline="", encoding="utf-8") as handle:
        fields = ["source_ref", "corpus", "mode", "repetition", "status", "artifact"]
        fields += ["verdict_expected", "verdict_predicted", *(k for k, _, _ in METRICS)]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for i in items:
            data = asdict(i)
            writer.writerow({**{k: data[k] for k in fields[:8]}, **i.metrics})
    return paths
