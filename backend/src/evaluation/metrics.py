"""Métriques d'un élément de campagne : un rapport face à la vérité terrain (cadrage § 6.3).

Fonctions pures, recalculables à tout moment depuis la base : rien n'est saisi à la main, et
aucun rapport n'est réparé. Les agrégats (micro, macro, IC) sont dans ``aggregate``.

Conventions (*mes choix*, décision D63) :

- **technique principale** : la première technique de la vérité terrain ; détectée si une
  technique prédite (après remappage) a la même technique parente ;
- **niveau technique** : une sous-technique compte pour sa parente ; **niveau sous-technique** :
  correspondance exacte ; **niveau tactique** : tactiques ATT&CK des techniques prédites ;
- **strict** : l'identifiant tel que cité (révoqué, obsolète ou inconnu = faux positif) ;
  **remappé** : après les révocations vers la version figée (D58) ;
- **précision tolérante** : une technique non attendue mais appuyée par une preuve vérifiée
  n'est pas un faux positif ;
- **références** : un préfixe de présentation (« MITRE_T1059 ») est toléré, l'identifiant
  ATT&CK qu'il contient est vérifié ; une URL ou « other » est invérifiable, hors du taux ;
- **complétude** : 9 sections du rapport, remplies si elles ont au moins une entrée.
"""

import re
from dataclasses import dataclass, field
from typing import Any

from src.evaluation.retrieval_metrics import recall_at_k, reciprocal_rank
from src.knowledge.attack import AttackCatalog

_ATTACK_ID = re.compile(r"(?<![A-Za-z0-9])(T\d{4}(?:\.\d{3})?)(?!\d)")
_VERIFIED = {"verified", "verified_normalized"}
_SECTIONS = (
    "executive_summary",
    "scope",
    "iocs",
    "ioas",
    "timeline",
    "attack_hypotheses",
    "ttp_mapping",
    "references",
    "response_actions",
)
_KB_SOURCE = {"mitre": "mitre", "sigma": "sigma", "playbook": "playbook"}
RECALL_KS = (1, 2, 3, 4, 5)


@dataclass(frozen=True)
class CaseTruth:
    """Ce qu'on attend d'un cas d'évaluation."""

    corpus: str
    techniques: list[str]
    tactics: list[str]
    expected_verdict: str | None = "TP"
    accepted_verdicts: list[str] = field(default_factory=list)
    simulation_artifact: bool = False

    @property
    def benign(self) -> bool:
        """Vrai pour un cas bénin (C3)."""
        return self.corpus == "benign"


@dataclass(frozen=True)
class Retrieved:
    """Un extrait récupéré pour le rapport (table ``retrievals``)."""

    doc_id: str
    source: str
    rank: int
    in_context: bool


def _prf(predicted: set[str], expected: set[str]) -> dict[str, Any]:
    tp = len(predicted & expected)
    fp = len(predicted - expected)
    fn = len(expected - predicted)
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "p": p, "r": r, "f1": f1}


def _parent(technique_id: str) -> str:
    return technique_id.split(".", 1)[0]


def _as_cited(technique_id: str, catalog: AttackCatalog) -> str:
    """Strict : l'identifiant cité, ou un marqueur unique s'il n'est pas valide."""
    return technique_id if catalog.exists(technique_id) else f"!{technique_id}"


def _remapped(technique_id: str, catalog: AttackCatalog) -> str:
    return catalog.remap(technique_id) or f"!{technique_id}"


def mapping(
    predicted: list[str],
    truth: CaseTruth,
    catalog: AttackCatalog,
    supported: set[str] | None = None,
) -> dict[str, Any]:
    """Mapping ATT&CK (métrique 1) aux niveaux technique, sous-technique et tactique."""
    supported = supported or set()
    cited = list(dict.fromkeys(predicted))
    expected = set(truth.techniques)
    result: dict[str, Any] = {"predicted": len(cited)}

    remapped = [_remapped(t, catalog) for t in cited]
    tactics = {
        tactic_id
        for t in remapped
        if not t.startswith("!")
        for name in catalog.tactics(t)
        if (tactic_id := catalog.tactic_id(name))
    }
    result["tactic"] = _prf(tactics, set(truth.tactics)) if truth.tactics else None

    if not expected:
        result.update(technique=None, subtechnique=None, main_detected=None)
        return result

    def level(ids: list[str], parent: bool) -> set[str]:
        return {i if i.startswith("!") else (_parent(i) if parent else i) for i in ids}

    strict = [_as_cited(t, catalog) for t in cited]
    expected_parents = {_parent(t) for t in expected}
    technique = {
        "strict": _prf(level(strict, True), expected_parents),
        "remapped": _prf(level(remapped, True), expected_parents),
    }
    extra = level(remapped, True) - expected_parents
    tolerated = {
        t for t in extra if not t.startswith("!") and any(_parent(s) == t for s in supported)
    }
    tp = technique["remapped"]["tp"]
    counted_fp = len(extra - tolerated)
    technique["tolerant_precision"] = tp / (tp + counted_fp) if tp + counted_fp else 0.0
    result["technique"] = technique
    result["subtechnique"] = {
        "strict": _prf(level(strict, False), expected),
        "remapped": _prf(level(remapped, False), expected),
    }
    main = _parent(truth.techniques[0])
    result["main_detected"] = main in level(remapped, True)
    return result


def _reference_id(reference: dict[str, Any]) -> str:
    return str(reference.get("id") or "").strip()


def references(
    refs: list[dict[str, Any]], catalog: AttackCatalog, kb_ids: dict[str, set[str]]
) -> dict[str, Any]:
    """Références valides et hallucinées (métrique 2)."""
    checked = valid = unverifiable = 0
    for reference in refs:
        kind, rid = str(reference.get("type") or ""), _reference_id(reference)
        if kind not in _KB_SOURCE:
            unverifiable += 1
            continue
        checked += 1
        if kind == "mitre":
            match = _ATTACK_ID.search(rid)
            ok = catalog.exists(match.group(1)) if match else rid in kb_ids.get("mitre", set())
        else:
            ok = rid in kb_ids.get(_KB_SOURCE[kind], set())
        valid += ok
    return {
        "checked": checked,
        "valid": valid,
        "unverifiable": unverifiable,
        "valid_rate": valid / checked if checked else None,
        "hallucination_rate": (checked - valid) / checked if checked else None,
    }


def _normalized_ref(reference: dict[str, Any]) -> str:
    rid = _reference_id(reference)
    match = _ATTACK_ID.search(rid) if reference.get("type") == "mitre" else None
    return match.group(1) if match else rid


def context_fidelity(refs: list[dict[str, Any]], retrieved: list[Retrieved]) -> float | None:
    """Part des références citées qui figurent dans le contexte RAG du prompt (métrique 3)."""
    cited = [_normalized_ref(r) for r in refs if r.get("type") in _KB_SOURCE]
    if not cited:
        return None
    in_prompt = {r.doc_id for r in retrieved if r.in_context}
    return sum(1 for c in cited if c in in_prompt) / len(cited)


def _filled(value: object) -> bool:
    if isinstance(value, dict):
        return any(_filled(v) for v in value.values() if not isinstance(v, str))
    return bool(value)


def completeness(output: dict[str, Any] | None, status: str, *, attempts: int) -> dict[str, Any]:
    """JSON valide, relance, part des sections remplies (métrique 4)."""
    if status != "ok" or output is None:
        return {"valid_json": False, "retried": attempts > 1, "filled_rate": 0.0}
    filled = sum(1 for section in _SECTIONS if _filled(output.get(section)))
    return {"valid_json": True, "retried": attempts > 1, "filled_rate": filled / len(_SECTIONS)}


def explainability(verification: dict[str, Any] | None) -> dict[str, float | None]:
    """Taux de preuves, d'IoC et d'entrées de timeline vérifiés (métrique 7)."""
    rates = (verification or {}).get("rates") or {}
    result: dict[str, float | None] = {}
    for kind in ("evidence", "iocs", "timeline"):
        selected = (rates.get(kind) or {}).get("selected") or {}
        result[kind] = float(selected["verified_rate"]) if selected.get("total") else None
    return result


def verdict(predicted: str | None, truth: CaseTruth) -> dict[str, Any]:
    """Verdict prédit face au verdict attendu (métrique 9)."""
    if truth.benign:
        accepted = set(truth.accepted_verdicts or ["FP", "BTP"])
        expected = "benign"
    else:
        accepted = {truth.expected_verdict or "TP"}
        expected = truth.expected_verdict or "TP"
    return {"expected": expected, "predicted": predicted, "correct": predicted in accepted}


def retrieval(retrieved: list[Retrieved], truth: CaseTruth) -> dict[str, float] | None:
    """Recall@k et MRR des fiches des techniques attendues (métrique 8, mode B)."""
    expected = set(truth.techniques)
    if not expected:
        return None
    ranked = [r.doc_id for r in sorted(retrieved, key=lambda r: r.rank)]
    result = {f"recall@{k}": recall_at_k(ranked, expected, k) for k in RECALL_KS}
    result["mrr"] = reciprocal_rank(ranked, expected)
    return result


def score_item(
    *,
    output: dict[str, Any] | None,
    status: str,
    attempts: int,
    verification: dict[str, Any] | None,
    truth: CaseTruth,
    catalog: AttackCatalog,
    kb_ids: dict[str, set[str]],
    retrieved: list[Retrieved] | None,
    cost: dict[str, Any],
) -> dict[str, Any]:
    """Toutes les métriques d'un élément ; ``retrieved`` vaut ``None`` en mode A."""
    valid = status == "ok" and output is not None
    predicted = [str(t.get("technique_id", "")) for t in (output or {}).get("ttp_mapping", [])]
    supported = {
        str(e["technique_id"])
        for e in (verification or {}).get("evidence") or []
        if e.get("technique_id") and e.get("status") in _VERIFIED
    }
    refs = (output or {}).get("references") or []
    triage = (output or {}).get("triage") or {}
    return {
        "valid": valid,
        "mapping": mapping(predicted, truth, catalog, supported) if valid else None,
        "references": references(refs, catalog, kb_ids) if valid else None,
        "fidelity": context_fidelity(refs, retrieved) if valid and retrieved is not None else None,
        "completeness": completeness(output, status, attempts=attempts),
        "explainability": explainability(verification) if valid else None,
        "retrieval": retrieval(retrieved, truth) if retrieved is not None else None,
        "verdict": verdict(triage.get("verdict") if valid else None, truth),
        "cost": cost,
    }
