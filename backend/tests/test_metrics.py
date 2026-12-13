"""Métriques d'un élément de campagne (cadrage § 6.3) : valeurs attendues écrites à la main."""

import json

import pytest

from src.evaluation.metrics import (
    CaseTruth,
    Retrieved,
    completeness,
    context_fidelity,
    explainability,
    mapping,
    references,
    retrieval,
    score_item,
    verdict,
)
from src.knowledge.attack import AttackCatalog
from tests.test_attack import BUNDLE

KB = {"sigma": {"rule-1"}, "playbook": {"cisa-ransomware"}, "mitre": {"M1026", "S0002"}}


@pytest.fixture
def catalog(tmp_path):
    path = tmp_path / "attack.json"
    path.write_text(json.dumps(BUNDLE), encoding="utf-8")
    return AttackCatalog.from_stix(path)


def truth(techniques=("T1003.006",), tactics=("TA0006",), corpus="mordor", **kwargs):
    return CaseTruth(corpus=corpus, techniques=list(techniques), tactics=list(tactics), **kwargs)


def ttp(technique_id, *evidence_status):
    return {"technique_id": technique_id, "technique": "", "tactic": "", "evidence": []}


def output(techniques=(), verdict_value="TP", refs=(), **extra):
    base = {
        "triage": {"verdict": verdict_value},
        "executive_summary": "Résumé",
        "scope": {"affected_hosts": ["WS1"], "affected_accounts": [], "blast_radius": "x"},
        "iocs": {"ipv4": [], "fqdn": [], "file_hashes_sha256": [], "urls": []},
        "ioas": [],
        "observables": {"command_lines": []},
        "timeline": [],
        "attack_hypotheses": [],
        "ttp_mapping": [ttp(t) for t in techniques],
        "references": [{"type": kind, "id": rid, "title": ""} for kind, rid in refs],
        "response_actions": {
            "containment": [],
            "eradication": [],
            "recovery": [],
            "detection_engineering": [],
        },
    }
    base.update(extra)
    return base


def test_mapping_technique_level_counts_parent(catalog):
    result = mapping(["T1059"], truth(techniques=["T1059.001"], tactics=["TA0002"]), catalog)
    assert result["technique"]["remapped"] == {
        "tp": 1,
        "fp": 0,
        "fn": 0,
        "p": 1.0,
        "r": 1.0,
        "f1": 1.0,
    }
    assert result["subtechnique"]["remapped"]["tp"] == 0  # T1059 ≠ T1059.001 au niveau exact
    assert result["subtechnique"]["remapped"]["fn"] == 1


def test_mapping_strict_vs_remapped(catalog):
    # T1086 est révoquée (D58) : faux positif en strict, T1059.001 après remappage.
    gt = truth(techniques=["T1059.001"], tactics=["TA0002"])
    result = mapping(["T1086"], gt, catalog)
    assert result["subtechnique"]["strict"]["tp"] == 0
    assert result["subtechnique"]["strict"]["fp"] == 1
    assert result["subtechnique"]["remapped"]["tp"] == 1
    assert result["subtechnique"]["remapped"]["f1"] == 1.0


def test_unknown_id_is_a_false_positive_even_after_remapping(catalog):
    result = mapping(["T9999", "T1003.006"], truth(), catalog)
    assert result["subtechnique"]["remapped"] == {
        "tp": 1,
        "fp": 1,
        "fn": 0,
        "p": 0.5,
        "r": 1.0,
        "f1": pytest.approx(2 / 3),
    }


def test_tolerant_precision_ignores_supported_extra(catalog):
    # T1059 n'est pas attendue, mais une preuve vérifiée l'appuie : pas un faux positif toléré.
    result = mapping(["T1003.006", "T1059"], truth(), catalog, supported={"T1059"})
    assert result["technique"]["remapped"]["p"] == 0.5
    assert result["technique"]["tolerant_precision"] == 1.0


def test_main_technique_detected(catalog):
    gt = truth(techniques=["T1059.001", "T1003.006"])
    assert mapping(["T1059"], gt, catalog)["main_detected"] is True  # niveau technique
    assert mapping(["T1003.006"], gt, catalog)["main_detected"] is False
    assert mapping([], gt, catalog)["main_detected"] is False


def test_tactic_level_for_evtx(catalog):
    gt = truth(techniques=[], tactics=["TA0006"], corpus="evtx")
    result = mapping(["T1003.006", "T1059"], gt, catalog)
    assert result["tactic"] == {
        "tp": 1,
        "fp": 1,
        "fn": 0,
        "p": 0.5,
        "r": 1.0,
        "f1": pytest.approx(2 / 3),
    }
    assert result["technique"] is None  # cas EVTX au seul niveau tactique
    assert result["main_detected"] is None


def test_benign_case_counts_predicted_techniques_only(catalog):
    gt = truth(techniques=[], tactics=[], corpus="benign", expected_verdict="BTP")
    result = mapping(["T1059"], gt, catalog)
    assert result["technique"] is None
    assert result["predicted"] == 1


def test_references_revoked_id_is_invalid(catalog):
    refs = [
        {"type": "mitre", "id": "T1086"},  # révoqué : invalide (D58)
        {"type": "mitre", "id": "MITRE_T1059"},  # préfixe de présentation : T1059 existe
        {"type": "mitre", "id": "M1026"},  # mitigation présente dans la base
        {"type": "sigma", "id": "rule-1"},
        {"type": "sigma", "id": "rule-404"},  # absente de la base : hallucinée
        {"type": "playbook", "id": "cisa-ransomware"},
        {"type": "url", "id": "https://example.org"},  # invérifiable : hors du taux
    ]
    result = references(refs, catalog, KB)
    assert (result["checked"], result["valid"], result["unverifiable"]) == (6, 4, 1)
    assert result["valid_rate"] == pytest.approx(4 / 6)
    assert result["hallucination_rate"] == pytest.approx(2 / 6)


def test_context_fidelity_mode_b():
    refs = [
        {"type": "mitre", "id": "T1003.006"},
        {"type": "sigma", "id": "rule-1"},
        {"type": "mitre", "id": "T1059"},
    ]
    retrieved = [
        Retrieved(doc_id="T1003.006", source="attack", rank=1, in_context=True),
        Retrieved(doc_id="rule-1", source="sigma", rank=2, in_context=True),
        Retrieved(doc_id="T1059", source="attack", rank=6, in_context=False),  # hors du prompt
    ]
    assert context_fidelity(refs, retrieved) == pytest.approx(2 / 3)
    assert context_fidelity([], retrieved) is None


def test_completeness_invalid_report():
    assert completeness(None, "invalid", attempts=2) == {
        "valid_json": False,
        "retried": True,
        "filled_rate": 0.0,
    }
    ok = completeness(output(techniques=["T1059"]), "ok", attempts=1)
    assert ok["valid_json"] is True and ok["retried"] is False
    # Remplis : résumé, périmètre, ttp_mapping (3 sur 9).
    assert ok["filled_rate"] == pytest.approx(3 / 9)


def test_explainability_from_verification_rates():
    verification = {
        "rates": {
            "evidence": {"selected": {"total": 4.0, "verified_rate": 0.75}},
            "iocs": {"selected": {"total": 0.0, "verified_rate": 0.0}},
            "timeline": {"selected": {"total": 2.0, "verified_rate": 1.0}},
        }
    }
    assert explainability(verification) == {"evidence": 0.75, "iocs": None, "timeline": 1.0}
    assert explainability(None) == {"evidence": None, "iocs": None, "timeline": None}


def test_verdict_benign_accepts_fp_or_btp():
    benign = truth(
        techniques=[],
        tactics=[],
        corpus="benign",
        expected_verdict="BTP",
        accepted_verdicts=["FP", "BTP"],
    )
    assert verdict("FP", benign) == {"expected": "benign", "predicted": "FP", "correct": True}
    assert verdict("TP", benign)["correct"] is False
    assert verdict("TP", truth())["correct"] is True
    assert verdict(None, truth()) == {"expected": "TP", "predicted": None, "correct": False}


def test_retrieval_recall_and_mrr():
    ranked = [
        Retrieved(doc_id="rule-1", source="sigma", rank=1, in_context=True),
        Retrieved(doc_id="T1003", source="attack", rank=2, in_context=True),
    ]
    result = retrieval(ranked, truth())
    assert result["recall@1"] == 0.0 and result["recall@2"] == 1.0 and result["recall@5"] == 1.0
    assert result["mrr"] == 0.5
    assert retrieval(ranked, truth(techniques=[], corpus="benign")) is None


def test_score_item_supported_techniques_come_from_verified_evidence(catalog):
    verification = {
        "evidence": [
            {"technique_id": "T1059", "status": "verified"},
            {"technique_id": "T1087", "status": "unverified"},
        ],
        "rates": {},
    }
    scores = score_item(
        output=output(techniques=["T1003.006", "T1059"]),
        status="ok",
        attempts=1,
        verification=verification,
        truth=truth(),
        catalog=catalog,
        kb_ids=KB,
        retrieved=None,
        cost={"prompt_tokens": 100},
    )
    assert scores["mapping"]["technique"]["tolerant_precision"] == 1.0
    assert scores["verdict"]["correct"] is True
    assert scores["fidelity"] is None and scores["retrieval"] is None
    assert scores["cost"] == {"prompt_tokens": 100}
