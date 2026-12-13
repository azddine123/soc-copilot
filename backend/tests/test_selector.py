"""Sélection déterministe des événements envoyés au LLM et résumé du cas."""

import json

from src.detection.selector import CaseEvent, case_summary, select_events
from src.detection.sigma_engine import Detection

SYSMON = "Microsoft-Windows-Sysmon/Operational"
BIG = {"budget_tokens": 100_000, "max_events": 40, "context_per_process": 3, "value_max_chars": 400}


def ev(
    ref,
    code="1",
    *,
    guid=None,
    parent=None,
    image="C:\\x.exe",
    cmd=None,
    minute=0,
    channel=SYSMON,
    host="WS1",
    user=None,
):
    normalized = {
        "event.code": code,
        "winlog.channel": channel,
        "host.name": host,
        "@timestamp": f"2026-01-01T10:{minute:02d}:00.000Z",
        "process.executable": image,
    }
    fields = {"EventID": code, "Image": image}
    if guid:
        normalized["process.entity_id"] = guid
    if parent:
        normalized["process.parent.entity_id"] = parent
    if cmd:
        normalized["process.command_line"] = fields["CommandLine"] = cmd
    if user:
        normalized["user.name"] = user
    return CaseEvent(event_ref=ref, fields=fields, normalized=normalized)


def det(level, rows, title="Règle secrète", tags=("attack.t1003",)):
    return Detection(rule_id=f"r-{level}", title=title, level=level, tags=list(tags), rows=rows)


def test_detected_events_come_first_by_level():
    events = [ev(f"E00{i}", cmd=f"c{i}", minute=i) for i in range(1, 6)]
    selection = select_events(
        events, [det("high", [4]), det("low", [2])], **{**BIG, "max_events": 1}
    )
    assert selection.selected == ["E005"]


def test_parent_and_child_context_is_added():
    events = [
        ev("E001", guid="A", image="C:\\powershell.exe", minute=1),
        ev("E002", guid="B", parent="A", image="C:\\cmd.exe", cmd="cmd /c x", minute=2),
        ev("E003", guid="C", parent="B", image="C:\\net.exe", cmd="net user", minute=3),
        ev("E004", code="3", guid="B", image="C:\\cmd.exe", minute=4),
        ev("E005", guid="Z", image="C:\\other.exe", minute=5),
    ]
    selection = select_events(events, [det("medium", [1])], **{**BIG, "max_events": 4})
    assert selection.selected == ["E001", "E002", "E003", "E004"]  # le contexte passe avant


def test_fallback_without_detections_uses_high_value_event_ids():
    events = [
        ev("E001", code="4", channel="Security", minute=1),
        ev("E002", code="4698", channel="Security", minute=2),
        ev("E003", code="1", cmd="whoami", minute=3),
    ]
    # Forte valeur d'abord ; Security 4 ne vient qu'ensuite, par la diversité (sélection v2).
    assert select_events(events, [], **{**BIG, "max_events": 2}).selected == ["E002", "E003"]
    assert select_events(events, [], **BIG).selected == ["E001", "E002", "E003"]


def test_duplicates_are_folded_and_counted():
    events = [ev(f"E00{i}", cmd="same command", minute=i) for i in range(1, 6)]
    selection = select_events(events, [det("high", [0, 1, 2, 3, 4])], **BIG)
    assert selection.selected == ["E001"]
    assert selection.duplicates == {"E001": 4}
    assert json.loads(selection.lines[0])["repeated"] == "4"


def test_selection_respects_token_budget():
    events = [ev(f"E{i:03d}", cmd="x" * 300 + str(i), minute=i % 60) for i in range(1, 61)]
    detections = [det("high", list(range(60)))]
    selection = select_events(events, detections, **{**BIG, "budget_tokens": 600})
    assert 0 < len(selection.selected) < 60
    assert selection.tokens <= 600


def test_selection_is_deterministic():
    events = [ev(f"E00{i}", cmd=f"c{i}", minute=i) for i in range(1, 6)]
    detections = [det("high", [3, 1])]
    assert select_events(events, detections, **BIG) == select_events(events, detections, **BIG)


def test_summary_has_no_rule_titles_or_tags():
    events = [ev("E001", cmd="mimikatz", user="bob"), ev("E002", host="DC1", minute=1)]
    detections = [det("high", [0], title="Mimikatz Secret Title", tags=["attack.t1003.001"])]
    summary = case_summary(events, detections)
    assert summary["detections"] == {"total": 1, "by_level": {"high": 1}}
    assert summary["hosts"] == [{"name": "WS1", "events": 1}, {"name": "DC1", "events": 1}]
    selection = select_events(events, detections, **BIG)
    rendered = json.dumps(summary, ensure_ascii=False) + "".join(selection.lines)
    assert "Mimikatz Secret Title" not in rendered
    assert "t1003" not in rendered.lower()


def test_remaining_budget_is_filled_with_nearby_high_value_events():
    events = [
        ev("E001", code="4662", channel="Security", minute=10),  # détecté, sans processus
        ev("E002", cmd="far", minute=50),
        ev("E003", cmd="near", minute=12),
        ev("E004", code="4", channel="Application", minute=11),  # sans valeur : après (diversité)
    ]
    selection = select_events(events, [det("critical", [0])], **{**BIG, "max_events": 2})
    assert selection.selected == ["E001", "E003"]


def test_without_detection_nor_high_value_event_the_case_is_still_sent():
    # Ex. EVTX bits_openvpn : seulement des événements BITS, ni règle ni EventID à forte valeur.
    bits = "Microsoft-Windows-Bits-Client/Operational"
    events = [
        ev("E001", code="3", channel=bits, image="C:\\bitsadmin.exe", minute=1),
        ev("E002", code="59", channel=bits, image="C:\\bitsadmin.exe", cmd="job", minute=2),
        ev("E003", code="60", channel=bits, image="C:\\svchost.exe", minute=3),
    ]
    assert select_events(events, [], **BIG).selected == ["E001", "E002", "E003"]


def test_selection_passes_the_fallback_settings_to_the_compact_view():
    event = ev("E001", code="7040", channel="System")
    event.fields["param1"] = "Background Intelligent Transfer Service"
    selection = select_events([event], [], **BIG, min_fields=2, fallback_value_chars=20)
    assert json.loads(selection.lines[0])["param1"] == "Background Intellige …[tronqué]"


def test_summary_lists_are_shorter():
    events = [
        ev(f"E{i:03d}", code=str(i), host=f"H{i:02d}", user=f"u{i:02d}", minute=i)
        for i in range(1, 21)
    ]
    summary = case_summary(events, [])
    assert (len(summary["hosts"]), len(summary["accounts"]), len(summary["event_types"])) == (
        5,
        5,
        8,
    )


def test_diversity_adds_one_representative_per_channel_event_id_after_high_value():
    app, system = "Application", "System"
    events = [
        ev("E001", code="1000", channel=app, cmd="a1", minute=1),
        ev("E002", code="1000", channel=app, cmd="a2", minute=9),  # le plus proche de E003
        ev("E003", cmd="whoami", minute=10),  # détecté
        ev("E004", code="7036", channel=system, minute=20),
        ev("E005", code="4624", channel="Security", minute=30),  # forte valeur
        ev("E006", code="1000", channel=app, cmd="a3", minute=50),
    ]
    detections = [det("high", [2])]
    # Détection, forte valeur, puis les types par fréquence décroissante (Application × 3).
    assert select_events(events, detections, **{**BIG, "max_events": 3}).selected == [
        "E002",
        "E003",
        "E005",
    ]
    # Un seul représentant par type : E001 et E006 ne sont jamais ajoutés.
    assert select_events(events, detections, **BIG).selected == ["E002", "E003", "E004", "E005"]


def test_diversity_without_detection_takes_the_first_event_of_each_type():
    events = [
        ev("E001", code="1000", channel="Application", cmd="a1", minute=1),
        ev("E002", code="4698", channel="Security", minute=2),  # forte valeur
        ev("E003", code="1000", channel="Application", cmd="a2", minute=3),
    ]
    assert select_events(events, [], **BIG).selected == ["E001", "E002"]
    assert select_events(events, [], **{**BIG, "max_events": 1}).selected == ["E002"]


def test_lab_artefact_detection_no_longer_hides_other_event_types():
    # Ex. EVTX kerberos_pwd_spray_4771 : seule détection, l'artefact du lab 1102 (journal vidé).
    events = [ev("E001", code="1102", channel="Security", image="", minute=0)] + [
        ev(f"E{i + 1:03d}", code="4771", channel="Security", image="", minute=i)
        for i in range(1, 31)
    ]
    for event in events[1:]:  # un vrai 4771 porte au moins le compte visé
        event.fields["TargetUserName"] = "pgustavo"
    selection = select_events(events, [det("high", [0])], **BIG)
    assert selection.selected == ["E001", "E002"]
    line = json.loads(selection.lines[1])
    assert (line["event_id"], line["repeated"]) == ("4771", "29")


def test_diversity_respects_budget_and_max_events():
    events = [
        ev(f"E{i:03d}", code=str(1000 + i), channel="Application", cmd="x" * 200 + str(i), minute=i)
        for i in range(1, 51)
    ]
    detections = [det("low", [0])]  # sans la diversité, seul E001 serait envoyé
    capped = select_events(events, detections, **{**BIG, "max_events": 7})
    assert len(capped.selected) == 7
    budgeted = select_events(events, detections, **{**BIG, "budget_tokens": 900})
    assert 0 < len(budgeted.selected) < 50
    assert budgeted.tokens <= 900


def _empty(ref, minute, code="800", channel="Windows PowerShell"):
    normalized = {
        "event.code": code,
        "winlog.channel": channel,
        "host.name": "WS1",
        "@timestamp": f"2026-01-01T10:{minute:02d}:00.000Z",
    }
    return CaseEvent(event_ref=ref, fields={"EventID": code}, normalized=normalized)


def test_diversity_skips_empty_representative():
    # Handoff 4b § 5.3 : un événement sans aucun champ utile n'apporte rien au LLM.
    events = [ev("E001", cmd="whoami", minute=1), _empty("E002", 2)]
    assert select_events(events, [det("high", [0])], **BIG).selected == ["E001"]


def test_detected_empty_event_is_still_sent():
    events = [ev("E001", cmd="whoami", minute=1), _empty("E002", 2)]
    assert "E002" in select_events(events, [det("high", [1])], **BIG).selected
