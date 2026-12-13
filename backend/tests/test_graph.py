"""Graphe d'attaque déterministe, construit uniquement à partir des événements (§ 5.11)."""

from src.analysis.graph import build_graph
from tests.test_verifier import SYSMON, event


def proc(seq: int, guid: str, image: str, parent_guid: str, parent_image: str, **extra: str):
    return event(
        seq,
        EventID="1",
        Channel=SYSMON,
        Computer="WS5",
        UtcTime=f"2020-09-21 12:00:{seq:02d}.000",
        User="LAB\\pgustavo",
        ProcessGuid=guid,
        ProcessId=str(100 + seq),
        Image=image,
        ParentProcessGuid=parent_guid,
        ParentImage=parent_image,
        CommandLine=image,
        **extra,
    )


EXPLORER = "C:\\Windows\\explorer.exe"
CMD = "C:\\Windows\\System32\\cmd.exe"
PS = "C:\\Windows\\System32\\powershell.exe"
NOTEPAD = "C:\\Windows\\System32\\notepad.exe"

EVENTS = [
    proc(1, "{CMD}", CMD, "{EXP}", EXPLORER),
    proc(2, "{PS}", PS, "{CMD}", CMD),
    event(
        3,
        EventID="3",
        Channel=SYSMON,
        Computer="WS5",
        ProcessGuid="{PS}",
        Image=PS,
        DestinationIp="10.0.0.9",
        DestinationPort="443",
    ),
    event(
        4,
        EventID="22",
        Channel=SYSMON,
        Computer="WS5",
        ProcessGuid="{PS}",
        Image=PS,
        QueryName="evil.example.com",
    ),
    event(
        5,
        EventID="11",
        Channel=SYSMON,
        Computer="WS5",
        ProcessGuid="{PS}",
        Image=PS,
        TargetFilename="C:\\Users\\Public\\payload.dll",
    ),
    proc(6, "{NP}", NOTEPAD, "{EXP}", EXPLORER),
]
ALL = {e.event_ref for e in EVENTS}


def node(graph, node_id):
    return next(n for n in graph.nodes if n["id"] == node_id)


def edges(graph):
    return {(e["source"], e["target"], e["kind"]) for e in graph.edges}


def test_parent_child_and_network_edges() -> None:
    graph = build_graph(EVENTS, focus_refs=ALL, badges={})
    found = edges(graph)
    assert ("{EXP}", "{CMD}", "spawn") in found
    assert ("{CMD}", "{PS}", "spawn") in found
    assert ("{PS}", "ip:10.0.0.9", "connect") in found
    assert ("{PS}", "domain:evil.example.com", "dns") in found
    assert ("{PS}", "file:c:\\users\\public\\payload.dll", "file_create") in found
    assert ("account:lab\\pgustavo", "{CMD}", "runs") in found
    assert node(graph, "{PS}")["type"] == "process"
    assert node(graph, "{PS}")["label"] == "powershell.exe"
    assert node(graph, "{PS}")["event_refs"] == ["E002", "E003", "E004", "E005"]
    assert node(graph, "ip:10.0.0.9")["type"] == "ip"
    assert node(graph, "host:ws5")["type"] == "host"
    types = {n["type"] for n in graph.nodes}
    assert types == {"host", "account", "process", "file", "ip", "domain"}


def test_process_without_guid_uses_host_pid_image() -> None:
    security = event(
        1,
        EventID="4688",
        Channel="Security",
        Computer="WS5",
        NewProcessId="0x1f4",
        NewProcessName=CMD,
        ProcessId="0x10",
        ParentProcessName=EXPLORER,
    )
    graph = build_graph([security], focus_refs={"E001"}, badges={})
    process_ids = [n["id"] for n in graph.nodes if n["type"] == "process"]
    assert len(process_ids) == 2
    assert all(pid.startswith("ws5:") for pid in process_ids)


def test_graph_is_built_from_events_only() -> None:
    plain = build_graph(EVENTS, focus_refs=ALL, badges={})
    # Une référence inventée par le LLM ne crée ni nœud ni badge.
    noisy = build_graph(EVENTS, focus_refs=ALL, badges={"E999": [("T1059.001", True)]})
    assert noisy.nodes == plain.nodes
    assert noisy.edges == plain.edges


def test_focus_keeps_only_selected_events_and_direct_neighbours() -> None:
    graph = build_graph(EVENTS, focus_refs={"E006"}, badges={})
    ids = {n["id"] for n in graph.nodes}
    assert "{NP}" in ids
    assert "{EXP}" in ids  # parent du processus sélectionné
    assert "{PS}" not in ids  # sans lien direct avec la sélection


def test_badges_mark_verified_and_unverified() -> None:
    graph = build_graph(
        EVENTS,
        focus_refs=ALL,
        badges={"E002": [("T1059.001", True)], "E005": [("T1105", False)]},
    )
    assert node(graph, "{PS}")["badges"] == [
        {"technique": "T1059.001", "verified": True},
        {"technique": "T1105", "verified": False},
    ]
    assert node(graph, "file:c:\\users\\public\\payload.dll")["badges"] == [
        {"technique": "T1105", "verified": False}
    ]
    assert node(graph, "{CMD}")["badges"] == []


def test_main_path_prefers_most_badged_then_oldest() -> None:
    # Sans badge : égalité, le chemin le plus ancien (premier événement E001) gagne.
    plain = build_graph(EVENTS, focus_refs=ALL, badges={})
    assert plain.main_path == ["{EXP}", "{CMD}", "{PS}"]
    # Un badge sur notepad (E006) fait gagner l'autre branche.
    badged = build_graph(EVENTS, focus_refs=ALL, badges={"E006": [("T1036", True)]})
    assert badged.main_path == ["{EXP}", "{NP}"]
    assert badged.process_tree[0]["id"] == "{EXP}"
    children = [child["id"] for child in badged.process_tree[0]["children"]]
    assert children == ["{CMD}", "{NP}"]


def test_repetitive_nodes_are_grouped() -> None:
    files = [
        event(
            seq,
            EventID="11",
            Channel=SYSMON,
            Computer="WS5",
            ProcessGuid="{PS}",
            Image=PS,
            TargetFilename=f"C:\\Temp\\f{seq}.tmp",
        )
        for seq in range(1, 9)
    ]
    graph = build_graph(files, focus_refs={e.event_ref for e in files}, badges={})
    file_nodes = [n for n in graph.nodes if n["type"] == "file"]
    assert len(file_nodes) == 6
    grouped = [n for n in file_nodes if n["label"] == "+3 fichiers"]
    assert len(grouped) == 1
    assert grouped[0]["event_refs"] == ["E006", "E007", "E008"]


def _connect(seq: int, guid: str, image: str, ip: str):
    return event(
        seq,
        EventID="3",
        Channel=SYSMON,
        Computer="WS5",
        ProcessGuid=guid,
        Image=image,
        DestinationIp=ip,
    )


def test_grouping_handles_targets_shared_between_processes() -> None:
    # PowerShell : 6 IP, dont la 6e (10.0.0.5) est aussi contactée par rundll32, qui en a 7.
    ps = [_connect(i, "{PS}", PS, f"10.0.0.{i}") for i in range(1, 6)]
    ps.append(_connect(6, "{PS}", PS, "10.0.0.50"))
    rd = [_connect(10 + i, "{RD}", "C:\\rundll32.exe", f"10.0.1.{i}") for i in range(6)]
    rd.append(_connect(20, "{RD}", "C:\\rundll32.exe", "10.0.0.50"))
    events = ps + rd
    graph = build_graph(events, focus_refs={e.event_ref for e in events}, badges={})
    found = edges(graph)
    assert ("{PS}", "{PS}:ip+", "connect") in found
    assert ("{RD}", "{RD}:ip+", "connect") in found
    # L'IP partagée, regroupée chez PowerShell, ne rattache pas rundll32 au groupe de PowerShell.
    assert ("{RD}", "{PS}:ip+", "connect") not in found
    assert node(graph, "{PS}:ip+")["label"] == "+1 IP"
    assert node(graph, "{RD}:ip+")["label"] == "+2 IP"
    ids = {n["id"] for n in graph.nodes}
    assert all(e["source"] in ids and e["target"] in ids for e in graph.edges)
