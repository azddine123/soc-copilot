"""Graphe d'attaque déterministe (cadrage § 5.11).

Le graphe est construit **uniquement** à partir des événements normalisés, jamais à partir du
texte du LLM : le modèle n'apporte que des badges (technique, preuve vérifiée ou non), posés
sur les nœuds reliés aux ``event_ref`` de ses preuves. Une référence inventée ne crée rien.

- Nœuds : hôtes, comptes, processus (``ProcessGuid``, sinon ``hôte:pid:image``), fichiers,
  IP et domaines.
- Arêtes : processus parent → enfant (Sysmon 1, Security 4688), processus → IP (Sysmon 3),
  processus → domaine (Sysmon 22), processus → fichier créé (Sysmon 11), processus → processus
  ciblé (Sysmon 8 et 10), compte → processus, hôte → processus racine.
- Périmètre : les événements sélectionnés et leurs voisins directs (même processus, parent
  ou enfant). Au-delà de 5 fichiers ou IP pour un même processus, un nœud « +N fichiers ».
- Chemin principal (*heuristique documentée*) : parmi les chemins racine → feuille de l'arbre
  des processus, celui qui a le plus de nœuds badgés ; à égalité, le plus ancien.

Sortie au format attendu par React Flow : listes ``nodes`` et ``edges``.
"""

from dataclasses import dataclass, field
from typing import Any

from src.pipeline.case_import import PreparedEvent

GROUP_THRESHOLD = 5
_SPAWN_CODES = {"1", "4688"}
_ACCESS_CODES = {"8", "10"}
_GROUPED = {"file": "fichiers", "ip": "IP"}


@dataclass
class AttackGraph:
    """Graphe d'un cas : nœuds, arêtes, chemin principal et arbre des processus."""

    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]
    main_path: list[str]
    process_tree: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        """Forme JSON, stockée avec le rapport."""
        return {
            "nodes": self.nodes,
            "edges": self.edges,
            "main_path": self.main_path,
            "process_tree": self.process_tree,
        }


@dataclass
class _Node:
    id: str
    type: str
    label: str
    refs: list[str] = field(default_factory=list)  # événements dont le nœud est le sujet
    first_seq: int = 0
    mentions: set[str] = field(default_factory=set)  # tous les événements qui le citent


def _basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1] or path


def _host(n: dict[str, str]) -> str:
    return n.get("host.name", "").lower() or "?"


def _process_id(n: dict[str, str], prefix: str = "process") -> str | None:
    """Identifiant d'un processus : ProcessGuid, sinon ``hôte:pid:image``."""
    guid = n.get(f"{prefix}.entity_id")
    if guid:
        return guid
    executable, pid = n.get(f"{prefix}.executable"), n.get(f"{prefix}.pid")
    if not executable and not pid:
        return None
    return f"{_host(n)}:{pid or '?'}:{(executable or '?').lower()}"


def _account(n: dict[str, str]) -> str | None:
    name = n.get("user.name")
    if not name:
        return None
    domain = n.get("user.domain")
    return f"{domain}\\{name}" if domain else name


class _Builder:
    def __init__(self, seq_of: dict[str, int]) -> None:
        self.nodes: dict[str, _Node] = {}
        self.edges: dict[tuple[str, str, str], None] = {}
        self.seq_of = seq_of

    def node(self, node_id: str, kind: str, label: str, ref: str, *, subject: bool = True) -> str:
        """Ajoute (ou complète) un nœud ; seul un sujet reçoit l'événement (et ses badges).

        Le parent d'un processus créé, le compte et l'hôte sont seulement « mentionnés » : le
        badge d'une preuve portant sur la création d'un processus ne doit pas colorer son parent.
        """
        current = self.nodes.get(node_id)
        if current is None:
            current = self.nodes[node_id] = _Node(node_id, kind, label, [], self.seq_of[ref])
        current.first_seq = min(current.first_seq, self.seq_of[ref])
        current.mentions.add(ref)
        if subject and ref not in current.refs:
            current.refs.append(ref)
        return node_id

    def edge(self, source: str, target: str, kind: str) -> None:
        if source != target:
            self.edges.setdefault((source, target, kind), None)


def _scope(events: list[PreparedEvent], focus_refs: set[str]) -> list[PreparedEvent]:
    """Événements sélectionnés et leurs voisins directs (même processus, parent ou enfant)."""
    focus = [e for e in events if e.event_ref in focus_refs]
    processes = {pid for e in focus if (pid := _process_id(e.normalized))}
    parents = {pid for e in focus if (pid := _process_id(e.normalized, "process.parent"))}
    kept = []
    for event in events:
        own = _process_id(event.normalized)
        parent = _process_id(event.normalized, "process.parent")
        if (
            event.event_ref in focus_refs
            or (own is not None and own in processes | parents)
            or (parent is not None and parent in processes)
        ):
            kept.append(event)
    return kept


def _add_event(builder: _Builder, event: PreparedEvent) -> None:
    n, ref = event.normalized, event.event_ref
    code = n.get("event.code", "")
    host = builder.node(f"host:{_host(n)}", "host", n.get("host.name") or "?", ref, subject=False)
    process = _process_id(n)
    if process:
        builder.node(process, "process", _basename(n.get("process.executable") or "?"), ref)
    account = _account(n)
    if account:
        builder.node(f"account:{account.lower()}", "account", account, ref, subject=not process)
        if process:
            builder.edge(f"account:{account.lower()}", process, "runs")
    if process and code in _SPAWN_CODES:
        parent = _process_id(n, "process.parent")
        if parent:
            label = _basename(n.get("process.parent.executable") or "?")
            builder.node(parent, "process", label, ref, subject=False)
            builder.edge(parent, process, "spawn")
    if not process:
        if not account:  # l'événement reste rattaché à son hôte
            builder.nodes[host].refs.append(ref)
        return
    targets = (
        ("ip", n.get("destination.ip"), "connect") if code == "3" else None,
        ("domain", n.get("dns.question.name"), "dns") if code == "22" else None,
        ("file", n.get("file.path"), "file_create") if code == "11" else None,
    )
    for target in targets:
        if target and target[1]:
            kind, value, edge_kind = target
            label = _basename(value) if kind == "file" else value
            builder.node(f"{kind}:{value.lower()}", kind, label, ref)
            builder.edge(process, f"{kind}:{value.lower()}", edge_kind)
    if code in _ACCESS_CODES:
        target_process = _process_id(n, "target.process")
        if target_process:
            label = _basename(n.get("target.process.executable") or "?")
            builder.node(target_process, "process", label, ref)
            builder.edge(process, target_process, "access")


def _group(builder: _Builder) -> None:
    """Au-delà de 5 fichiers (ou IP) pour un même processus, regroupe les suivants.

    Seules les arêtes du processus traité sont déplacées vers son nœud de groupe : une cible
    partagée avec un autre processus garde ses autres arêtes. Une cible qui n'a plus aucune
    arête est retirée à la fin.
    """
    for kind, word in _GROUPED.items():
        by_process: dict[str, list[tuple[str, str]]] = {}
        for source, target, edge_kind in builder.edges:
            if builder.nodes[target].type == kind:
                by_process.setdefault(source, []).append((target, edge_kind))
        for process, targets in sorted(by_process.items()):
            if len(targets) <= GROUP_THRESHOLD:
                continue
            targets.sort(key=lambda item: (builder.nodes[item[0]].first_seq, item[0]))
            extra = targets[GROUP_THRESHOLD:]
            nodes = [builder.nodes[target] for target, _ in extra]
            group_id = f"{process}:{kind}+"
            builder.nodes[group_id] = _Node(
                group_id,
                kind,
                f"+{len(extra)} {word}",
                sorted({r for n in nodes for r in n.refs}, key=builder.seq_of.__getitem__),
                min(n.first_seq for n in nodes),
                {r for n in nodes for r in n.mentions},
            )
            for target, edge_kind in extra:
                del builder.edges[(process, target, edge_kind)]
                builder.edge(process, group_id, edge_kind)
        linked = {node for edge in builder.edges for node in edge[:2]}
        for node_id in [n.id for n in builder.nodes.values() if n.type == kind]:
            if node_id not in linked:
                del builder.nodes[node_id]


def _badges(node: _Node, badges: dict[str, list[tuple[str, bool]]]) -> list[dict[str, Any]]:
    found: dict[str, bool] = {}
    for ref in node.refs:
        for technique, verified in badges.get(ref, []):
            found[technique] = found.get(technique, False) or verified
    return [{"technique": t, "verified": v} for t, v in found.items()]


def build_graph(
    events: list[PreparedEvent],
    *,
    focus_refs: set[str],
    badges: dict[str, list[tuple[str, bool]]],
) -> AttackGraph:
    """Graphe d'attaque d'un cas.

    Args:
        events: tous les événements du cas, dans l'ordre de leurs ``event_ref``.
        focus_refs: événements sélectionnés (envoyés au LLM).
        badges: ``event_ref`` → liste de couples (technique, preuve vérifiée ou non).
    """
    seq_of = {e.event_ref: e.seq for e in events}
    builder = _Builder(seq_of)
    for event in _scope(events, focus_refs):
        _add_event(builder, event)

    spawn = [(s, t) for s, t, kind in builder.edges if kind == "spawn"]
    children: dict[str, list[str]] = {}
    has_parent = set()
    for source, target in spawn:
        children.setdefault(source, []).append(target)
        has_parent.add(target)
    for host_id, host_node in list(builder.nodes.items()):
        if host_node.type != "host":
            continue
        for node in builder.nodes.values():
            if (
                node.type == "process"
                and node.id not in has_parent
                and node.mentions & host_node.mentions
            ):
                builder.edge(host_id, node.id, "hosts")
    _group(builder)

    order = sorted(builder.nodes.values(), key=lambda n: (n.first_seq, n.type, n.id))
    nodes = [
        {
            "id": n.id,
            "type": n.type,
            "label": n.label,
            "badges": _badges(n, badges),
            "event_refs": sorted(n.refs, key=seq_of.__getitem__),
        }
        for n in order
    ]
    by_id = {n["id"]: n for n in nodes}
    edges = [
        {"id": f"{s}->{t}:{k}", "source": s, "target": t, "kind": k}
        for s, t, k in sorted(builder.edges, key=lambda e: (by_id[e[0]]["id"], e[1], e[2]))
    ]

    def first(node_id: str) -> int:
        return builder.nodes[node_id].first_seq

    for kids in children.values():
        kids.sort(key=lambda c: (first(c), c))
    processes = [n.id for n in order if n.type == "process"]
    roots = [p for p in processes if p not in has_parent]

    def subtree(node_id: str, seen: frozenset[str]) -> dict[str, Any]:
        return {
            "id": node_id,
            "label": builder.nodes[node_id].label,
            "event_refs": by_id[node_id]["event_refs"],
            "badges": by_id[node_id]["badges"],
            "children": [
                subtree(child, seen | {child})
                for child in children.get(node_id, [])
                if child not in seen
            ],
        }

    paths: list[list[str]] = []

    def walk(node_id: str, path: list[str]) -> None:
        kids = [c for c in children.get(node_id, []) if c not in path]
        if not kids:
            paths.append(path)
        for child in kids:
            walk(child, [*path, child])

    for root in roots:
        walk(root, [root])

    def score(path: list[str]) -> tuple[int, int, list[str]]:
        badged = sum(1 for p in path if by_id[p]["badges"])
        oldest = min(builder.nodes[p].first_seq for p in path)
        return (-badged, oldest, path)

    main_path = min(paths, key=score) if paths else []
    tree = [subtree(root, frozenset({root})) for root in roots]
    return AttackGraph(nodes=nodes, edges=edges, main_path=main_path, process_tree=tree)
