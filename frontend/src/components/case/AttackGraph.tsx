import { Background, Controls, Handle, Position, ReactFlow, type NodeProps } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMemo } from "react";
import type { AttackGraphData, GraphNode } from "../../lib/api-types";
import { layoutGraph, type ArgosNode } from "../../lib/graph-layout";

const TYPE_LABELS: Record<string, string> = {
  process: "Processus",
  host: "Hôte",
  account: "Compte",
  file: "Fichier",
  ip: "IP",
  domain: "Domaine",
  group: "Groupe",
};

function Badges({ node }: { node: GraphNode }) {
  return (
    <>
      {node.badges.map((b) => (
        <span
          key={b.technique}
          title={b.verified ? "preuve vérifiée" : "preuve non vérifiée"}
          className={`rounded px-1.5 font-mono text-[11px] ${b.verified ? "bg-signal-soft text-signal-ink" : "bg-chip text-muted"}`}
        >
          {b.technique}
          {b.verified ? "" : " ?"}
        </span>
      ))}
    </>
  );
}

function ArgosGraphNode({ data }: NodeProps<ArgosNode>) {
  const { node, main } = data;
  return (
    <div
      className={`flex h-16 w-full cursor-pointer flex-col justify-center gap-0.5 rounded-lg border bg-surface px-3 ${
        main ? "border-2 border-signal" : "border-line-strong"
      }`}
    >
      <Handle type="target" position={Position.Left} className="!bg-line-strong" />
      <div className="flex items-center gap-1.5 text-[10px] tracking-[0.06em] text-muted uppercase">
        {TYPE_LABELS[node.type] ?? node.type}
        <Badges node={node} />
      </div>
      <div className="truncate font-mono text-[12px] text-ink" title={node.label}>
        {node.label}
      </div>
      <Handle type="source" position={Position.Right} className="!bg-line-strong" />
    </div>
  );
}

const NODE_TYPES = { argos: ArgosGraphNode };

/**
 * Graphe d'attaque construit par le backend à partir des événements (jamais du texte du LLM).
 * Le chemin principal est en orange ; un clic sur un nœud ouvre ses événements.
 */
export function AttackGraph({
  graph,
  onOpenLogs,
}: {
  graph: AttackGraphData;
  onOpenLogs: (refs: string[]) => void;
}) {
  const { nodes, edges } = useMemo(() => layoutGraph(graph), [graph]);
  const highlighted = graph.nodes.filter(
    (n) => graph.main_path.includes(n.id) || n.badges.length > 0,
  );

  if (graph.nodes.length === 0) {
    return <p className="m-0 text-muted">Pas de graphe pour ce rapport.</p>;
  }

  return (
    <div className="flex flex-col gap-4">
      <p className="m-0 text-muted">
        {graph.nodes.length} nœuds, {graph.edges.length} liens. Le chemin principal est en orange ;
        cliquer un nœud pour voir ses événements.
      </p>
      <div className="h-[560px] overflow-hidden rounded-card border border-line bg-sunken">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={NODE_TYPES}
          fitView
          minZoom={0.1}
          nodesDraggable={false}
          nodesConnectable={false}
          onNodeClick={(_, node) => onOpenLogs((node as ArgosNode).data.node.event_refs)}
          proOptions={{ hideAttribution: true }}
        >
          <Background gap={24} color="var(--color-line)" />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <section className="flex flex-col gap-2">
        <h3 className="m-0 text-base">Chemin principal et nœuds badgés</h3>
        <ul
          aria-label="Nœuds du chemin principal et nœuds badgés"
          className="m-0 flex list-none flex-col gap-1.5 p-0"
        >
          {highlighted.map((node) => (
            <li key={node.id} className="flex flex-wrap items-center gap-2">
              <span className="text-[12px] text-muted">{TYPE_LABELS[node.type] ?? node.type}</span>
              <span className="font-mono text-[13px]">{node.label}</span>
              <Badges node={node} />
              {node.event_refs.length > 0 && (
                <button
                  type="button"
                  className="rounded-full px-2 text-link underline"
                  onClick={() => onOpenLogs(node.event_refs)}
                >
                  Voir les {node.event_refs.length} événements
                </button>
              )}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
