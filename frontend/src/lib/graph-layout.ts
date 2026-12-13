/** Placement du graphe d'attaque (dagre, de gauche à droite) au format React Flow. */
import { Graph, layout } from "@dagrejs/dagre";
import type { Edge, Node } from "@xyflow/react";
import type { AttackGraphData, GraphNode } from "./api-types";

export const NODE_HEIGHT = 64;

export interface ArgosNodeData extends Record<string, unknown> {
  node: GraphNode;
  main: boolean;
}

export type ArgosNode = Node<ArgosNodeData, "argos">;

const nodeWidth = (node: GraphNode) => Math.min(260, Math.max(150, 60 + node.label.length * 7));

/** Positions stables : même graphe en entrée, même dessin en sortie. */
export function layoutGraph(graph: AttackGraphData): {
  nodes: ArgosNode[];
  edges: Edge<{ main: boolean }>[];
} {
  const main = new Set(graph.main_path);
  const g = new Graph();
  g.setGraph({ rankdir: "LR", nodesep: 24, ranksep: 70, marginx: 16, marginy: 16 });
  g.setDefaultEdgeLabel(() => ({}));
  for (const node of graph.nodes) {
    g.setNode(node.id, { width: nodeWidth(node), height: NODE_HEIGHT });
  }
  for (const edge of graph.edges) g.setEdge(edge.source, edge.target);
  layout(g);

  const nodes: ArgosNode[] = graph.nodes.map((node) => {
    const placed = g.node(node.id);
    const width = nodeWidth(node);
    return {
      id: node.id,
      type: "argos",
      position: { x: placed.x - width / 2, y: placed.y - NODE_HEIGHT / 2 },
      data: { node, main: main.has(node.id) },
      style: { width },
    };
  });
  const edges = graph.edges.map((edge) => {
    const onMain = main.has(edge.source) && main.has(edge.target);
    return {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      label: edge.kind,
      data: { main: onMain },
      animated: false,
      style: onMain
        ? { stroke: "var(--color-signal)", strokeWidth: 2.5 }
        : { stroke: "var(--color-line-strong)", strokeWidth: 1.2 },
      labelStyle: { fontSize: 10, fill: "var(--color-muted)" },
    };
  });
  return { nodes, edges };
}
