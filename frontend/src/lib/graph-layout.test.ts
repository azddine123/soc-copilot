import { describe, expect, it } from "vitest";
import type { AttackGraphData } from "./api-types";
import { reportLlm } from "../test/case-data";
import { layoutGraph } from "./graph-layout";

const graph = () => reportLlm().report!.graph as AttackGraphData;

describe("placement du graphe", () => {
  it("test_layout_is_deterministic", () => {
    const first = layoutGraph(graph());
    const second = layoutGraph(graph());
    expect(first.nodes.map((n) => n.position)).toEqual(second.nodes.map((n) => n.position));
    const spots = new Set(first.nodes.map((n) => `${n.position.x},${n.position.y}`));
    expect(spots.size).toBe(first.nodes.length);
    expect(first.nodes).toHaveLength(graph().nodes.length);
    expect(first.edges).toHaveLength(graph().edges.length);
  });

  it("test_main_path_is_highlighted", () => {
    const g = graph();
    const { nodes, edges } = layoutGraph(g);
    const [a, b] = g.main_path;
    expect(
      nodes
        .filter((n) => n.data.main)
        .map((n) => n.id)
        .sort(),
    ).toEqual([...g.main_path].sort());
    const main = edges.filter((e) => e.data?.main);
    expect(main.length).toBeGreaterThan(0);
    expect(main.every((e) => [a, b].includes(e.source) && [a, b].includes(e.target))).toBe(true);
  });
});
