import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { CASE_ID, dcsyncCase, reportLlm, selectedEvents } from "../../test/case-data";
import { renderAt } from "../../test/render";
import { server } from "../../test/server";

const NODE = "mordordc.theshire.local:0x0:?";

function serve() {
  const detail = dcsyncCase();
  detail.reports = detail.reports.filter((r) => r.mode === "llm" && r.status === "ok");
  server.use(
    http.get(`/api/cases/${CASE_ID}`, () => HttpResponse.json(detail)),
    http.get(`/api/reports/${reportLlm().id}`, () => HttpResponse.json(reportLlm())),
    http.get(`/api/cases/${CASE_ID}/events`, () => HttpResponse.json(selectedEvents())),
  );
}

describe("onglet Graphe", () => {
  it("test_node_click_opens_raw_logs", async () => {
    serve();
    const user = userEvent.setup();
    const { container } = renderAt(`/cas/${CASE_ID}`);
    await user.click(await screen.findByRole("tab", { name: "Graphe" }));
    await waitFor(() => expect(container.querySelector(`[data-id="${NODE}"]`)).not.toBeNull());
    fireEvent.click(container.querySelector(`[data-id="${NODE}"]`)!);
    expect(
      await screen.findByRole("tab", { name: "Logs bruts", selected: true }),
    ).toBeInTheDocument();
    expect(await screen.findByRole("article", { name: "Événement E5211" })).toBeInTheDocument();
    expect(screen.queryByRole("article", { name: "Événement E297" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Tout afficher" }));
    expect(await screen.findByRole("article", { name: "Événement E297" })).toBeInTheDocument();
  });

  it("test_graph_node_list_is_keyboard_accessible", async () => {
    serve();
    const user = userEvent.setup();
    renderAt(`/cas/${CASE_ID}`);
    await user.click(await screen.findByRole("tab", { name: "Graphe" }));
    const list = await screen.findByRole("list", {
      name: "Nœuds du chemin principal et nœuds badgés",
    });
    expect(within(list).getAllByRole("listitem").length).toBeGreaterThanOrEqual(3);
    expect(within(list).getAllByText("T1078").length).toBeGreaterThan(0);
  });
});
