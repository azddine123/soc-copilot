import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import pair from "../test/data/calibration-pair.json";
import runs from "../test/data/eval-runs.json";
import summary from "../test/data/eval-summary.json";
import { renderAt } from "../test/render";
import { server } from "../test/server";

const RUN = runs[0].id;

function serve() {
  server.use(
    http.get("/api/evaluation/runs", () => HttpResponse.json(runs)),
    http.get(`/api/evaluation/runs/${RUN}`, () => HttpResponse.json(summary)),
    http.get("/api/evaluation/calibration/next", () => HttpResponse.json(pair)),
  );
}

describe("page Évaluation", () => {
  it("test_evaluation_page_shows_metrics_by_mode", async () => {
    serve();
    renderAt("/evaluation");
    const table = await screen.findByRole("table", { name: "Métriques par mode" });
    const row = within(table).getByRole("row", { name: /JSON valide/ });
    expect(within(row).getByText("0,667")).toBeInTheDocument(); // mode A : 2 sur 3
    expect(within(row).getByText("1,000")).toBeInTheDocument(); // mode B
    expect(screen.getByRole("link", { name: "Télécharger le tableau (CSV)" })).toHaveAttribute(
      "href",
      `/api/evaluation/runs/${RUN}/export?format=csv`,
    );
  });

  it("test_dev_banner", async () => {
    serve();
    renderAt("/evaluation");
    expect(await screen.findByText(/ne compte pas dans l'évaluation/)).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Campagne" })).toHaveValue(RUN);
  });

  it("test_confusion_matrix_table_is_accessible", async () => {
    serve();
    renderAt("/evaluation");
    const table = await screen.findByRole("table", { name: "Matrice de confusion, mode B" });
    const benign = within(table).getByRole("row", { name: /bénin/ });
    expect(
      within(benign)
        .getAllByRole("cell")
        .map((c) => c.textContent),
    ).toContain("1");
  });

  it("test_judge_panel_shows_win_rate", async () => {
    serve();
    renderAt("/evaluation");
    const region = await screen.findByRole("region", { name: "Juge par paires" });
    expect(within(region).getByText(/1 paire jugée/)).toBeInTheDocument();
    expect(within(region).getByText("0 %")).toBeInTheDocument(); // B ne gagne pas cette paire
    expect(within(region).getByRole("link", { name: /Calibration/ })).toHaveAttribute(
      "href",
      `/evaluation/calibration?run=${RUN}`,
    );
  });

  it("test_no_run_message", async () => {
    server.use(http.get("/api/evaluation/runs", () => HttpResponse.json([])));
    renderAt("/evaluation");
    expect(await screen.findByText(/Aucune campagne/)).toBeInTheDocument();
  });
});
