import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import pair from "../test/data/calibration-pair.json";
import { renderAt } from "../test/render";
import { server } from "../test/server";

const RUN = "run-1";

describe("calibration du juge", () => {
  it("test_calibration_hides_modes", async () => {
    server.use(http.get("/api/evaluation/calibration/next", () => HttpResponse.json(pair)));
    renderAt(`/evaluation/calibration?run=${RUN}`);
    expect(await screen.findByRole("heading", { name: "Rapport X" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Rapport Y" })).toBeInTheDocument();
    expect(screen.queryByText(/mode A|mode B|LLM seul|RAG/)).not.toBeInTheDocument();
    expect(screen.getByText(/2 paires restantes sur 2/)).toBeInTheDocument();
  });

  it("test_calibration_submits_scores", async () => {
    let body: unknown = null;
    let served = 0;
    server.use(
      http.get("/api/evaluation/calibration/next", () =>
        HttpResponse.json(served++ === 0 ? pair : null),
      ),
      http.post(`/api/evaluation/calibration/${pair.judgment_id}`, async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({ status: "done" });
      }),
    );
    renderAt(`/evaluation/calibration?run=${RUN}`);
    const user = userEvent.setup();
    await screen.findByRole("heading", { name: "Rapport X" });
    const submit = screen.getByRole("button", { name: "Enregistrer ce jugement" });
    expect(submit).toBeDisabled(); // toutes les notes sont obligatoires
    for (const report of ["X", "Y"]) {
      for (const criterion of ["Résumé", "Hypothèses", "Recommandations"]) {
        await user.click(screen.getByRole("radio", { name: `${criterion} ${report} : 4` }));
      }
    }
    await user.click(screen.getByRole("radio", { name: "Égalité" }));
    await user.type(screen.getByLabelText("Justification"), "Équivalents.");
    await user.click(submit);
    await waitFor(() =>
      expect(body).toEqual({
        x: { summary: 4, hypotheses: 4, recommendations: 4 },
        y: { summary: 4, hypotheses: 4, recommendations: 4 },
        preference: "tie",
        justification: "Équivalents.",
      }),
    );
    expect(await screen.findByText(/Calibration terminée/)).toBeInTheDocument();
  });
});
