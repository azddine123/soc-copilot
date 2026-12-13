import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { CASE_ID, dcsyncCase, reportLlm, reportRag } from "../../test/case-data";
import { renderAt } from "../../test/render";
import { server } from "../../test/server";
import { sseResponse } from "../../test/sse";

function serveCase(detail = dcsyncCase()) {
  server.use(
    http.get(`/api/cases/${CASE_ID}`, () => HttpResponse.json(detail)),
    http.get(`/api/reports/${reportLlm().id}`, () => HttpResponse.json(reportLlm())),
    http.get(`/api/reports/${reportRag().id}`, () => HttpResponse.json(reportRag())),
  );
}

describe("questions de suivi, retours et exports", () => {
  it("test_followup_tokens_append_in_order", async () => {
    serveCase();
    let body: unknown = null;
    server.use(
      http.post(`/api/cases/${CASE_ID}/messages`, async ({ request }) => {
        body = await request.json();
        return sseResponse([
          [
            "stage",
            {
              id: "llm",
              label: "Analyse par le LLM…",
              status: "running",
              mode: "rag",
              duration_ms: null,
            },
          ],
          ["token", { text: "Réinitialiser " }],
          ["token", { text: "le compte pgustavo." }],
          ["done", { message_id: "m9" }],
        ]);
      }),
    );
    const user = userEvent.setup();
    renderAt(`/cas/${CASE_ID}`);
    const section = await screen.findByRole("region", { name: "Questions de suivi" });
    await user.type(
      within(section).getByLabelText("Votre question"),
      "Quels comptes réinitialiser ?",
    );
    await user.click(within(section).getByRole("button", { name: "Envoyer" }));
    expect(
      await within(section).findByText("Réinitialiser le compte pgustavo."),
    ).toBeInTheDocument();
    expect(body).toEqual({ question: "Quels comptes réinitialiser ?", mode: "rag" });
  });

  it("test_followup_409_without_report", async () => {
    const detail = { ...dcsyncCase(), reports: [], messages: [] };
    serveCase(detail);
    server.use(
      http.post(`/api/cases/${CASE_ID}/messages`, () =>
        HttpResponse.json(
          { detail: "Aucun rapport valide : lancer d'abord une analyse." },
          { status: 409 },
        ),
      ),
    );
    const user = userEvent.setup();
    renderAt(`/cas/${CASE_ID}`);
    const section = await screen.findByRole("region", { name: "Questions de suivi" });
    await user.type(within(section).getByLabelText("Votre question"), "Et ensuite ?");
    await user.click(within(section).getByRole("button", { name: "Envoyer" }));
    expect(await within(section).findByRole("alert")).toHaveTextContent(
      "lancer d'abord une analyse",
    );
  });

  it("test_followup_error_keeps_no_partial_answer", async () => {
    serveCase();
    server.use(
      http.post(`/api/cases/${CASE_ID}/messages`, () =>
        sseResponse([
          ["token", { text: "Début de répo" }],
          [
            "error",
            {
              message: "Quota Groq du jour épuisé.",
              action: "Réessayer demain.",
              mode: "rag",
              report_id: null,
            },
          ],
          ["done", null],
        ]),
      ),
    );
    const user = userEvent.setup();
    renderAt(`/cas/${CASE_ID}`);
    const section = await screen.findByRole("region", { name: "Questions de suivi" });
    await user.type(within(section).getByLabelText("Votre question"), "Et ensuite ?");
    await user.click(within(section).getByRole("button", { name: "Envoyer" }));
    expect(await within(section).findByRole("alert")).toHaveTextContent(
      "Quota Groq du jour épuisé.",
    );
    expect(within(section).queryByText("Début de répo")).not.toBeInTheDocument();
  });

  it("test_feedback_updates_status", async () => {
    serveCase();
    let sent: unknown = null;
    server.use(
      http.post(`/api/reports/${reportRag().id}/feedback`, async ({ request }) => {
        sent = await request.json();
        return HttpResponse.json(
          { action: "false_positive", comment: "test admin", created_at: "2026-12-06T02:00:00Z" },
          { status: 201 },
        );
      }),
    );
    const user = userEvent.setup();
    renderAt(`/cas/${CASE_ID}`);
    const box = await screen.findByRole("region", { name: "Retour de l'analyste" });
    await user.type(within(box).getByLabelText("Commentaire (facultatif)"), "test admin");
    await user.click(within(box).getByRole("button", { name: "Marquer faux positif" }));
    await waitFor(() => expect(sent).toEqual({ action: "false_positive", comment: "test admin" }));
    expect(await within(box).findByRole("status")).toHaveTextContent("Marqué faux positif");
  });

  it("test_export_triggers_download", async () => {
    serveCase();
    renderAt(`/cas/${CASE_ID}`);
    const json = await screen.findByRole("link", { name: "Exporter en JSON" });
    expect(json).toHaveAttribute("href", `/api/reports/${reportRag().id}/export?format=json`);
    expect(json).toHaveAttribute("download");
    expect(screen.getByRole("link", { name: "Couche ATT&CK Navigator" })).toHaveAttribute(
      "href",
      `/api/reports/${reportRag().id}/export?format=navigator`,
    );
  });

  it("test_followup_markdown_is_rendered_safely", async () => {
    serveCase();
    server.use(
      http.post(`/api/cases/${CASE_ID}/messages`, () =>
        sseResponse([
          ["token", { text: "### Comptes à traiter\n\n| Compte | Raison |\n|---|---|\n" }],
          [
            "token",
            {
              text: "| pgustavo | 4662<br>DCSync |\n| x | <img src=x onerror=alert(1)><script>alert(2)</script> |\n",
            },
          ],
          ["done", { message_id: "m10" }],
        ]),
      ),
    );
    const user = userEvent.setup();
    renderAt(`/cas/${CASE_ID}`);
    const section = await screen.findByRole("region", { name: "Questions de suivi" });
    await user.type(within(section).getByLabelText("Votre question"), "Quels comptes ?");
    await user.click(within(section).getByRole("button", { name: "Envoyer" }));
    expect(
      await within(section).findByRole("heading", { name: "Comptes à traiter" }),
    ).toBeInTheDocument();
    const table = within(section).getAllByRole("table").at(-1)!;
    expect(within(table).getByText("pgustavo")).toBeInTheDocument();
    expect(within(table).getByText(/4662.*DCSync/)).toBeInTheDocument();
    expect(section.querySelector("script, img")).toBeNull();
  });
});
