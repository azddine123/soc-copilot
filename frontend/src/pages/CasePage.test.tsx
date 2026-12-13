import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import type { CaseDetail, ReportDetail } from "../lib/api-types";
import { CASE_ID, dcsyncCase, reportLlm, reportRag } from "../test/case-data";
import { renderAt } from "../test/render";
import { server } from "../test/server";
import { sseOpenResponse, sseResponse } from "../test/sse";

const CASE_URL = `/api/cases/${CASE_ID}`;

function serveCase(detail: CaseDetail, reports: ReportDetail[] = []) {
  server.use(
    http.get(CASE_URL, () => HttpResponse.json(detail)),
    ...reports.map((r) => http.get(`/api/reports/${r.id}`, () => HttpResponse.json(r))),
  );
}

function withoutReports(): CaseDetail {
  return { ...dcsyncCase(), reports: [], messages: [], status: "open" };
}

describe("carte d'incident", () => {
  it("test_case_header_shows_title_and_sigma_alerts", async () => {
    serveCase(dcsyncCase(), [reportLlm(), reportRag()]);
    renderAt(`/cas/${CASE_ID}`);
    expect(
      await screen.findByRole("heading", { level: 1, name: "Essai 5a : DCSync" }),
    ).toBeInTheDocument();
    const alerts = screen.getByRole("region", { name: "Alertes Sigma du cas" });
    expect(within(alerts).getByText("Mimikatz DC Sync")).toBeInTheDocument();
    expect(within(alerts).getAllByRole("listitem")).toHaveLength(3);
  });

  it("test_launch_streams_stages_then_shows_report", async () => {
    let analyzed = false;
    let body: unknown = null;
    server.use(
      http.get(CASE_URL, () =>
        HttpResponse.json(
          analyzed ? { ...dcsyncCase(), reports: dcsyncCase().reports.slice(3) } : withoutReports(),
        ),
      ),
      http.get(`/api/reports/${reportRag().id}`, () => HttpResponse.json(reportRag())),
      http.post(`${CASE_URL}/analyze`, async ({ request }) => {
        body = await request.json();
        analyzed = true;
        return sseResponse([
          [
            "stage",
            {
              id: "retrieval",
              label: "Recherche dans la base…",
              status: "running",
              mode: "rag",
              duration_ms: null,
            },
          ],
          [
            "stage",
            {
              id: "retrieval",
              label: "Recherche dans la base…",
              status: "done",
              mode: "rag",
              duration_ms: 1200,
            },
          ],
          [
            "report",
            {
              mode: "rag",
              report_id: reportRag().id,
              status: "ok",
              from_cache: false,
              report: reportRag().report,
            },
          ],
          ["done", null],
        ]);
      }),
    );
    const user = userEvent.setup();
    renderAt(`/cas/${CASE_ID}`);
    await user.click(await screen.findByRole("radio", { name: /Mode B/ }));
    await user.selectOptions(screen.getByLabelText("Modèle"), "dev");
    await user.click(screen.getByRole("button", { name: "Lancer l'analyse" }));
    expect(await screen.findByText(/1,2 s/)).toBeInTheDocument();
    expect(await screen.findByText(/Le 21 septembre 2020/)).toBeInTheDocument();
    expect(body).toEqual({ mode: "rag", model: "dev" });
  });

  it("test_rate_limit_countdown_is_visible", async () => {
    serveCase(withoutReports());
    server.use(
      http.post(`${CASE_URL}/analyze`, () =>
        sseOpenResponse([
          [
            "stage",
            {
              id: "llm",
              label: "Analyse par le LLM…",
              status: "running",
              mode: "llm",
              duration_ms: null,
            },
          ],
          [
            "rate_limit",
            { model: "openai/gpt-oss-120b", wait_seconds: 24, remaining_requests_today: 980 },
          ],
        ]),
      ),
    );
    const user = userEvent.setup();
    renderAt(`/cas/${CASE_ID}`);
    await user.click(await screen.findByRole("button", { name: "Lancer l'analyse" }));
    expect(await screen.findByText(/Quota Groq : reprise dans 2[34] s/)).toBeInTheDocument();
    expect(screen.getByText(/980 requêtes restantes aujourd'hui/)).toBeInTheDocument();
  });

  it("test_queue_stage_is_explained", async () => {
    serveCase(withoutReports());
    server.use(
      http.post(`${CASE_URL}/analyze`, () =>
        sseOpenResponse([
          [
            "stage",
            {
              id: "queue",
              label: "En attente de la fin de l'analyse en cours…",
              status: "running",
              mode: "llm",
              duration_ms: null,
            },
          ],
        ]),
      ),
    );
    const user = userEvent.setup();
    renderAt(`/cas/${CASE_ID}`);
    await user.click(await screen.findByRole("button", { name: "Lancer l'analyse" }));
    expect(
      await screen.findByText("En attente de la fin de l'analyse en cours…"),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Lancer l'analyse" })).toBeDisabled();
  });

  it("test_stream_error_shows_message_and_action", async () => {
    serveCase(withoutReports());
    server.use(
      http.post(`${CASE_URL}/analyze`, () =>
        sseResponse([
          [
            "error",
            {
              message: "Quota Groq du jour épuisé.",
              action: "Réessayer demain, ou rejouer un cas déjà en cache.",
              mode: "llm",
              report_id: null,
            },
          ],
          ["done", null],
        ]),
      ),
    );
    const user = userEvent.setup();
    renderAt(`/cas/${CASE_ID}`);
    await user.click(await screen.findByRole("button", { name: "Lancer l'analyse" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Quota Groq du jour épuisé.");
    expect(alert).toHaveTextContent("Réessayer demain");
  });

  it("test_invalid_report_shows_message_not_empty_tabs", async () => {
    const detail = dcsyncCase();
    detail.reports = [{ ...detail.reports[2], status: "invalid" }];
    const invalid = {
      ...reportLlm(),
      status: "invalid" as const,
      report: null,
      verification: null,
    };
    serveCase(detail, [invalid]);
    renderAt(`/cas/${CASE_ID}`);
    expect(await screen.findByText(/sortie du modèle a été rejetée/)).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "Rapport" })).not.toBeInTheDocument();
  });

  it("test_evidence_marks_verified_and_unverified", async () => {
    const detail = dcsyncCase();
    detail.reports = detail.reports.filter((r) => r.mode === "llm" && r.status === "ok");
    serveCase(detail, [reportLlm()]);
    renderAt(`/cas/${CASE_ID}`);
    expect(await screen.findByText("2 / 3")).toBeInTheDocument();
    expect(screen.getAllByText("non vérifiée").length).toBeGreaterThan(0);
    expect(screen.getAllByText("vérifiée").length).toBeGreaterThan(0);
  });

  it("test_from_cache_badge", async () => {
    const detail = dcsyncCase();
    detail.reports = [{ ...detail.reports[3], from_cache: true }];
    serveCase(detail, [{ ...reportRag(), from_cache: true }]);
    renderAt(`/cas/${CASE_ID}`);
    expect(await screen.findByText("issu du cache")).toBeInTheDocument();
  });

  it("test_latest_ok_report_of_each_mode_is_shown", async () => {
    serveCase(dcsyncCase(), [reportLlm(), reportRag()]);
    const user = userEvent.setup();
    renderAt(`/cas/${CASE_ID}`);
    // Les rapports en erreur de l'essai bloqué par le DNS ne masquent pas les rapports valides.
    expect(await screen.findByText(/Le 21 septembre 2020/)).toBeInTheDocument();
    await user.click(screen.getByRole("radio", { name: "Rapport du mode A" }));
    await waitFor(() =>
      expect(within(screen.getByRole("tabpanel")).getByText("2 / 3")).toBeInTheDocument(),
    );
  });
});

describe("types de l'API", () => {
  it("test_api_types_match_real_payload", () => {
    const report = reportRag();
    expect(Object.keys(report).sort()).toEqual([
      "case_id",
      "created_at",
      "error",
      "feedback",
      "from_cache",
      "id",
      "metrics",
      "mode",
      "model",
      "prompt_version",
      "report",
      "retrievals",
      "status",
      "verification",
    ]);
    expect(Object.keys(report.report!).sort()).toEqual([
      "alert_source",
      "case_id",
      "clipped",
      "graph",
      "kill_chain",
      "metrics",
      "mode",
      "model",
      "output",
      "process_tree",
      "prompt_version",
      "verification",
    ]);
    expect(Object.keys(report.report!.output).sort()).toEqual([
      "attack_hypotheses",
      "executive_summary",
      "ioas",
      "iocs",
      "observables",
      "references",
      "response_actions",
      "scope",
      "timeline",
      "triage",
      "ttp_mapping",
    ]);
    expect(Object.keys(dcsyncCase()).sort()).toEqual([
      "alert_source",
      "alerts",
      "case_summary",
      "created_at",
      "detections",
      "events",
      "files",
      "id",
      "messages",
      "origin",
      "reports",
      "selected_refs",
      "severity",
      "status",
      "title",
      "updated_at",
    ]);
  });
});
