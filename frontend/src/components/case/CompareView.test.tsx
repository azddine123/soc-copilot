import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { CASE_ID, dcsyncCase, reportLlm, reportRag } from "../../test/case-data";
import { renderAt } from "../../test/render";
import { server } from "../../test/server";

const serve = (...handlers: Parameters<typeof server.use>) => server.use(...handlers);

describe("comparaison et sources RAG", () => {
  it("test_compare_shows_both_columns", async () => {
    serve(
      http.get(`/api/cases/${CASE_ID}`, () => HttpResponse.json(dcsyncCase())),
      http.get(`/api/reports/${reportLlm().id}`, () => HttpResponse.json(reportLlm())),
      http.get(`/api/reports/${reportRag().id}`, () => HttpResponse.json(reportRag())),
    );
    renderAt(`/cas/${CASE_ID}`);
    const compare = await screen.findByRole("region", { name: "Comparaison des deux modes" });
    const a = within(compare).getByRole("article", { name: "Mode A · LLM seul" });
    const b = within(compare).getByRole("article", { name: "Mode B · LLM + RAG" });
    expect(await within(a).findByText("2 / 3")).toBeInTheDocument();
    expect(within(a).getByText("T1059")).toBeInTheDocument();
    expect(await within(b).findByText("9 / 9")).toBeInTheDocument();
    expect(within(b).getByText("T1021.006")).toBeInTheDocument();
  });

  it("test_compare_b_error_keeps_a_visible", async () => {
    const detail = dcsyncCase();
    // Dernier rapport B en erreur (quota Gemini), plus récent que le bon : il est le seul B.
    detail.reports = [detail.reports[2], { ...detail.reports[1] }];
    const failed = {
      ...reportRag(),
      id: detail.reports[1].id,
      status: "error" as const,
      report: null,
      verification: null,
      error: "Quota Gemini du jour épuisé",
    };
    serve(
      http.get(`/api/cases/${CASE_ID}`, () => HttpResponse.json(detail)),
      http.get(`/api/reports/${reportLlm().id}`, () => HttpResponse.json(reportLlm())),
      http.get(`/api/reports/${failed.id}`, () => HttpResponse.json(failed)),
    );
    renderAt(`/cas/${CASE_ID}`);
    const compare = await screen.findByRole("region", { name: "Comparaison des deux modes" });
    const a = within(compare).getByRole("article", { name: "Mode A · LLM seul" });
    const b = within(compare).getByRole("article", { name: "Mode B · LLM + RAG" });
    expect(await within(a).findByText("2 / 3")).toBeInTheDocument();
    expect(await within(b).findByText(/Quota Gemini du jour épuisé/)).toBeInTheDocument();
  });

  it("test_rag_sources_mark_in_context", async () => {
    const detail = dcsyncCase();
    detail.reports = detail.reports.filter((r) => r.mode === "rag" && r.status === "ok");
    const rag = reportRag();
    rag.retrievals[4].in_context = false;
    serve(
      http.get(`/api/cases/${CASE_ID}`, () => HttpResponse.json(detail)),
      http.get(`/api/reports/${rag.id}`, () => HttpResponse.json(rag)),
    );
    const user = userEvent.setup();
    renderAt(`/cas/${CASE_ID}`);
    await user.click(await screen.findByRole("tab", { name: "Sources RAG" }));
    const items = await screen.findAllByRole("listitem", { name: /^Extrait \d/ });
    expect(items).toHaveLength(5);
    expect(within(items[0]).getByRole("link", { name: "T1033" })).toHaveAttribute(
      "href",
      "https://attack.mitre.org/techniques/T1033/",
    );
    expect(within(items[3]).getByRole("link", { name: "T1021.006" })).toHaveAttribute(
      "href",
      "https://attack.mitre.org/techniques/T1021/006/",
    );
    expect(within(items[0]).getByText("dans le prompt")).toBeInTheDocument();
    expect(within(items[4]).getByText("hors du prompt")).toBeInTheDocument();
  });

  it("test_llm_report_has_no_rag_tab", async () => {
    const detail = dcsyncCase();
    detail.reports = detail.reports.filter((r) => r.mode === "llm" && r.status === "ok");
    serve(
      http.get(`/api/cases/${CASE_ID}`, () => HttpResponse.json(detail)),
      http.get(`/api/reports/${reportLlm().id}`, () => HttpResponse.json(reportLlm())),
    );
    renderAt(`/cas/${CASE_ID}`);
    await screen.findByRole("tab", { name: "Rapport" });
    expect(screen.queryByRole("tab", { name: "Sources RAG" })).not.toBeInTheDocument();
    expect(
      screen.queryByRole("region", { name: "Comparaison des deux modes" }),
    ).not.toBeInTheDocument();
  });
});
