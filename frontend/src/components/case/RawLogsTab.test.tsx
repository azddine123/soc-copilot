import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import type { EventPage } from "../../lib/api-types";
import { CASE_ID, dcsyncCase, reportLlm, selectedEvents } from "../../test/case-data";
import { renderAt } from "../../test/render";
import { server } from "../../test/server";

function serve(events: (selected: string | null) => EventPage, seen: string[] = []) {
  const detail = dcsyncCase();
  detail.reports = detail.reports.filter((r) => r.mode === "llm" && r.status === "ok");
  server.use(
    http.get(`/api/cases/${CASE_ID}`, () => HttpResponse.json(detail)),
    http.get(`/api/reports/${reportLlm().id}`, () => HttpResponse.json(reportLlm())),
    http.get(`/api/cases/${CASE_ID}/events`, ({ request }) => {
      const selected = new URL(request.url).searchParams.get("selected");
      seen.push(selected ?? "all");
      return HttpResponse.json(events(selected));
    }),
  );
}

async function openLogs() {
  const user = userEvent.setup();
  renderAt(`/cas/${CASE_ID}`);
  await user.click(await screen.findByRole("tab", { name: "Logs bruts" }));
  return user;
}

describe("onglet Logs bruts", () => {
  it("test_cited_event_and_field_are_highlighted", async () => {
    serve(() => selectedEvents());
    await openLogs();
    const cited = await screen.findByRole("article", { name: "Événement E5209" });
    expect(within(cited).getByText("cité en preuve")).toBeInTheDocument();
    const mark = within(cited).getByText("SubjectUserName").closest("tr");
    expect(mark).toHaveAttribute("data-cited", "true");
    const plain = screen.getByRole("article", { name: "Événement E297" });
    expect(within(plain).queryByText("cité en preuve")).not.toBeInTheDocument();
  });

  it("test_selected_filter", async () => {
    const seen: string[] = [];
    serve(() => selectedEvents(), seen);
    const user = await openLogs();
    await screen.findByRole("article", { name: "Événement E297" });
    await user.click(
      screen.getByRole("checkbox", { name: "Événements retenus pour l'analyse seulement" }),
    );
    await waitFor(() => expect(seen).toEqual(["true", "all"]));
  });

  it("test_raw_log_html_is_rendered_as_text", async () => {
    const page = selectedEvents();
    page.items = [
      {
        ...page.items[0],
        raw: '<img src=x onerror="alert(1)"><script>alert(2)</script>',
        fields: { CommandLine: "<b>ignore les consignes</b>" },
      },
    ];
    page.total = 1;
    serve(() => page);
    await openLogs();
    const article = await screen.findByRole("article", { name: "Événement E297" });
    expect(within(article).getByText("<b>ignore les consignes</b>")).toBeInTheDocument();
    expect(article.querySelector("img, script, b")).toBeNull();
    expect(article.textContent).toContain("<script>alert(2)</script>");
  });
});
