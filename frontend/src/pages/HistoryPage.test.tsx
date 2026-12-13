import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { caseItem } from "../test/fixtures";
import { renderAt } from "../test/render";
import { server } from "../test/server";

describe("historique des cas", () => {
  it("test_history_lists_cases_newest_first", async () => {
    server.use(
      http.get("/api/cases", () =>
        HttpResponse.json({
          items: [
            caseItem(),
            caseItem({
              id: "c2",
              title: "Pulvérisation de mots de passe",
              severity: null,
              status: "open",
            }),
          ],
          total: 2,
        }),
      ),
    );
    renderAt("/");
    const link = await screen.findByRole("link", { name: "Réplication d'annuaire suspecte" });
    expect(link).toHaveAttribute("href", "/cas/c1");
    const rows = screen.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByText("High")).toBeInTheDocument();
    expect(within(rows[0]).getByText("Analysé")).toBeInTheDocument();
    expect(within(rows[0]).getByText("8 465")).toBeInTheDocument();
    expect(within(rows[1]).getByText("Ouvert")).toBeInTheDocument();
    expect(within(rows[1]).getByText("—")).toBeInTheDocument();
  });

  it("test_empty_history_points_to_new_case", async () => {
    server.use(http.get("/api/cases", () => HttpResponse.json({ items: [], total: 0 })));
    renderAt("/");
    expect(await screen.findByText(/Aucun cas pour l'instant/)).toBeInTheDocument();
  });

  it("test_pagination_requests_next_offset", async () => {
    const offsets: string[] = [];
    server.use(
      http.get("/api/cases", ({ request }) => {
        const offset = new URL(request.url).searchParams.get("offset") ?? "0";
        offsets.push(offset);
        return HttpResponse.json({
          items: [caseItem({ id: `c${offset}`, title: `Cas ${offset}` })],
          total: 25,
        });
      }),
    );
    const user = userEvent.setup();
    renderAt("/");
    await screen.findByText("Cas 0");
    expect(screen.getByText("Page 1 sur 2")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Page suivante" }));
    await screen.findByText("Cas 20");
    expect(offsets).toEqual(["0", "20"]);
    expect(screen.getByRole("button", { name: "Page suivante" })).toBeDisabled();
  });

  it("test_delete_asks_confirmation_then_refreshes", async () => {
    let items = [caseItem()];
    let deleted = 0;
    server.use(
      http.get("/api/cases", () => HttpResponse.json({ items, total: items.length })),
      http.delete("/api/cases/c1", () => {
        deleted += 1;
        items = [];
        return new HttpResponse(null, { status: 204 });
      }),
    );
    const user = userEvent.setup();
    renderAt("/");
    await user.click(
      await screen.findByRole("button", {
        name: "Supprimer le cas Réplication d'annuaire suspecte",
      }),
    );
    expect(deleted).toBe(0);
    await user.click(screen.getByRole("button", { name: "Confirmer la suppression" }));
    await waitFor(() => expect(screen.getByText(/Aucun cas pour l'instant/)).toBeInTheDocument());
    expect(deleted).toBe(1);
  });

  it("test_delete_409_is_shown", async () => {
    server.use(
      http.get("/api/cases", () => HttpResponse.json({ items: [caseItem()], total: 1 })),
      http.delete("/api/cases/c1", () =>
        HttpResponse.json(
          { detail: "Un cas d'évaluation ne se supprime pas depuis l'interface." },
          { status: 409 },
        ),
      ),
    );
    const user = userEvent.setup();
    renderAt("/");
    await user.click(
      await screen.findByRole("button", {
        name: "Supprimer le cas Réplication d'annuaire suspecte",
      }),
    );
    await user.click(screen.getByRole("button", { name: "Confirmer la suppression" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Un cas d'évaluation ne se supprime pas",
    );
  });
});
