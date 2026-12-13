import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { server } from "../test/server";
import { renderAt } from "../test/render";

describe("coquille de l'application", () => {
  it("test_layout_shows_brand_and_nav", async () => {
    server.use(http.get("/api/cases", () => HttpResponse.json({ items: [], total: 0 })));
    renderAt("/");
    expect(await screen.findByText("Argos")).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Navigation principale" });
    expect(nav).toHaveTextContent("Investigations");
    expect(nav).toHaveTextContent("État du socle");
    expect(
      within(screen.getByRole("banner")).getByRole("link", { name: "Nouvelle investigation" }),
    ).toHaveAttribute("href", "/nouveau");
  });

  it("test_unknown_route_shows_not_found", async () => {
    renderAt("/nimporte-quoi");
    expect(await screen.findByRole("heading", { name: "Page introuvable" })).toBeInTheDocument();
  });
});
