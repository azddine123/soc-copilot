import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { server } from "../test/server";
import { ApiError, apiGet } from "./api";

describe("client de l'API", () => {
  it("test_api_error_carries_status_and_french_message", async () => {
    server.use(
      http.get("/api/cases/x", () =>
        HttpResponse.json({ detail: "Cas introuvable : recharger l'historique." }, { status: 409 }),
      ),
    );
    const error = await apiGet("/api/cases/x").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(409);
    expect((error as ApiError).message).toBe("Cas introuvable : recharger l'historique.");
  });

  it("test_api_validation_error_list_gets_a_generic_message", async () => {
    server.use(
      http.get("/api/cases/y", () =>
        HttpResponse.json({ detail: [{ loc: ["query"], msg: "bad" }] }, { status: 422 }),
      ),
    );
    const error = (await apiGet("/api/cases/y").catch((e: unknown) => e)) as ApiError;
    expect(error.status).toBe(422);
    expect(error.message).toBe("Requête refusée par le backend (422) : vérifier la saisie.");
  });

  it("test_backend_unreachable_is_an_api_error", async () => {
    server.use(http.get("/api/cases/z", () => HttpResponse.error()));
    const error = (await apiGet("/api/cases/z").catch((e: unknown) => e)) as ApiError;
    expect(error).toBeInstanceOf(ApiError);
    expect(error.status).toBe(0);
  });
});
