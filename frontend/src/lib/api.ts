/** Appels à l'API du backend : erreurs typées en français, chemins relatifs à l'origine. */

export type { CheckResult, CheckStatus, HealthResponse } from "./health-types";
import type { HealthResponse } from "./health-types";

/** Erreur renvoyée par l'API (ou backend injoignable : `status` vaut 0). */
export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/** Adresse absolue d'un chemin d'API (fetch hors navigateur exige une URL complète). */
export function apiUrl(path: string): string {
  return new URL(path, window.location.origin).toString();
}

/** Message d'erreur lisible à partir d'une réponse non 2xx. */
export async function errorFromResponse(response: Response): Promise<ApiError> {
  const detail = await response
    .json()
    .then((body: { detail?: unknown }) => body.detail)
    .catch(() => null);
  const message =
    typeof detail === "string" && detail
      ? detail
      : `Requête refusée par le backend (${response.status}) : vérifier la saisie.`;
  return new ApiError(response.status, message);
}

async function send(path: string, init: RequestInit): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(apiUrl(path), init);
  } catch (error) {
    if (init.signal?.aborted) throw error;
    throw new ApiError(0, "Backend injoignable : démarrer le socle avec make up.");
  }
  if (!response.ok) throw await errorFromResponse(response);
  return response;
}

export async function apiGet<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await send(path, { signal });
  return (await response.json()) as T;
}

export async function apiPost<T>(path: string, body: unknown): Promise<T> {
  const init: RequestInit =
    body instanceof FormData
      ? { method: "POST", body }
      : {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        };
  const response = await send(path, init);
  return (await response.json()) as T;
}

export async function apiDelete(path: string): Promise<void> {
  await send(path, { method: "DELETE" });
}

/** Lit l'état du socle (page « État du socle »). */
export function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return apiGet<HealthResponse>("/api/health", signal);
}
