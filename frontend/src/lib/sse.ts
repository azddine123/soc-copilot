/** Lecture d'un flux SSE en POST (cadrage § 5.13), sans aucune relance automatique. */
import { fetchEventSource } from "@microsoft/fetch-event-source";
import { ApiError, apiUrl, errorFromResponse } from "./api";
import type { ErrorEvent, RateLimitEvent, ReportEvent, StageEvent, TokenEvent } from "./api-types";

export interface SseHandlers {
  stage?: (data: StageEvent) => void;
  rate_limit?: (data: RateLimitEvent) => void;
  report?: (data: ReportEvent) => void;
  token?: (data: TokenEvent) => void;
  error?: (data: ErrorEvent) => void;
  done?: (data: { message_id?: string | null } | null) => void;
}

const INTERRUPTED =
  "Flux interrompu avant la fin : recharger le cas pour voir ce que le backend a enregistré.";

/** Arrêt volontaire du flux à la réception de « done ». */
class StreamDone extends Error {}

/**
 * Envoie `body` en POST et relaie chaque événement au gestionnaire du même nom, dans l'ordre.
 * La promesse se résout à `done` (ou à l'abandon par `signal`). Une coupure, une réponse
 * HTTP en erreur ou un flux qui finit sans `done` la rejettent avec une `ApiError`, sans
 * jamais relancer la requête : une analyse coûte du quota.
 */
export async function streamSse(
  path: string,
  body: unknown,
  handlers: SseHandlers,
  signal?: AbortSignal,
): Promise<void> {
  const inner = new AbortController();
  const abort = () => inner.abort();
  signal?.addEventListener("abort", abort);
  let finished = false;
  try {
    await fetchEventSource(apiUrl(path), {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "text/event-stream" },
      body: JSON.stringify(body),
      signal: inner.signal,
      openWhenHidden: true,
      async onopen(response) {
        if (!response.ok) throw await errorFromResponse(response);
      },
      onmessage(message) {
        if (finished) return;
        const name = message.event as keyof SseHandlers;
        const data: unknown = message.data ? JSON.parse(message.data) : null;
        (handlers[name] as ((d: unknown) => void) | undefined)?.(data);
        if (name === "done") {
          finished = true;
          throw new StreamDone();
        }
      },
      onclose() {
        if (!finished && !inner.signal.aborted) throw new ApiError(0, INTERRUPTED);
      },
      onerror(error: unknown) {
        // Relancer l'erreur empêche fetch-event-source de réessayer.
        throw error;
      },
    });
  } catch (error) {
    if (error instanceof StreamDone || inner.signal.aborted) return;
    if (error instanceof ApiError) throw error;
    throw new ApiError(0, INTERRUPTED);
  } finally {
    signal?.removeEventListener("abort", abort);
    inner.abort();
  }
}
