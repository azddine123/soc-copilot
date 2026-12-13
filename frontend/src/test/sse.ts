import { HttpResponse } from "msw";

/** Trames SSE au format du backend. */
export function sseBody(frames: [string, unknown][]): string {
  return frames.map(([name, data]) => `event: ${name}\ndata: ${JSON.stringify(data)}\n\n`).join("");
}

/** Réponse SSE complète (le flux se ferme après la dernière trame). */
export function sseResponse(frames: [string, unknown][]) {
  return new HttpResponse(sseBody(frames), { headers: { "Content-Type": "text/event-stream" } });
}

/** Réponse SSE qui reste ouverte après ces trames (analyse en cours). */
export function sseOpenResponse(frames: [string, unknown][]) {
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(sseBody(frames)));
    },
  });
  return new HttpResponse(stream, { headers: { "Content-Type": "text/event-stream" } });
}
