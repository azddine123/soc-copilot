import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";
import { server } from "../test/server";
import { ApiError } from "./api";
import { streamSse } from "./sse";
import { sseBody } from "../test/sse";

function sseResponse(body: string) {
  return new HttpResponse(body, { headers: { "Content-Type": "text/event-stream" } });
}

const URL_ = "/api/cases/c1/analyze";

describe("lecteur de flux SSE", () => {
  it("test_events_are_dispatched_in_order", async () => {
    server.use(
      http.post(URL_, () =>
        sseResponse(
          sseBody([
            ["stage", { id: "llm", status: "running" }],
            ["rate_limit", { model: "m", wait_seconds: 24, remaining_requests_today: 10 }],
            ["report", { mode: "llm" }],
            ["done", null],
          ]),
        ),
      ),
    );
    const seen: string[] = [];
    await streamSse(
      URL_,
      { mode: "llm" },
      {
        stage: () => seen.push("stage"),
        rate_limit: (d) => seen.push(`rate_limit:${d.wait_seconds}`),
        report: () => seen.push("report"),
        done: () => seen.push("done"),
      },
    );
    expect(seen).toEqual(["stage", "rate_limit:24", "report", "done"]);
  });

  it("test_done_ends_the_stream", async () => {
    server.use(
      http.post(URL_, () =>
        sseResponse(
          sseBody([
            ["done", { message_id: "m1" }],
            ["token", { text: "après" }],
          ]),
        ),
      ),
    );
    const token = vi.fn();
    const done = vi.fn();
    await streamSse(URL_, {}, { token, done });
    expect(done).toHaveBeenCalledWith({ message_id: "m1" });
    expect(token).not.toHaveBeenCalled();
  });

  it("test_stream_error_is_not_retried", async () => {
    let calls = 0;
    server.use(
      http.post(URL_, () => {
        calls += 1;
        // Flux coupé avant « done » : jamais de nouvel appel (une analyse coûte du quota).
        return sseResponse(sseBody([["stage", { id: "llm", status: "running" }]]));
      }),
    );
    const error = await streamSse(URL_, {}, {}).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).message).toMatch(/Flux interrompu/);
    expect(calls).toBe(1);
  });

  it("test_http_409_before_stream_becomes_api_error", async () => {
    let calls = 0;
    server.use(
      http.post(URL_, () => {
        calls += 1;
        return HttpResponse.json(
          { detail: "Sélection modifiée depuis l'import." },
          { status: 409 },
        );
      }),
    );
    const error = (await streamSse(URL_, {}, {}).catch((e: unknown) => e)) as ApiError;
    expect(error).toBeInstanceOf(ApiError);
    expect(error.status).toBe(409);
    expect(error.message).toBe("Sélection modifiée depuis l'import.");
    expect(calls).toBe(1);
  });

  it("test_abort_stops_without_error", async () => {
    server.use(
      http.post(URL_, () => {
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode(sseBody([["stage", { id: "llm" }]])));
          },
        });
        return new HttpResponse(stream, { headers: { "Content-Type": "text/event-stream" } });
      }),
    );
    const controller = new AbortController();
    const stage = vi.fn(() => controller.abort());
    await expect(streamSse(URL_, {}, { stage }, controller.signal)).resolves.toBeUndefined();
    expect(stage).toHaveBeenCalledTimes(1);
  });
});
