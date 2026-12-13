import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type {
  AnalyzeMode,
  ErrorEvent,
  ModelChoice,
  RateLimitEvent,
  StageEvent,
} from "../lib/api-types";
import { ApiError } from "../lib/api";
import { streamSse } from "../lib/sse";

export interface RateLimitState extends RateLimitEvent {
  until: number;
}

export interface AnalysisState {
  running: boolean;
  stages: StageEvent[];
  rateLimit: RateLimitState | null;
  errors: ErrorEvent[];
}

const IDLE: AnalysisState = { running: false, stages: [], rateLimit: null, errors: [] };

/** Lance une analyse en flux SSE et garde son avancement (étapes, quota, erreurs). */
export function useAnalysis(caseId: string) {
  const client = useQueryClient();
  const [state, setState] = useState<AnalysisState>(IDLE);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => () => controller.current?.abort(), []);

  const start = useCallback(
    async (mode: AnalyzeMode, model: ModelChoice) => {
      controller.current?.abort();
      const abort = new AbortController();
      controller.current = abort;
      setState({ ...IDLE, running: true });
      const refresh = () => client.invalidateQueries({ queryKey: ["case", caseId] });
      try {
        await streamSse(
          `/api/cases/${caseId}/analyze`,
          { mode, model },
          {
            stage: (stage) =>
              setState((s) => ({
                ...s,
                rateLimit: null,
                stages: [
                  ...s.stages.filter((x) => !(x.id === stage.id && x.mode === stage.mode)),
                  stage,
                ],
              })),
            rate_limit: (data) =>
              setState((s) => ({
                ...s,
                rateLimit: { ...data, until: Date.now() + data.wait_seconds * 1000 },
              })),
            report: () => void refresh(),
            error: (error) => setState((s) => ({ ...s, errors: [...s.errors, error] })),
          },
          abort.signal,
        );
      } catch (error) {
        const message = error instanceof ApiError ? error.message : String(error);
        setState((s) => ({
          ...s,
          errors: [...s.errors, { message, action: "Recharger le cas, puis relancer si besoin." }],
        }));
      } finally {
        if (!abort.signal.aborted) {
          setState((s) => ({ ...s, running: false, rateLimit: null }));
          void refresh();
        }
      }
    },
    [caseId, client],
  );

  return { state, start };
}
