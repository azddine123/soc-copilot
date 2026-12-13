import { useEffect, useState } from "react";
import type { AnalysisState, RateLimitState } from "../../hooks/useAnalysis";
import { MODE_LABELS } from "../../lib/labels";
import { seconds } from "../../lib/reports";

/** Frise des étapes d'une analyse, avec durées, file d'attente et attente de quota. */
export function StageTimeline({ state }: { state: AnalysisState }) {
  if (!state.running && state.stages.length === 0 && state.errors.length === 0) return null;
  const modes = [...new Set(state.stages.map((s) => s.mode))];
  return (
    <section aria-label="Étapes de l'analyse" className="flex flex-col gap-2">
      {modes.map((mode) => (
        <div key={mode} className="flex flex-wrap items-center gap-0 text-[13px] text-muted">
          <span className="pr-3 text-xs font-medium tracking-[0.08em] uppercase">
            {MODE_LABELS[mode]}
          </span>
          {state.stages
            .filter((s) => s.mode === mode)
            .map((stage) => (
              <span
                key={stage.id}
                className={`border-l border-line-strong px-3 py-1 ${stage.status === "running" ? "font-medium text-ink" : ""}`}
              >
                {stage.status === "running" ? stage.label : stage.label.replace(/…$/, "")}
                {stage.status === "done" && (
                  <> ✓{stage.duration_ms !== null && ` ${seconds(stage.duration_ms)}`}</>
                )}
              </span>
            ))}
        </div>
      ))}
      {state.rateLimit && <QuotaWait wait={state.rateLimit} />}
      {state.running && modes.length === 0 && (
        <p role="status" className="m-0 text-muted">
          Démarrage de l'analyse…
        </p>
      )}
    </section>
  );
}

function QuotaWait({ wait }: { wait: RateLimitState }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  const left = Math.max(0, Math.ceil((wait.until - now) / 1000));
  return (
    <p
      role="status"
      className="m-0 self-start rounded-md bg-signal-soft px-3 py-1.5 text-signal-ink"
    >
      Quota Groq : reprise dans {left} s
      {wait.remaining_requests_today !== null && (
        <span>
          {" "}
          · {wait.remaining_requests_today.toLocaleString("fr-FR")} requêtes restantes aujourd'hui
        </span>
      )}
    </p>
  );
}
