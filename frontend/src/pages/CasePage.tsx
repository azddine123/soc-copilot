import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useParams } from "react-router";
import { AnalysisLauncher } from "../components/case/AnalysisLauncher";
import { CompareView } from "../components/case/CompareView";
import { FollowUp } from "../components/case/FollowUp";
import { ReportPanel } from "../components/case/ReportPanel";
import { SigmaAlerts } from "../components/case/SigmaAlerts";
import { StageTimeline } from "../components/case/StageTimeline";
import { SeverityBadge } from "../components/SeverityBadge";
import { useAnalysis } from "../hooks/useAnalysis";
import { apiGet, type ApiError } from "../lib/api";
import type { CaseDetail, Mode } from "../lib/api-types";
import { dateTime, number, STATUS_LABELS } from "../lib/labels";
import { latestByMode } from "../lib/reports";

/** Carte d'incident : en-tête, détections, lancement d'analyse et rapports. */
export default function CasePage() {
  const { id = "" } = useParams();
  const query = useQuery<CaseDetail, ApiError>({
    queryKey: ["case", id],
    queryFn: ({ signal }) => apiGet(`/api/cases/${id}`, signal),
  });

  return (
    <main className="mx-auto flex max-w-[1200px] flex-col gap-6 px-6 py-9 md:px-10">
      {query.isPending && <p className="text-muted">Chargement du cas…</p>}
      {query.isError && (
        <p role="alert" className="rounded-lg bg-error-soft px-3 py-2 text-error">
          {query.error.message}
        </p>
      )}
      {query.data && <CaseContent detail={query.data} />}
    </main>
  );
}

function CaseContent({ detail }: { detail: CaseDetail }) {
  const analysis = useAnalysis(detail.id);
  const latest = latestByMode(detail.reports);
  const available = (["rag", "llm"] as const).filter((m) => latest[m]);
  const [picked, setPicked] = useState<Mode | null>(null);
  const shown = picked && latest[picked] ? picked : available[0];
  const selected = detail.selected_refs.length;

  return (
    <>
      <header className="flex flex-col gap-2">
        <div className="text-[13px] text-muted">
          Importé le {dateTime(detail.created_at)} · {number(detail.events)} événements, {selected}{" "}
          retenu{selected > 1 ? "s" : ""} pour l'analyse · {detail.alert_source}
        </div>
        <h1 className="m-0 max-w-[860px] text-[34px] leading-tight">{detail.title}</h1>
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={detail.severity} />
          <span className="rounded-full bg-chip-strong px-3 py-0.5 text-[13px]">
            {STATUS_LABELS[detail.status]}
          </span>
        </div>
      </header>

      <SigmaAlerts alerts={detail.alerts} />

      <AnalysisLauncher running={analysis.state.running} onStart={analysis.start} />
      <StageTimeline state={analysis.state} />
      {analysis.state.errors.map((error, i) => (
        <div key={i} role="alert" className="rounded-lg bg-error-soft px-4 py-3 text-error">
          <strong>{error.message}</strong> {error.action}
        </div>
      ))}

      {latest.llm && latest.rag && <CompareView reports={{ llm: latest.llm, rag: latest.rag }} />}
      {available.length > 1 && (
        <fieldset className="m-0 flex flex-wrap gap-2 border-0 p-0">
          <legend className="sr-only">Rapport affiché</legend>
          {available.map((mode) => (
            <label
              key={mode}
              className={`flex cursor-pointer items-center gap-2 rounded-full border px-4 py-1.5 ${
                shown === mode
                  ? "border-ink bg-surface font-medium"
                  : "border-line-strong text-muted"
              }`}
            >
              <input
                type="radio"
                name="shown-report"
                className="sr-only"
                aria-label={`Rapport du mode ${mode === "llm" ? "A" : "B"}`}
                checked={shown === mode}
                onChange={() => setPicked(mode)}
              />
              {mode === "llm" ? "Mode A · LLM seul" : "Mode B · LLM + RAG"}
            </label>
          ))}
        </fieldset>
      )}
      {shown && latest[shown] && <ReportPanel key={latest[shown].id} reportId={latest[shown].id} />}
      {available.length === 0 && !analysis.state.running && (
        <p className="m-0 text-muted">Aucune analyse pour ce cas : choisir un mode et lancer.</p>
      )}
      <FollowUp
        key={shown ?? "none"}
        caseId={detail.id}
        messages={detail.messages}
        defaultMode={shown ?? "rag"}
      />
    </>
  );
}
