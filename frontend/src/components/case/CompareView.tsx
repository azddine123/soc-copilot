import { useReport } from "../../hooks/useReport";
import type { Mode, ReportItem } from "../../lib/api-types";
import { MODE_LABELS, VERDICT_LABELS } from "../../lib/labels";
import { evidenceScore } from "../../lib/reports";
import { chip, eyebrow } from "../ui/styles";

/** Comparaison A/B (maquette Argos) : verdict, preuves vérifiées et techniques côte à côte. */
export function CompareView({ reports }: { reports: Record<Mode, ReportItem> }) {
  return (
    <section
      aria-label="Comparaison des deux modes"
      className="grid overflow-hidden rounded-card border border-line bg-surface md:grid-cols-2"
    >
      <Column mode="llm" item={reports.llm} />
      <Column mode="rag" item={reports.rag} />
    </section>
  );
}

function Column({ mode, item }: { mode: Mode; item: ReportItem }) {
  const query = useReport(item.id);
  const signal = mode === "rag";
  const detail = query.data;
  const output = detail?.report?.output;
  const score = evidenceScore(detail?.verification ?? detail?.report?.verification ?? null);

  return (
    <article
      aria-label={MODE_LABELS[mode]}
      className={`flex flex-col gap-3.5 p-6 ${signal ? "" : "border-b border-line md:border-r md:border-b-0"}`}
    >
      <div className="flex items-center gap-2">
        <span className={`${eyebrow} ${signal ? "font-semibold text-signal" : ""}`}>
          {MODE_LABELS[mode]}
        </span>
        <span className="grow" />
        {item.from_cache && (
          <span className="rounded-full bg-chip px-2.5 py-0.5 text-xs text-muted">
            issu du cache
          </span>
        )}
      </div>
      {query.isPending && <p className="m-0 text-muted">Chargement…</p>}
      {query.isError && <p className="m-0 text-error">{query.error.message}</p>}
      {detail && !output && (
        <p className="m-0 text-error">
          {detail.status === "invalid"
            ? "Sortie du modèle rejetée (JSON non conforme)."
            : `Échec : ${detail.error ?? "erreur inconnue"}.`}
        </p>
      )}
      {output && (
        <>
          <div className="font-display text-[24px] font-semibold">
            {VERDICT_LABELS[output.triage.verdict]}, {output.triage.severity}
          </div>
          <div className="flex items-baseline gap-2.5">
            <span
              className={`font-display text-[38px] leading-none font-semibold ${signal ? "text-signal" : "text-muted"}`}
            >
              {score.ok} / {score.total}
            </span>
            <span className="text-muted">preuves vérifiées</span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {output.ttp_mapping.map((t) => (
              <span
                key={t.technique_id}
                className={`${chip} ${signal ? "bg-signal-soft text-signal-ink" : "bg-chip text-ink"}`}
              >
                {t.technique_id}
              </span>
            ))}
          </div>
        </>
      )}
    </article>
  );
}
