import type { EvidenceStatus, ReportDetail } from "../../lib/api-types";
import { VERDICT_LABELS } from "../../lib/labels";
import { evidenceCheck, evidenceScore, isVerified } from "../../lib/reports";
import { Emphasis } from "../Emphasis";
import { SeverityBadge } from "../SeverityBadge";
import { card, chip, eyebrow } from "../ui/styles";

const STATUS_MARK: Record<EvidenceStatus, { text: string; style: string }> = {
  verified: { text: "vérifiée", style: "bg-ok-soft text-ok" },
  verified_normalized: { text: "vérifiée", style: "bg-ok-soft text-ok" },
  partial: { text: "partielle", style: "bg-warn-soft text-warn" },
  unverified: { text: "non vérifiée", style: "bg-error-soft text-error" },
};

const ACTIONS: [keyof NonNullable<ReportDetail["report"]>["output"]["response_actions"], string][] =
  [
    ["containment", "Confinement"],
    ["eradication", "Éradication"],
    ["recovery", "Remise en service"],
    ["detection_engineering", "Ingénierie de détection"],
  ];

const H2 = "m-0 text-xl";

/** Onglet Rapport : triage, résumé, techniques et preuves vérifiées, IoC, timeline, actions. */
export function ReportView({ detail }: { detail: ReportDetail }) {
  const report = detail.report;
  if (!report) return null;
  const { output } = report;
  const verification = detail.verification ?? report.verification;
  const score = evidenceScore(verification);
  const iocs = Object.entries(output.iocs).filter(([, values]) => values.length > 0);

  return (
    <div className="flex flex-col gap-7">
      <section aria-label="Triage" className="flex flex-wrap items-end gap-8">
        <div>
          <div className={eyebrow}>Verdict</div>
          <div className="font-display text-[26px] font-semibold">
            {VERDICT_LABELS[output.triage.verdict]}
          </div>
        </div>
        <div>
          <div className={eyebrow}>Sévérité</div>
          <SeverityBadge severity={output.triage.severity} />
        </div>
        <div>
          <div className={eyebrow}>Priorité</div>
          <div className="font-mono">{output.triage.priority}</div>
        </div>
        <div>
          <div className={eyebrow}>Confiance</div>
          <div className="font-mono">{Math.round(output.triage.confidence_score * 100)} %</div>
        </div>
        <div>
          <div className={eyebrow}>Preuves vérifiées</div>
          <div className="flex items-baseline gap-2">
            <span className="font-display text-[34px] leading-none font-semibold">
              {score.ok} / {score.total}
            </span>
          </div>
        </div>
      </section>
      {output.triage.escalation.required && (
        <p className="m-0 rounded-lg bg-signal-soft px-4 py-3 text-signal-ink">
          <strong>Escalade recommandée.</strong> {output.triage.escalation.reason}
        </p>
      )}

      <section className="flex flex-col gap-2">
        <h2 className={H2}>Résumé</h2>
        <p className="m-0 max-w-[760px] whitespace-pre-line">
          <Emphasis text={output.executive_summary} />
        </p>
      </section>

      <section className="flex flex-col gap-3">
        <h2 className={H2}>Techniques ATT&amp;CK et preuves</h2>
        {output.ttp_mapping.length === 0 && (
          <p className="m-0 text-muted">Aucune technique citée.</p>
        )}
        {output.ttp_mapping.map((ttp) => (
          <article key={ttp.technique_id} className={`${card} flex flex-col gap-3 p-4`}>
            <div className="flex flex-wrap items-baseline gap-2">
              <span className={`${chip} bg-signal-soft text-signal-ink`}>{ttp.technique_id}</span>
              <span className="font-medium">{ttp.technique}</span>
              <span className="text-muted">· {ttp.tactic}</span>
            </div>
            <ul className="m-0 flex list-none flex-col gap-2 p-0">
              {ttp.evidence.map((ev, i) => {
                const check = evidenceCheck(verification, ttp.technique_id, ev.event_ref, ev.field);
                const mark = check ? STATUS_MARK[check.status] : STATUS_MARK.unverified;
                return (
                  <li
                    key={`${ev.event_ref}-${ev.field}-${i}`}
                    className="flex flex-col gap-1 border-t border-line pt-2"
                  >
                    <div className="flex flex-wrap items-center gap-2 text-[13px]">
                      <span className={`rounded px-2 py-0.5 font-medium ${mark.style}`}>
                        {mark.text}
                      </span>
                      <span className="font-mono">{ev.event_ref}</span>
                      <span className="font-mono text-muted">{ev.field}</span>
                      {check && !isVerified(check.status) && isVerified(check.status_case) && (
                        <span className="text-muted">(trouvée ailleurs dans le cas)</span>
                      )}
                    </div>
                    <code className="font-mono text-[13px] break-all">{ev.value}</code>
                    <span className="text-muted">{ev.explanation}</span>
                  </li>
                );
              })}
            </ul>
          </article>
        ))}
      </section>

      {output.attack_hypotheses.length > 0 && (
        <section className="flex flex-col gap-2">
          <h2 className={H2}>Hypothèses</h2>
          <ul className="m-0 flex flex-col gap-1 pl-5">
            {output.attack_hypotheses.map((h, i) => (
              <li key={i}>
                {h.hypothesis} <span className="text-muted">— vraisemblance {h.likelihood}</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {iocs.length > 0 && (
        <section className="flex flex-col gap-2">
          <h2 className={H2}>Indicateurs de compromission</h2>
          <dl className="m-0 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1">
            {iocs.map(([kind, values]) => (
              <div key={kind} className="contents">
                <dt className="font-mono text-[13px] text-muted">{kind}</dt>
                <dd className="m-0 font-mono text-[13px] break-all">{values.join(", ")}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}

      {output.timeline.length > 0 && (
        <section className="flex flex-col gap-2">
          <h2 className={H2}>Chronologie</h2>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[13px]">
              <thead className="text-muted">
                <tr className="border-b border-line">
                  <th className="py-1.5 pr-4 font-medium">Horodatage</th>
                  <th className="py-1.5 pr-4 font-medium">Événement</th>
                  <th className="py-1.5 pr-4 font-medium">Réf.</th>
                  <th className="py-1.5 font-medium">Action</th>
                </tr>
              </thead>
              <tbody>
                {output.timeline.map((t, i) => (
                  <tr key={i} className="border-b border-line last:border-b-0">
                    <td className="py-1.5 pr-4 font-mono whitespace-nowrap">{t.timestamp}</td>
                    <td className="py-1.5 pr-4 font-mono">{t.event_code}</td>
                    <td className="py-1.5 pr-4 font-mono">{t.event_ref}</td>
                    <td className="py-1.5">{t.action}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <section className="flex flex-col gap-2">
        <h2 className={H2}>Actions recommandées</h2>
        <div className="grid gap-4 md:grid-cols-2">
          {ACTIONS.map(([key, label]) =>
            output.response_actions[key].length > 0 ? (
              <div key={key}>
                <h3 className="m-0 mb-1 text-base">{label}</h3>
                <ul className="m-0 flex flex-col gap-1 pl-5">
                  {output.response_actions[key].map((a, i) => (
                    <li key={i}>{a}</li>
                  ))}
                </ul>
              </div>
            ) : null,
          )}
        </div>
      </section>

      {output.references.length > 0 && (
        <section className="flex flex-col gap-2">
          <h2 className={H2}>Références citées</h2>
          <ul className="m-0 flex flex-col gap-1 pl-5">
            {output.references.map((r, i) => (
              <li key={i}>
                <span className="font-mono text-[13px]">{r.id}</span> {r.title}{" "}
                <span className="text-muted">({r.type})</span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
