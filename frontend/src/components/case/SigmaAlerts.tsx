import type { AlertItem } from "../../lib/api-types";
import { card } from "../ui/styles";

const LEVEL_STYLE: Record<string, string> = {
  critical: "bg-signal-ink text-white",
  high: "bg-signal-soft text-signal-ink",
};

/** Détections Sigma du cas : titres visibles de l'analyste (jamais envoyés au LLM). */
export function SigmaAlerts({ alerts }: { alerts: AlertItem[] }) {
  return (
    <section aria-label="Alertes Sigma du cas" className={`${card} flex flex-col gap-3 p-5`}>
      <h2 className="m-0 text-lg">Alertes Sigma du cas</h2>
      {alerts.length === 0 ? (
        <p className="m-0 text-muted">Aucune règle Sigma déclenchée.</p>
      ) : (
        <ul className="m-0 flex list-none flex-col gap-2 p-0">
          {alerts.map((alert, i) => (
            <li key={`${alert.rule_title}-${i}`} className="flex flex-wrap items-center gap-2">
              <span
                className={`rounded px-2 py-0.5 text-xs font-medium ${LEVEL_STYLE[alert.rule_level] ?? "bg-chip text-ink"}`}
              >
                {alert.rule_level}
              </span>
              <span className="font-medium">{alert.rule_title}</span>
              <span className="text-muted">
                · {alert.event_refs.length} événement{alert.event_refs.length > 1 ? "s" : ""}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
