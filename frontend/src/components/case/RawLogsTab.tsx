import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { apiGet, type ApiError } from "../../lib/api";
import type { EventItem, EventPage } from "../../lib/api-types";
import type { Citations } from "../../lib/citations";
import { btn, card } from "../ui/styles";

const PAGE_SIZE = 50;

const show = (value: unknown) => (typeof value === "string" ? value : JSON.stringify(value));

/**
 * Logs bruts du cas. Les événements cités en preuve sont marqués et leurs champs cités
 * surlignés. Tout est affiché comme du texte : un log piégé reste inoffensif.
 */
export function RawLogsTab({
  caseId,
  citations,
  focus,
  onClearFocus,
}: {
  caseId: string;
  citations: Citations;
  focus?: string[] | null;
  onClearFocus?: () => void;
}) {
  const [selectedOnly, setSelectedOnly] = useState(true);
  const [page, setPage] = useState(0);
  const query = useQuery<EventPage, ApiError>({
    queryKey: ["events", caseId, selectedOnly, page],
    queryFn: ({ signal }) =>
      apiGet(
        `/api/cases/${caseId}/events?${selectedOnly ? "selected=true&" : ""}offset=${page * PAGE_SIZE}&limit=${PAGE_SIZE}`,
        signal,
      ),
    placeholderData: keepPreviousData,
  });
  const pages = Math.max(1, Math.ceil((query.data?.total ?? 0) / PAGE_SIZE));
  const items = (query.data?.items ?? []).filter((e) => !focus || focus.includes(e.event_ref));

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-4">
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={selectedOnly}
            className="accent-signal"
            onChange={(e) => {
              setSelectedOnly(e.target.checked);
              setPage(0);
            }}
          />
          Événements retenus pour l'analyse seulement
        </label>
        {query.data && (
          <span className="text-muted">{query.data.total.toLocaleString("fr-FR")} événements</span>
        )}
        {focus && (
          <span className="flex items-center gap-2 rounded-full bg-signal-soft px-3 py-1 text-signal-ink">
            Filtré sur {focus.join(", ")}
            <button type="button" className="font-medium underline" onClick={onClearFocus}>
              Tout afficher
            </button>
          </span>
        )}
      </div>
      {query.isError && (
        <p role="alert" className="m-0 rounded-lg bg-error-soft px-3 py-2 text-error">
          {query.error.message}
        </p>
      )}
      {items.map((event) => (
        <EventCard key={event.event_ref} event={event} cited={citations.get(event.event_ref)} />
      ))}
      {focus && query.data && items.length === 0 && (
        <p className="m-0 text-muted">
          Ces événements ne sont pas sur cette page : décocher le filtre ou changer de page.
        </p>
      )}
      {pages > 1 && (
        <nav aria-label="Pagination des événements" className="flex items-center justify-end gap-3">
          <button
            type="button"
            className={btn.ghost}
            disabled={page === 0}
            onClick={() => setPage((p) => p - 1)}
          >
            Page précédente
          </button>
          <span className="text-muted">
            Page {page + 1} sur {pages}
          </span>
          <button
            type="button"
            className={btn.ghost}
            disabled={page + 1 >= pages}
            onClick={() => setPage((p) => p + 1)}
          >
            Page suivante
          </button>
        </nav>
      )}
    </div>
  );
}

function EventCard({ event, cited }: { event: EventItem; cited?: Set<string> }) {
  const fields = Object.entries(event.fields);
  return (
    <article
      aria-label={`Événement ${event.event_ref}`}
      className={`${card} flex flex-col gap-3 p-4 ${cited ? "border-signal" : ""}`}
    >
      <div className="flex flex-wrap items-center gap-2 text-[13px]">
        <span className="font-mono font-semibold">{event.event_ref}</span>
        {cited && (
          <span className="rounded bg-signal px-2 py-0.5 font-medium text-white">
            cité en preuve
          </span>
        )}
        <span className="font-mono text-muted">
          {event.channel} / {event.event_code}
        </span>
        {event.timestamp && <span className="font-mono text-muted">{event.timestamp}</span>}
        {event.host_name && <span className="text-muted">{event.host_name}</span>}
        {event.user_name && <span className="text-muted">{event.user_name}</span>}
        {event.selected && <span className="rounded bg-chip px-2 py-0.5">retenu</span>}
        {event.duplicates > 0 && (
          <span className="rounded bg-chip px-2 py-0.5">+{event.duplicates} doublons</span>
        )}
      </div>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left font-mono text-[12.5px]">
          <tbody>
            {fields.map(([key, value]) => {
              const hit = cited?.has(key) ?? false;
              return (
                <tr
                  key={key}
                  data-cited={hit ? "true" : undefined}
                  className={`border-b border-line last:border-b-0 ${hit ? "bg-signal-soft" : ""}`}
                >
                  <th
                    className={`w-56 py-1 pr-4 align-top font-normal ${hit ? "font-semibold text-signal-ink" : "text-muted"}`}
                  >
                    {key}
                  </th>
                  <td className={`py-1 break-all ${hit ? "text-signal-ink" : ""}`}>
                    {show(value)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <details>
        <summary className="cursor-pointer text-[13px] text-muted">Log brut</summary>
        <pre className="mt-2 mb-0 overflow-x-auto rounded-lg bg-sunken p-3 font-mono text-[12px] whitespace-pre-wrap break-all">
          {event.raw}
        </pre>
      </details>
    </article>
  );
}
