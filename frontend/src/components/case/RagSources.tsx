import type { RetrievalItem } from "../../lib/api-types";
import { attackUrl } from "../../lib/attack";
import { card } from "../ui/styles";

/** Extraits récupérés pour le mode B, dans l'ordre du classement. */
export function RagSources({ items }: { items: RetrievalItem[] }) {
  if (items.length === 0) return <p className="m-0 text-muted">Aucun extrait récupéré.</p>;
  return (
    <ol className="m-0 flex list-none flex-col gap-3 p-0">
      {items.map((item) => {
        const url = attackUrl(item.doc_id);
        return (
          <li
            key={item.rank}
            aria-label={`Extrait ${item.rank}`}
            className={`${card} flex flex-col gap-2 p-4`}
          >
            <div className="flex flex-wrap items-center gap-2 text-[13px]">
              <span className="font-mono text-muted">#{item.rank}</span>
              {url ? (
                <a href={url} target="_blank" rel="noreferrer" className="font-mono font-medium">
                  {item.doc_id}
                </a>
              ) : (
                <span className="font-mono font-medium">{item.doc_id}</span>
              )}
              <span className="text-muted">{item.source}</span>
              <span className="font-mono text-muted">score {item.score.toFixed(2)}</span>
              <span className="grow" />
              <span
                className={`rounded-full px-2.5 py-0.5 text-xs ${
                  item.in_context ? "bg-signal-soft text-signal-ink" : "bg-chip text-muted"
                }`}
              >
                {item.in_context ? "dans le prompt" : "hors du prompt"}
              </span>
            </div>
            <p className="m-0 text-[13px] whitespace-pre-line">{item.excerpt}</p>
          </li>
        );
      })}
    </ol>
  );
}
