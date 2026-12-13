import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { SeverityBadge } from "../components/SeverityBadge";
import { btn, card } from "../components/ui/styles";
import { apiDelete, apiGet, type ApiError } from "../lib/api";
import type { CasePage, CaseSummaryItem } from "../lib/api-types";
import { dateTime, number, STATUS_LABELS } from "../lib/labels";

const PAGE_SIZE = 20;

/** Historique des cas, du plus récent au plus ancien (cas importés et de démonstration). */
export default function HistoryPage() {
  const [page, setPage] = useState(0);
  const query = useQuery<CasePage, ApiError>({
    queryKey: ["cases", page],
    queryFn: ({ signal }) =>
      apiGet(`/api/cases?offset=${page * PAGE_SIZE}&limit=${PAGE_SIZE}`, signal),
    placeholderData: keepPreviousData,
  });
  const pages = Math.max(1, Math.ceil((query.data?.total ?? 0) / PAGE_SIZE));

  return (
    <main className="mx-auto flex max-w-[1200px] flex-col gap-6 px-6 py-9 md:px-10">
      <div className="flex flex-wrap items-end gap-4">
        <div className="grow">
          <h1 className="m-0 text-[32px] leading-tight">Investigations</h1>
          <p className="mt-2 mb-0 text-muted">Les cas importés, du plus récent au plus ancien.</p>
        </div>
        <Link to="/nouveau" className={`${btn.signal} no-underline`}>
          Nouvelle investigation
        </Link>
      </div>

      {query.isPending && <p className="text-muted">Chargement des cas…</p>}
      {query.isError && (
        <p role="alert" className="rounded-lg bg-error-soft px-3 py-2 text-error">
          {query.error.message}
        </p>
      )}
      {query.data && query.data.total === 0 && (
        <div className={`${card} p-8 text-center`}>
          <p className="m-0">Aucun cas pour l'instant.</p>
          <p className="mb-0 text-muted">
            <Link to="/nouveau">Importer des journaux</Link> pour lancer une première analyse.
          </p>
        </div>
      )}
      {query.data && query.data.total > 0 && (
        <>
          <div className={`${card} overflow-x-auto`}>
            <table className="w-full border-collapse text-left">
              <thead className="text-xs tracking-[0.08em] text-muted uppercase">
                <tr className="border-b border-line">
                  <th className="px-4 py-3 font-medium">Cas</th>
                  <th className="px-4 py-3 font-medium">Sévérité</th>
                  <th className="px-4 py-3 font-medium">Statut</th>
                  <th className="px-4 py-3 text-right font-medium">Événements</th>
                  <th className="px-4 py-3 text-right font-medium">Détections</th>
                  <th className="px-4 py-3 font-medium">Importé le</th>
                  <th className="px-4 py-3">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {query.data.items.map((item) => (
                  <CaseRow key={item.id} item={item} />
                ))}
              </tbody>
            </table>
          </div>
          <nav aria-label="Pagination" className="flex items-center justify-end gap-3">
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
        </>
      )}
    </main>
  );
}

function CaseRow({ item }: { item: CaseSummaryItem }) {
  const client = useQueryClient();
  const [confirming, setConfirming] = useState(false);
  const remove = useMutation<void, ApiError>({
    mutationFn: () => apiDelete(`/api/cases/${item.id}`),
    onSuccess: () => client.invalidateQueries({ queryKey: ["cases"] }),
  });

  return (
    <tr className="border-b border-line last:border-b-0">
      <td className="px-4 py-3">
        <Link to={`/cas/${item.id}`} className="font-medium text-ink">
          {item.title}
        </Link>
        {remove.isError && (
          <p role="alert" className="mt-1 mb-0 text-[13px] text-error">
            {remove.error.message}
          </p>
        )}
      </td>
      <td className="px-4 py-3">
        <SeverityBadge severity={item.severity} />
      </td>
      <td className="px-4 py-3">{STATUS_LABELS[item.status]}</td>
      <td className="px-4 py-3 text-right font-mono text-[13px]">{number(item.events)}</td>
      <td className="px-4 py-3 text-right font-mono text-[13px]">{number(item.detections)}</td>
      <td className="px-4 py-3 text-muted">{dateTime(item.created_at)}</td>
      <td className="px-4 py-3 text-right whitespace-nowrap">
        {confirming ? (
          <span className="inline-flex gap-2">
            <button
              type="button"
              className="rounded-full bg-error px-3 py-1.5 text-white"
              disabled={remove.isPending}
              onClick={() => {
                setConfirming(false);
                remove.mutate();
              }}
            >
              Confirmer la suppression
            </button>
            <button
              type="button"
              className="rounded-full px-3 py-1.5"
              onClick={() => setConfirming(false)}
            >
              Annuler
            </button>
          </span>
        ) : (
          <button
            type="button"
            aria-label={`Supprimer le cas ${item.title}`}
            className="rounded-full px-3 py-1.5 text-muted hover:bg-chip hover:text-error"
            onClick={() => setConfirming(true)}
          >
            Supprimer
          </button>
        )}
      </td>
    </tr>
  );
}
