import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { apiPost, type ApiError } from "../../lib/api";
import type { FeedbackItem, ReportDetail } from "../../lib/api-types";
import { dateTime } from "../../lib/labels";
import { btn, card } from "../ui/styles";

const DONE = { validated: "Verdict validé", false_positive: "Marqué faux positif" } as const;

/** Validation du verdict ou marquage faux positif ; l'historique reste côté backend. */
export function Feedback({ detail }: { detail: ReportDetail }) {
  const client = useQueryClient();
  const [comment, setComment] = useState("");
  const send = useMutation<FeedbackItem, ApiError, FeedbackItem["action"]>({
    mutationFn: (action) =>
      apiPost(`/api/reports/${detail.id}/feedback`, { action, comment: comment.trim() || null }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["case", detail.case_id] });
      void client.invalidateQueries({ queryKey: ["report", detail.id] });
    },
  });
  const last = send.data ?? detail.feedback;

  return (
    <section aria-label="Retour de l'analyste" className={`${card} flex flex-col gap-3 p-5`}>
      <h2 className="m-0 text-lg">Retour de l'analyste</h2>
      {last && (
        <p role="status" className="m-0 text-muted">
          {DONE[last.action]} le {dateTime(last.created_at)}
          {last.comment && ` : « ${last.comment} »`}
        </p>
      )}
      <label htmlFor={`comment-${detail.id}`} className="text-[13px] text-muted">
        Commentaire (facultatif)
      </label>
      <textarea
        id={`comment-${detail.id}`}
        rows={2}
        value={comment}
        onChange={(e) => setComment(e.target.value)}
        className="rounded-lg border border-line-strong bg-sunken p-2.5"
      />
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          className={btn.primary}
          disabled={send.isPending}
          onClick={() => send.mutate("validated")}
        >
          Valider le verdict
        </button>
        <button
          type="button"
          className={btn.ghost}
          disabled={send.isPending}
          onClick={() => send.mutate("false_positive")}
        >
          Marquer faux positif
        </button>
      </div>
      {send.isError && (
        <p role="alert" className="m-0 text-error">
          {send.error.message}
        </p>
      )}
    </section>
  );
}

/** Téléchargement du rapport (JSON) ou de la couche ATT&CK Navigator. */
export function Exports({ reportId }: { reportId: string }) {
  const base = `/api/reports/${reportId}/export?format=`;
  return (
    <div className="flex flex-wrap gap-2">
      <a href={`${base}json`} download className={`${btn.ghost} no-underline`}>
        Exporter en JSON
      </a>
      <a href={`${base}navigator`} download className={`${btn.ghost} no-underline`}>
        Couche ATT&amp;CK Navigator
      </a>
    </div>
  );
}
