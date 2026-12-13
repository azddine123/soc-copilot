import * as Tabs from "@radix-ui/react-tabs";
import { useReport } from "../../hooks/useReport";
import { MODE_LABELS } from "../../lib/labels";
import { card } from "../ui/styles";
import { useMemo, useState } from "react";
import type { AttackGraphData } from "../../lib/api-types";
import { citationsOf } from "../../lib/citations";
import { AttackGraph } from "./AttackGraph";
import { Exports, Feedback } from "./Feedback";
import { RagSources } from "./RagSources";
import { RawLogsTab } from "./RawLogsTab";
import { ReportView } from "./ReportView";

const TAB =
  "border-0 border-b-2 border-transparent bg-transparent px-0 py-2.5 text-muted data-[state=active]:border-ink data-[state=active]:font-medium data-[state=active]:text-ink";

/** Rapport d'un mode : message clair s'il est invalide, sinon les onglets. */
export function ReportPanel({ reportId }: { reportId: string }) {
  const query = useReport(reportId);
  const [tab, setTab] = useState("report");
  const [focus, setFocus] = useState<string[] | null>(null);
  const citations = useMemo(() => citationsOf(query.data?.report?.output), [query.data]);

  if (query.isPending) return <p className="text-muted">Chargement du rapport…</p>;
  if (query.isError)
    return (
      <p role="alert" className="rounded-lg bg-error-soft px-3 py-2 text-error">
        {query.error.message}
      </p>
    );

  const detail = query.data;
  if (detail.status !== "ok" || !detail.report) {
    return (
      <div className={`${card} flex flex-col gap-1 p-5`}>
        <p className="m-0 font-medium">
          {detail.status === "invalid"
            ? "La sortie du modèle a été rejetée : son JSON n'est pas conforme au schéma."
            : `L'analyse a échoué : ${detail.error ?? "erreur inconnue"}.`}
        </p>
        <p className="m-0 text-muted">
          {MODE_LABELS[detail.mode]} · relancer l'analyse. Un rapport invalide n'est jamais réparé.
        </p>
      </div>
    );
  }

  return (
    <Tabs.Root value={tab} onValueChange={setTab} className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-3">
        <Tabs.List aria-label="Vues du rapport" className="flex gap-6 border-b border-line">
          <Tabs.Trigger value="report" className={TAB}>
            Rapport
          </Tabs.Trigger>
          <Tabs.Trigger value="graph" className={TAB}>
            Graphe
          </Tabs.Trigger>
          <Tabs.Trigger value="logs" className={TAB}>
            Logs bruts
          </Tabs.Trigger>
          {detail.mode === "rag" && (
            <Tabs.Trigger value="sources" className={TAB}>
              Sources RAG
            </Tabs.Trigger>
          )}
        </Tabs.List>
        <span className="grow" />
        {detail.from_cache && (
          <span className="rounded-full bg-chip px-2.5 py-0.5 text-xs text-muted">
            issu du cache
          </span>
        )}
        <span className="font-mono text-xs text-muted">{detail.model}</span>
      </div>
      <Tabs.Content value="report" className="flex flex-col gap-6">
        <ReportView detail={detail} />
        <Exports reportId={detail.id} />
        <Feedback detail={detail} />
      </Tabs.Content>
      <Tabs.Content value="graph">
        <AttackGraph
          graph={detail.report.graph as AttackGraphData}
          onOpenLogs={(refs) => {
            setFocus(refs);
            setTab("logs");
          }}
        />
      </Tabs.Content>
      <Tabs.Content value="logs">
        <RawLogsTab
          caseId={detail.case_id}
          citations={citations}
          focus={focus}
          onClearFocus={() => setFocus(null)}
        />
      </Tabs.Content>
      {detail.mode === "rag" && (
        <Tabs.Content value="sources">
          <RagSources items={detail.retrievals} />
        </Tabs.Content>
      )}
    </Tabs.Root>
  );
}
