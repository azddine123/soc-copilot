import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  PolarAngleAxis,
  PolarGrid,
  PolarRadiusAxis,
  Radar,
  RadarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { card, eyebrow } from "../components/ui/styles";
import { apiGet, type ApiError } from "../lib/api";
import type { EvalRun, EvalSummary, Mode } from "../lib/api-types";
import { metricValue, MODE_LABELS, percent, pValue } from "../lib/labels";

/** Métriques à l'échelle 0 à 1 montrées dans les graphiques (la table les a toutes). */
const KEY_METRICS = [
  "f1_technique",
  "f1_tactic",
  "main_detected",
  "ref_valid_rate",
  "valid_json",
  "evidence_verified",
  "verdict_correct",
];
const COLORS: Record<Mode, string> = { llm: "var(--color-muted)", rag: "var(--color-signal)" };
const EXPECTED_LABELS: Record<string, string> = {
  TP: "attaque (TP attendu)",
  benign: "bénin (FP ou BTP attendu)",
};
const PREDICTED = ["TP", "FP", "BTP", "Undetermined", "invalide"];
const TEST_LABELS: Record<string, string> = {
  main_detected: "Technique principale (McNemar)",
  verdict_correct: "Verdict (McNemar)",
  f1_technique: "F1 technique (Wilcoxon)",
  f1_tactic: "F1 tactique (Wilcoxon)",
  evidence_verified: "Preuves vérifiées (Wilcoxon)",
};
const CRITERIA = {
  summary: "Pertinence du résumé",
  hypotheses: "Cohérence des hypothèses",
  recommendations: "Utilité des recommandations",
} as const;

/** Résultats d'une campagne d'évaluation : métriques, tests, matrice, juge (cadrage § 6.7). */
export default function EvaluationPage() {
  const runs = useQuery<EvalRun[], ApiError>({
    queryKey: ["evaluation", "runs"],
    queryFn: ({ signal }) => apiGet("/api/evaluation/runs", signal),
  });
  const [chosen, setChosen] = useState<string | null>(null);
  const runId = chosen ?? runs.data?.find((r) => r.official)?.id ?? runs.data?.[0]?.id ?? null;
  const summary = useQuery<EvalSummary, ApiError>({
    queryKey: ["evaluation", "summary", runId],
    queryFn: ({ signal }) => apiGet(`/api/evaluation/runs/${runId}`, signal),
    enabled: runId !== null,
  });

  return (
    <main className="mx-auto flex max-w-[1200px] flex-col gap-6 px-6 py-9 md:px-10">
      <div className="flex flex-wrap items-end gap-4">
        <div className="grow">
          <h1 className="m-0 text-[32px] leading-tight">Évaluation</h1>
          <p className="mt-2 mb-0 text-muted">
            Mode A (LLM seul) contre mode B (LLM + RAG), sur les mêmes cas.
          </p>
        </div>
        {runs.data && runs.data.length > 0 && (
          <label className="flex items-center gap-2 text-sm">
            Campagne
            <select
              className="rounded-lg border border-line-strong bg-surface px-3 py-2"
              value={runId ?? ""}
              onChange={(e) => setChosen(e.target.value)}
            >
              {runs.data.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name} ({r.official ? "officielle" : "développement"})
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      {runs.isPending && <p className="text-muted">Chargement des campagnes…</p>}
      {(runs.isError || summary.isError) && (
        <p role="alert" className="rounded-lg bg-error-soft px-3 py-2 text-error">
          {(runs.error ?? summary.error)?.message}
        </p>
      )}
      {runs.data && runs.data.length === 0 && (
        <div className={`${card} p-8 text-center`}>
          <p className="m-0">Aucune campagne pour l'instant.</p>
          <p className="mb-0 text-muted">
            Lancer <code>scripts/run_evaluation.py</code> pour en créer une.
          </p>
        </div>
      )}
      {summary.isPending && runId && <p className="text-muted">Calcul des métriques…</p>}
      {summary.data && runId && <Results summary={summary.data} runId={runId} />}
    </main>
  );
}

function Results({ summary, runId }: { summary: EvalSummary; runId: string }) {
  const labels = Object.fromEntries(summary.metrics.map((m) => [m.key, m.label]));
  const chart = KEY_METRICS.map((key) => ({
    metric: labels[key] ?? key,
    llm: summary.by_mode.llm[key]?.mean ?? 0,
    rag: summary.by_mode.rag[key]?.mean ?? 0,
  }));
  const recall = [1, 2, 3, 4, 5].map((k) => ({
    k: `k = ${k}`,
    rag: summary.by_mode.rag[`recall@${k}`]?.mean ?? 0,
  }));
  const counts = (mode: Mode) =>
    Object.entries(summary.counts[mode] ?? {})
      .map(
        ([status, n]) =>
          `${n} ${status === "done" ? "faits" : status === "failed" ? "en échec" : "en attente"}`,
      )
      .join(", ");

  return (
    <>
      {!summary.run.official && (
        <p className="m-0 rounded-lg bg-warn-soft px-4 py-3 text-warn" role="note">
          Campagne de développement : elle ne compte pas dans l'évaluation (D33). Ses chiffres
          servent à vérifier la chaîne, pas à conclure.
        </p>
      )}
      <p className="m-0 text-sm text-muted">
        Mode A : {counts("llm") || "aucun élément"} · Mode B : {counts("rag") || "aucun élément"}.
        Moyennes sur la 1ʳᵉ répétition, IC à 95 % par bootstrap.
      </p>

      <section className="grid gap-6 lg:grid-cols-2">
        <figure className={`${card} m-0 p-5`}>
          <figcaption className={eyebrow}>Métriques clés (0 à 1)</figcaption>
          <div role="img" aria-label="Graphique en barres des métriques clés, mode A et mode B">
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={chart} layout="vertical" margin={{ left: 40 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--color-line)" />
                <XAxis type="number" domain={[0, 1]} />
                <YAxis type="category" dataKey="metric" width={150} tick={{ fontSize: 12 }} />
                <Tooltip />
                <Legend />
                <Bar dataKey="llm" name={MODE_LABELS.llm} fill={COLORS.llm} />
                <Bar dataKey="rag" name={MODE_LABELS.rag} fill={COLORS.rag} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </figure>
        <figure className={`${card} m-0 p-5`}>
          <figcaption className={eyebrow}>Profil des deux modes</figcaption>
          <div role="img" aria-label="Radar des métriques clés, mode A et mode B">
            <ResponsiveContainer width="100%" height={300}>
              <RadarChart data={chart} outerRadius="70%">
                <PolarGrid stroke="var(--color-line)" />
                <PolarAngleAxis dataKey="metric" tick={{ fontSize: 11 }} />
                <PolarRadiusAxis domain={[0, 1]} tick={false} />
                <Radar
                  dataKey="llm"
                  name={MODE_LABELS.llm}
                  stroke={COLORS.llm}
                  fill={COLORS.llm}
                  fillOpacity={0.2}
                />
                <Radar
                  dataKey="rag"
                  name={MODE_LABELS.rag}
                  stroke={COLORS.rag}
                  fill={COLORS.rag}
                  fillOpacity={0.25}
                />
                <Legend />
              </RadarChart>
            </ResponsiveContainer>
          </div>
        </figure>
      </section>

      <MetricsTable summary={summary} />

      <section className="grid gap-6 lg:grid-cols-2">
        <figure className={`${card} m-0 p-5`}>
          <figcaption className={eyebrow}>Recherche documentaire : Recall@k (mode B)</figcaption>
          <div role="img" aria-label="Recall@k du mode B pour k de 1 à 5">
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={recall}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--color-line)" />
                <XAxis dataKey="k" />
                <YAxis domain={[0, 1]} />
                <Tooltip />
                <Bar dataKey="rag" name="Recall" fill={COLORS.rag} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </figure>
        <div className={`${card} p-5`}>
          <h2 className={`${eyebrow} m-0`}>Tests appariés (A contre B)</h2>
          <ul className="mb-0 pl-5">
            {Object.entries(summary.tests).map(([key, test]) => (
              <li key={key}>
                {TEST_LABELS[key] ?? key} : {pValue(test.p_value)}
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="grid gap-6 lg:grid-cols-2">
        {(["llm", "rag"] as const).map((mode) => (
          <Confusion key={mode} mode={mode} grid={summary.confusion[mode] ?? {}} />
        ))}
      </section>

      <JudgePanel summary={summary} runId={runId} />
      <Gallery summary={summary} />

      <p className="m-0 flex flex-wrap gap-4">
        <a href={`/api/evaluation/runs/${runId}/export?format=csv`} download>
          Télécharger le tableau (CSV)
        </a>
        <a href={`/api/evaluation/runs/${runId}/export?format=md`} download>
          Télécharger le tableau (Markdown)
        </a>
      </p>
    </>
  );
}

function Cell({ stat, metric }: { stat: EvalSummary["by_mode"]["llm"][string]; metric: string }) {
  if (!stat || stat.n === 0) return <td className="px-4 py-2 text-right text-muted">—</td>;
  return (
    <td className="px-4 py-2 text-right">
      <span className="font-mono">{metricValue(stat.mean, metric)}</span>
      {stat.n > 1 && (
        <span className="block text-xs text-muted">
          [{metricValue(stat.ci_low, metric)} ; {metricValue(stat.ci_high, metric)}] · n = {stat.n}
        </span>
      )}
    </td>
  );
}

function MetricsTable({ summary }: { summary: EvalSummary }) {
  return (
    <div className={`${card} overflow-x-auto`}>
      <table className="w-full border-collapse text-left" aria-label="Métriques par mode">
        <thead className="text-xs tracking-[0.08em] text-muted uppercase">
          <tr className="border-b border-line">
            <th className="px-4 py-3 font-medium">Métrique</th>
            <th className="px-4 py-3 text-right font-medium">{MODE_LABELS.llm}</th>
            <th className="px-4 py-3 text-right font-medium text-signal-ink">{MODE_LABELS.rag}</th>
          </tr>
        </thead>
        <tbody>
          {summary.metrics
            .filter((m) => summary.by_mode.llm[m.key]?.n || summary.by_mode.rag[m.key]?.n)
            .map((m) => (
              <tr key={m.key} className="border-b border-line last:border-0">
                <th scope="row" className="px-4 py-2 font-normal">
                  {m.label}
                  {!m.higher_is_better && <span className="text-muted"> (plus bas = mieux)</span>}
                </th>
                <Cell stat={summary.by_mode.llm[m.key]} metric={m.key} />
                <Cell stat={summary.by_mode.rag[m.key]} metric={m.key} />
              </tr>
            ))}
        </tbody>
      </table>
    </div>
  );
}

function Confusion({ mode, grid }: { mode: Mode; grid: Record<string, Record<string, number>> }) {
  const name = `Matrice de confusion, mode ${mode === "llm" ? "A" : "B"}`;
  return (
    <div className={`${card} overflow-x-auto p-5`}>
      <table className="w-full border-collapse text-left text-sm" aria-label={name}>
        <caption className={`${eyebrow} mb-2 text-left`}>
          {name} (verdict prédit en colonnes)
        </caption>
        <thead>
          <tr className="border-b border-line">
            <th className="py-2 pr-3 font-medium">Attendu</th>
            {PREDICTED.map((p) => (
              <th key={p} className="px-2 py-2 text-right font-medium">
                {p}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {Object.entries(grid).map(([expected, row]) => (
            <tr key={expected} className="border-b border-line last:border-0">
              <th scope="row" className="py-2 pr-3 font-normal">
                {EXPECTED_LABELS[expected] ?? expected}
              </th>
              {PREDICTED.map((p) => (
                <td key={p} className="px-2 py-2 text-right font-mono">
                  {row[p] ?? 0}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function JudgePanel({ summary, runId }: { summary: EvalSummary; runId: string }) {
  const judge = summary.judge;
  return (
    <section aria-label="Juge par paires" className={`${card} flex flex-col gap-3 p-5`}>
      <h2 className="m-0 text-xl">Juge par paires</h2>
      {judge.pairs === 0 ? (
        <p className="m-0 text-muted">Aucune paire jugée pour cette campagne.</p>
      ) : (
        <>
          <p className="m-0">
            {judge.pairs} paire{judge.pairs > 1 ? "s" : ""} jugée{judge.pairs > 1 ? "s" : ""} à
            l'aveugle, dont {judge.ties} égalité{judge.ties > 1 ? "s" : ""}. Taux de victoire du
            mode B (hors égalités) :{" "}
            <strong className="text-signal-ink">{percent(judge.sign_test.win_rate)}</strong> (
            {pValue(judge.sign_test.p_value)}, test du signe).
          </p>
          <table className="border-collapse text-left text-sm" aria-label="Notes moyennes du juge">
            <thead>
              <tr className="border-b border-line">
                <th className="py-2 pr-4 font-medium">Critère (1 à 5)</th>
                <th className="px-3 py-2 text-right font-medium">Mode A</th>
                <th className="px-3 py-2 text-right font-medium">Mode B</th>
                <th className="px-3 py-2 text-right font-medium">Wilcoxon</th>
              </tr>
            </thead>
            <tbody>
              {(Object.keys(CRITERIA) as (keyof typeof CRITERIA)[]).map((c) => (
                <tr key={c} className="border-b border-line last:border-0">
                  <th scope="row" className="py-2 pr-4 font-normal">
                    {CRITERIA[c]}
                  </th>
                  <td className="px-3 py-2 text-right font-mono">
                    {judge.criteria[c].llm_mean?.toLocaleString("fr-FR") ?? "—"}
                  </td>
                  <td className="px-3 py-2 text-right font-mono">
                    {judge.criteria[c].rag_mean?.toLocaleString("fr-FR") ?? "—"}
                  </td>
                  <td className="px-3 py-2 text-right">{pValue(judge.criteria[c].p_value)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="m-0 text-sm text-muted">
            Biais de position : {judge.position_consistency.consistent} préférence(s) cohérente(s)
            sur {judge.position_consistency.pairs} paire(s) rejugée(s) en ordre inversé. Calibration
            humaine : {judge.calibration.pairs} paire(s), kappa pondéré{" "}
            {judge.calibration.weighted_kappa?.toLocaleString("fr-FR", {
              maximumFractionDigits: 2,
            }) ?? "—"}
            , accord sur la préférence {percent(judge.calibration.preference_agreement)}.
          </p>
        </>
      )}
      <Link to={`/evaluation/calibration?run=${runId}`}>
        Calibration : juger des paires à l'aveugle
      </Link>
    </section>
  );
}

function Gallery({ summary }: { summary: EvalSummary }) {
  const list = (title: string, entries: EvalSummary["gallery"]["corrections"]) => (
    <div>
      <h3 className={`${eyebrow} m-0 mb-2`}>{title}</h3>
      {entries.length === 0 ? (
        <p className="m-0 text-muted">Aucun cas.</p>
      ) : (
        <ul className="m-0 pl-5">
          {entries.map((g) => (
            <li key={`${g.source_ref}-${g.reason}`}>
              <code>{g.source_ref}</code> ({g.reason === "mapping" ? "mapping ATT&CK" : "verdict"} :
              A {metricValue(g.llm)}, B {metricValue(g.rag)})
            </li>
          ))}
        </ul>
      )}
    </div>
  );
  return (
    <section aria-label="Galerie" className={`${card} grid gap-4 p-5 md:grid-cols-2`}>
      {list("Le RAG corrige le LLM seul", summary.gallery.corrections)}
      {list("Le RAG induit en erreur", summary.gallery.regressions)}
    </section>
  );
}
