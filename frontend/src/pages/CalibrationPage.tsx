import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { btn, card, eyebrow } from "../components/ui/styles";
import { apiGet, apiPost, type ApiError } from "../lib/api";
import type { CalibrationPair, CalibrationVerdict, JudgeScores } from "../lib/api-types";

const CRITERIA: { key: keyof JudgeScores; label: string }[] = [
  { key: "summary", label: "Résumé" },
  { key: "hypotheses", label: "Hypothèses" },
  { key: "recommendations", label: "Recommandations" },
];
const PREFERENCES: { value: CalibrationVerdict["preference"]; label: string }[] = [
  { value: "X", label: "Rapport X" },
  { value: "Y", label: "Rapport Y" },
  { value: "tie", label: "Égalité" },
];
type Partial3 = Partial<JudgeScores>;

/** Calibration humaine du juge (cadrage § 6.4) : deux rapports anonymes, la même grille. */
export default function CalibrationPage() {
  const [params] = useSearchParams();
  const run = params.get("run");
  const pair = useQuery<CalibrationPair | null, ApiError>({
    queryKey: ["evaluation", "calibration", run],
    queryFn: ({ signal }) =>
      apiGet(`/api/evaluation/calibration/next?run=${encodeURIComponent(run ?? "")}`, signal),
    enabled: run !== null,
  });

  return (
    <main className="mx-auto flex max-w-[1200px] flex-col gap-6 px-6 py-9 md:px-10">
      <div>
        <h1 className="m-0 text-[32px] leading-tight">Calibration du juge</h1>
        <p className="mt-2 mb-0 text-muted">
          Deux rapports sur le même cas, présentés sans leur origine. Notez-les avec la grille du
          juge automatique ; l'accord entre vos notes et les siennes mesure sa fiabilité.
        </p>
      </div>
      {run === null && <p className="text-muted">Aucune campagne choisie.</p>}
      {pair.isPending && run !== null && <p className="text-muted">Chargement de la paire…</p>}
      {pair.isError && (
        <p role="alert" className="rounded-lg bg-error-soft px-3 py-2 text-error">
          {pair.error.message}
        </p>
      )}
      {pair.data === null && (
        <div className={`${card} p-8 text-center`}>
          <p className="m-0">Calibration terminée : aucune paire en attente pour cette campagne.</p>
          <Link to="/evaluation">Retour à l'évaluation</Link>
        </div>
      )}
      {pair.data && <PairForm key={pair.data.judgment_id} pair={pair.data} run={run ?? ""} />}
    </main>
  );
}

function PairForm({ pair, run }: { pair: CalibrationPair; run: string }) {
  const client = useQueryClient();
  const [x, setX] = useState<Partial3>({});
  const [y, setY] = useState<Partial3>({});
  const [preference, setPreference] = useState<CalibrationVerdict["preference"] | null>(null);
  const [justification, setJustification] = useState("");
  const save = useMutation<unknown, ApiError, CalibrationVerdict>({
    mutationFn: (verdict) => apiPost(`/api/evaluation/calibration/${pair.judgment_id}`, verdict),
    onSuccess: () => client.invalidateQueries({ queryKey: ["evaluation", "calibration", run] }),
  });
  const full = (s: Partial3): s is JudgeScores => CRITERIA.every((c) => s[c.key] !== undefined);
  const ready = full(x) && full(y) && preference !== null && justification.trim() !== "";

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    if (full(x) && full(y) && preference !== null) {
      save.mutate({ x, y, preference, justification: justification.trim() });
    }
  };

  return (
    <form onSubmit={submit} className="flex flex-col gap-6">
      <p className="m-0 text-sm text-muted">
        {pair.remaining} paire{pair.remaining > 1 ? "s" : ""} restante
        {pair.remaining > 1 ? "s" : ""} sur {pair.total}.
      </p>
      <section className={`${card} p-5`}>
        <h2 className={`${eyebrow} m-0`}>Le cas</h2>
        <p className="mt-2 mb-2 text-sm">
          Techniques attendues (repère) : {pair.expected.join(", ")}
        </p>
        <pre className="m-0 max-h-72 overflow-auto rounded-lg bg-sunken p-3 text-xs whitespace-pre-wrap">
          {pair.case_text}
        </pre>
      </section>
      <div className="grid gap-6 lg:grid-cols-2">
        {(
          [
            ["X", pair.report_x, x, setX],
            ["Y", pair.report_y, y, setY],
          ] as const
        ).map(([label, report, scores, setScores]) => (
          <section key={label} className={`${card} flex flex-col gap-4 p-5`}>
            <h2 className="m-0 text-xl">Rapport {label}</h2>
            <pre className="m-0 max-h-[480px] overflow-auto rounded-lg bg-sunken p-3 text-xs whitespace-pre-wrap">
              {JSON.stringify(report, null, 2)}
            </pre>
            {CRITERIA.map((c) => (
              <fieldset key={c.key} className="m-0 flex flex-wrap items-center gap-3 border-0 p-0">
                <legend className="mb-1 text-sm font-medium">
                  {c.label} (1 = faible, 5 = excellent)
                </legend>
                {[1, 2, 3, 4, 5].map((n) => (
                  <label key={n} className="flex items-center gap-1 text-sm">
                    <input
                      type="radio"
                      name={`${label}-${c.key}`}
                      value={n}
                      aria-label={`${c.label} ${label} : ${n}`}
                      checked={scores[c.key] === n}
                      onChange={() => setScores({ ...scores, [c.key]: n })}
                    />
                    {n}
                  </label>
                ))}
              </fieldset>
            ))}
          </section>
        ))}
      </div>
      <section className={`${card} flex flex-col gap-4 p-5`}>
        <fieldset className="m-0 flex flex-wrap gap-5 border-0 p-0">
          <legend className="mb-1 font-medium">Rapport préféré</legend>
          {PREFERENCES.map((p) => (
            <label key={p.value} className="flex items-center gap-2">
              <input
                type="radio"
                name="preference"
                value={p.value}
                checked={preference === p.value}
                onChange={() => setPreference(p.value)}
              />
              {p.label}
            </label>
          ))}
        </fieldset>
        <label className="flex flex-col gap-1">
          <span className="font-medium">Justification</span>
          <textarea
            className="min-h-24 rounded-lg border border-line-strong bg-surface p-3"
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
          />
        </label>
        {save.isError && (
          <p role="alert" className="m-0 rounded-lg bg-error-soft px-3 py-2 text-error">
            {save.error.message}
          </p>
        )}
        <div>
          <button type="submit" className={btn.primary} disabled={!ready || save.isPending}>
            Enregistrer ce jugement
          </button>
        </div>
      </section>
    </form>
  );
}
