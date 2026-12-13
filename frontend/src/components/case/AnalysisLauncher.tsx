import { useState } from "react";
import type { AnalyzeMode, ModelChoice } from "../../lib/api-types";
import { btn, card } from "../ui/styles";

const MODES: { value: AnalyzeMode; label: string; hint: string }[] = [
  { value: "llm", label: "Mode A · LLM seul", hint: "le modèle seul, sans documents" },
  { value: "rag", label: "Mode B · LLM + RAG", hint: "avec les extraits ATT&CK, Sigma et CISA" },
  { value: "compare", label: "Comparaison", hint: "A puis B, sur la même sélection" },
];

/** Choix du mode et du modèle, puis lancement de l'analyse. */
export function AnalysisLauncher({
  running,
  onStart,
}: {
  running: boolean;
  onStart: (mode: AnalyzeMode, model: ModelChoice) => void;
}) {
  const [mode, setMode] = useState<AnalyzeMode>("compare");
  const [model, setModel] = useState<ModelChoice>("analysis");
  return (
    <form
      className={`${card} flex flex-wrap items-end gap-5 p-5`}
      onSubmit={(e) => {
        e.preventDefault();
        onStart(mode, model);
      }}
    >
      <fieldset className="m-0 flex flex-wrap gap-2 border-0 p-0">
        <legend className="mb-2 font-medium">Mode d'analyse</legend>
        {MODES.map((m) => (
          <label
            key={m.value}
            className={`flex cursor-pointer flex-col rounded-lg border px-3 py-2 ${
              mode === m.value ? "border-ink bg-sunken" : "border-line-strong"
            }`}
          >
            <span className="flex items-center gap-2">
              <input
                type="radio"
                name="mode"
                value={m.value}
                checked={mode === m.value}
                onChange={() => setMode(m.value)}
                className="accent-signal"
              />
              <span className="font-medium">{m.label}</span>
            </span>
            <span className="text-[13px] text-muted">{m.hint}</span>
          </label>
        ))}
      </fieldset>
      <div className="flex flex-col gap-1.5">
        <label htmlFor="model" className="font-medium">
          Modèle
        </label>
        <select
          id="model"
          value={model}
          onChange={(e) => setModel(e.target.value as ModelChoice)}
          className="rounded-lg border border-line-strong bg-surface px-3 py-2"
        >
          <option value="analysis">Analyse (modèle principal)</option>
          <option value="dev">Développement (modèle léger)</option>
        </select>
      </div>
      <button type="submit" className={btn.signal} disabled={running}>
        Lancer l'analyse
      </button>
    </form>
  );
}
