/** Libellés français des valeurs de l'API (le vocabulaire SOC reste en anglais, D20). */
import type { CaseStatus } from "./api-types";

export const STATUS_LABELS: Record<CaseStatus, string> = {
  open: "Ouvert",
  analyzed: "Analysé",
  validated: "Validé",
  false_positive: "Faux positif",
  closed: "Clos",
};

export const MODE_LABELS = { llm: "Mode A · LLM seul", rag: "Mode B · LLM + RAG" } as const;

export const VERDICT_LABELS = {
  TP: "Vrai positif",
  FP: "Faux positif",
  BTP: "Vrai positif bénin",
  Undetermined: "Indéterminé",
} as const;

export const number = (n: number) => n.toLocaleString("fr-FR");

export const dateTime = (iso: string) =>
  new Date(iso).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" });

/** Valeur d'une métrique : trois décimales pour un taux, entier pour un compte. */
export const metricValue = (value: number | null, key = "") => {
  if (value === null) return "—";
  if (/tokens|latency|cost/.test(key))
    return value.toLocaleString("fr-FR", { maximumFractionDigits: key === "cost_usd" ? 5 : 0 });
  return value.toLocaleString("fr-FR", { minimumFractionDigits: 3, maximumFractionDigits: 3 });
};

export const percent = (value: number | null) =>
  value === null ? "—" : `${Math.round(value * 100).toLocaleString("fr-FR")} %`;

export const pValue = (value: number | null | undefined) =>
  value === null || value === undefined
    ? "indéfini"
    : value < 0.001
      ? "p < 0,001"
      : `p = ${value.toLocaleString("fr-FR", { maximumFractionDigits: 3 })}`;
