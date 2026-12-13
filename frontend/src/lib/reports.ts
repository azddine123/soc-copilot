/** Choix des rapports à afficher et scores dérivés de la vérification. */
import type { EvidenceStatus, ItemCheck, Mode, ReportItem, Verification } from "./api-types";

/** Pour chaque mode : le dernier rapport valide, sinon le dernier tout court. */
export function latestByMode(reports: ReportItem[]): Partial<Record<Mode, ReportItem>> {
  const result: Partial<Record<Mode, ReportItem>> = {};
  for (const mode of ["llm", "rag"] as const) {
    const ofMode = reports
      .filter((r) => r.mode === mode)
      .sort((a, b) => b.created_at.localeCompare(a.created_at));
    const chosen = ofMode.find((r) => r.status === "ok") ?? ofMode[0];
    if (chosen) result[mode] = chosen;
  }
  return result;
}

export const isVerified = (status: EvidenceStatus) =>
  status === "verified" || status === "verified_normalized";

/** Preuves vérifiées sur preuves citées (niveau principal : événements envoyés au LLM). */
export function evidenceScore(verification: Verification | null): { ok: number; total: number } {
  const items = verification?.evidence ?? [];
  return { ok: items.filter((i) => isVerified(i.status)).length, total: items.length };
}

/** Vérification d'une preuve précise (même événement, même champ, même technique). */
export function evidenceCheck(
  verification: Verification | null,
  techniqueId: string,
  eventRef: string,
  field: string,
): ItemCheck | undefined {
  return verification?.evidence.find(
    (i) => i.technique_id === techniqueId && i.event_ref === eventRef && i.field === field,
  );
}

export const seconds = (ms: number) =>
  `${(ms / 1000).toLocaleString("fr-FR", { maximumFractionDigits: 1 })} s`;
