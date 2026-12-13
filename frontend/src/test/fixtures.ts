import type { CaseSummaryItem } from "../lib/api-types";

/** Résumé de cas pour les tests. */
export function caseItem(over: Partial<CaseSummaryItem> = {}): CaseSummaryItem {
  return {
    id: "c1",
    title: "Réplication d'annuaire suspecte",
    origin: "ui",
    status: "analyzed",
    severity: "High",
    created_at: "2026-12-05T21:00:00Z",
    updated_at: "2026-12-05T21:10:00Z",
    events: 8465,
    detections: 3,
    ...over,
  };
}
