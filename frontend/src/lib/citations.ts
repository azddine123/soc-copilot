/** Preuves citées par un rapport, indexées par événement (pour surligner les logs bruts). */
import type { LLMOutput } from "./api-types";

export type Citations = Map<string, Set<string>>;

export function citationsOf(output: LLMOutput | undefined): Citations {
  const map: Citations = new Map();
  for (const ttp of output?.ttp_mapping ?? []) {
    for (const ev of ttp.evidence) {
      const fields = map.get(ev.event_ref) ?? new Set<string>();
      fields.add(ev.field);
      map.set(ev.event_ref, fields);
    }
  }
  return map;
}
