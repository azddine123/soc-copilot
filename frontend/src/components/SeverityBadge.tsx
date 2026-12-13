import type { Severity } from "../lib/api-types";

const STYLES: Record<Severity, string> = {
  Critical: "bg-signal-ink text-white",
  High: "bg-signal text-white",
  Medium: "bg-warn-soft text-warn",
  Low: "bg-chip text-ink",
};

/** Sévérité : texte toujours visible, la couleur ne fait que le renforcer. */
export function SeverityBadge({ severity }: { severity: Severity | null }) {
  if (!severity) return <span className="text-muted">—</span>;
  return (
    <span
      className={`inline-flex rounded-full px-2.5 py-0.5 text-[13px] font-medium ${STYLES[severity]}`}
    >
      {severity}
    </span>
  );
}
