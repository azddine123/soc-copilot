/** Classes partagées des composants Argos (boutons en pilule, cartes, pastilles). */

export const btn = {
  primary:
    "inline-flex items-center justify-center gap-2 rounded-full bg-ink px-4 py-2.5 font-medium text-white hover:bg-[#2a3547] disabled:cursor-not-allowed disabled:opacity-50",
  signal:
    "inline-flex items-center justify-center gap-2 rounded-full bg-signal px-4 py-2.5 font-medium text-white hover:bg-signal-ink disabled:cursor-not-allowed disabled:opacity-50",
  ghost:
    "inline-flex items-center justify-center gap-2 rounded-full border border-line-strong bg-surface px-4 py-2.5 text-ink hover:bg-chip disabled:cursor-not-allowed disabled:opacity-50",
} as const;

export const card = "rounded-card border border-line bg-surface";
export const chip = "inline-flex items-center rounded px-2 py-0.5 font-mono text-[13px]";
export const eyebrow = "text-xs uppercase tracking-[0.08em] text-muted";
