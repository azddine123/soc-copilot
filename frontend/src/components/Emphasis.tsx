import { Fragment } from "react";

/**
 * Texte du LLM avec ses *italiques* rendus en <em>. Tout le reste est du texte brut :
 * React l'échappe, rien n'est jamais interprété comme du HTML.
 */
export function Emphasis({ text }: { text: string }) {
  const parts = text.split(/\*([^*\n]+)\*/g);
  return (
    <>
      {parts.map((part, i) =>
        i % 2 === 1 ? <em key={i}>{part}</em> : <Fragment key={i}>{part}</Fragment>,
      )}
    </>
  );
}
