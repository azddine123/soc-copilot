import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

/**
 * Markdown des réponses du LLM (titres, listes, tableaux). Le HTML brut n'est jamais
 * interprété (`skipHtml`) ; les `<br>` des tableaux deviennent une séparation lisible.
 */
export function Markdown({ text }: { text: string }) {
  const cleaned = text.replace(/<br\s*\/?>/gi, " · ");
  return (
    <div className="argos-md">
      <ReactMarkdown remarkPlugins={[remarkGfm]} skipHtml>
        {cleaned}
      </ReactMarkdown>
    </div>
  );
}
