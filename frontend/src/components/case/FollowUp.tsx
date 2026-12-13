import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { ApiError } from "../../lib/api";
import type { ErrorEvent, MessageItem, Mode } from "../../lib/api-types";
import { MODE_LABELS } from "../../lib/labels";
import { streamSse } from "../../lib/sse";
import { Markdown } from "../Markdown";
import { btn, card } from "../ui/styles";

interface Exchange {
  question: string;
  answer: string;
  mode: Mode;
}

/**
 * Questions de suivi sur le cas, réponse affichée au fil de l'eau. Une réponse interrompue
 * (quota, coupure) est effacée : le backend ne l'enregistre pas non plus.
 */
export function FollowUp({
  caseId,
  messages,
  defaultMode,
}: {
  caseId: string;
  messages: MessageItem[];
  defaultMode: Mode;
}) {
  const client = useQueryClient();
  const [question, setQuestion] = useState("");
  const [mode, setMode] = useState<Mode>(defaultMode);
  const [live, setLive] = useState<Exchange | null>(null);
  const [recent, setRecent] = useState<Exchange[]>([]);
  const [error, setError] = useState<ErrorEvent | null>(null);

  // Les résumés d'analyse (messages liés à un rapport) sont déjà dans l'onglet Rapport.
  const thread = messages.filter((m) => !m.report_id);
  const known = new Set(thread.map((m) => m.content));
  const unsaved = recent.filter((x) => !known.has(x.answer));

  const ask = async (event: FormEvent) => {
    event.preventDefault();
    const text = question.trim();
    if (!text || live) return;
    setError(null);
    let answer = "";
    let failed: ErrorEvent | null = null;
    setLive({ question: text, answer: "", mode });
    try {
      await streamSse(
        `/api/cases/${caseId}/messages`,
        { question: text, mode },
        {
          token: ({ text: piece }) => {
            answer += piece;
            setLive({ question: text, answer, mode });
          },
          error: (e) => {
            failed = e;
          },
        },
      );
    } catch (e) {
      failed = { message: e instanceof ApiError ? e.message : String(e), action: "" };
    }
    setLive(null);
    if (failed) {
      setError(failed);
      return;
    }
    setQuestion("");
    setRecent((r) => [...r, { question: text, answer, mode }]);
    void client.invalidateQueries({ queryKey: ["case", caseId] });
  };

  return (
    <section aria-label="Questions de suivi" className={`${card} flex flex-col gap-4 p-6`}>
      <h2 className="m-0 text-xl">Poser une question</h2>
      {(thread.length > 0 || unsaved.length > 0 || live) && (
        <ol className="m-0 flex list-none flex-col gap-3 p-0">
          {thread.map((m, i) => (
            <Bubble key={`${m.created_at}-${i}`} role={m.role} mode={m.mode} text={m.content} />
          ))}
          {unsaved.flatMap((x, i) => [
            <Bubble key={`q${i}`} role="user" mode={x.mode} text={x.question} />,
            <Bubble key={`a${i}`} role="assistant" mode={x.mode} text={x.answer} />,
          ])}
          {live && (
            <>
              <Bubble role="user" mode={live.mode} text={live.question} />
              <li aria-live="polite" className="rounded-lg bg-sunken px-4 py-3">
                {live.answer ? (
                  <Markdown text={live.answer} />
                ) : (
                  <span className="text-muted">Réponse en cours…</span>
                )}
              </li>
            </>
          )}
        </ol>
      )}
      <form onSubmit={ask} className="flex flex-col gap-3">
        <label htmlFor="followup-question" className="text-[13px] text-muted">
          Votre question
        </label>
        <textarea
          id="followup-question"
          rows={3}
          value={question}
          maxLength={4000}
          onChange={(e) => setQuestion(e.target.value)}
          className="rounded-lg border border-line-strong bg-sunken p-3"
        />
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2">
            <span className="text-[13px] text-muted">Mode</span>
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value as Mode)}
              className="rounded-lg border border-line-strong bg-surface px-2 py-1.5"
            >
              <option value="rag">{MODE_LABELS.rag}</option>
              <option value="llm">{MODE_LABELS.llm}</option>
            </select>
          </label>
          <button type="submit" className={btn.signal} disabled={!question.trim() || !!live}>
            Envoyer
          </button>
        </div>
        {error && (
          <p role="alert" className="m-0 rounded-lg bg-error-soft px-3 py-2 text-error">
            <strong>{error.message}</strong> {error.action}
          </p>
        )}
      </form>
    </section>
  );
}

function Bubble({
  role,
  mode,
  text,
}: {
  role: "user" | "assistant";
  mode: Mode | null;
  text: string;
}) {
  const user = role === "user";
  return (
    <li
      className={`flex flex-col gap-1 rounded-lg px-4 py-3 ${user ? "self-end bg-chip" : "bg-sunken"}`}
    >
      <span className="text-xs text-muted">
        {user ? "Analyste" : "Argos"}
        {mode && ` · ${mode === "llm" ? "mode A" : "mode B"}`}
      </span>
      {user ? <span className="whitespace-pre-line">{text}</span> : <Markdown text={text} />}
    </li>
  );
}
