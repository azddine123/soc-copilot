import { useCallback, useEffect, useState } from "react";
import { fetchHealth, type CheckResult, type HealthResponse } from "../lib/api";

/** Page « État du socle » : services, modèles, clés et budget d'une requête (Phase 1). */

type LoadState =
  | { kind: "loading" }
  | { kind: "ready"; health: HealthResponse; checkedAt: Date }
  | { kind: "error"; message: string };

const REFRESH_MS = 10_000;
const SERVICE_LABELS: Record<string, string> = { database: "PostgreSQL", chromadb: "ChromaDB" };
const MODEL_LABELS: Record<string, string> = {
  analysis: "Analyse (modes A et B)",
  dev: "Développement",
  embeddings: "Embeddings",
  judge: "Juge",
};
const KEY_LABELS: Record<string, string> = { groq: "Groq", gemini: "Gemini" };

export default function StatusPage() {
  const [state, setState] = useState<LoadState>({ kind: "loading" });

  const refresh = useCallback(async (signal?: AbortSignal) => {
    try {
      const health = await fetchHealth(signal);
      setState({ kind: "ready", health, checkedAt: new Date() });
    } catch (error) {
      if (signal?.aborted) return;
      setState({ kind: "error", message: error instanceof Error ? error.message : String(error) });
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const firstLoad = window.setTimeout(() => void refresh(controller.signal), 0);
    const timer = window.setInterval(() => void refresh(controller.signal), REFRESH_MS);
    return () => {
      controller.abort();
      window.clearTimeout(firstLoad);
      window.clearInterval(timer);
    };
  }, [refresh]);

  return (
    <main className="page">
      <header>
        <h1>État du socle</h1>
        <p className="muted">Services, modèles configurés et clés d'API du backend.</p>
      </header>

      {state.kind === "loading" && <p className="muted">Vérification du socle…</p>}

      {state.kind === "error" && (
        <div role="alert" className="panel panel-error">
          <p>
            Backend injoignable : {state.message}. Démarrer le socle avec <code>make up</code>.
          </p>
          <button
            type="button"
            className="mt-2 rounded-full border border-line-strong bg-surface px-4 py-2"
            onClick={() => void refresh()}
          >
            Réessayer
          </button>
        </div>
      )}

      {state.kind === "ready" && <HealthView health={state.health} checkedAt={state.checkedAt} />}
    </main>
  );
}

function HealthView({ health, checkedAt }: { health: HealthResponse; checkedAt: Date }) {
  const { tokens, tpm_limit } = health.request_budget;
  return (
    <>
      <p className={`banner banner-${health.status}`} role="status">
        {health.status === "ok" ? "Socle opérationnel" : "Socle dégradé : voir les services"}
      </p>

      <section className="panel">
        <h2>Services</h2>
        <ul className="list">
          {Object.entries(health.checks).map(([name, check]) => (
            <li key={name}>
              <span className={`dot dot-${check.status}`} aria-hidden="true" />
              <span>{SERVICE_LABELS[name] ?? name}</span>
              <span className="muted">{describeCheck(check)}</span>
            </li>
          ))}
        </ul>
      </section>

      <section className="panel">
        <h2>Modèles configurés</h2>
        <dl className="grid-dl">
          {Object.entries(health.models).map(([role, model]) => (
            <div key={role}>
              <dt>{MODEL_LABELS[role] ?? role}</dt>
              <dd>
                <code>{model}</code>
              </dd>
            </div>
          ))}
        </dl>
      </section>

      <section className="panel">
        <h2>Clés d'API</h2>
        <ul className="list">
          {Object.entries(health.api_keys).map(([provider, configured]) => (
            <li key={provider}>
              <span className={`dot dot-${configured ? "ok" : "warn"}`} aria-hidden="true" />
              <span>{KEY_LABELS[provider] ?? provider}</span>
              <span className="muted">{configured ? "configurée" : "absente de .env"}</span>
            </li>
          ))}
        </ul>
      </section>

      <section className="panel">
        <h2>Budget d'une requête d'analyse</h2>
        <p>
          <strong>{tokens.toLocaleString("fr-FR")}</strong> tokens
          {tpm_limit !== null && <> sur {tpm_limit.toLocaleString("fr-FR")} autorisés par minute</>}
        </p>
      </section>

      <footer className="muted">
        Version {health.version} · environnement {health.environment} · vérifié à{" "}
        {checkedAt.toLocaleTimeString("fr-FR")}
      </footer>
    </>
  );
}

function describeCheck(check: CheckResult): string {
  if (check.status === "ok") {
    return check.latency_ms === null ? "répond" : `répond en ${check.latency_ms} ms`;
  }
  return `erreur : ${check.detail ?? "inconnue"}`;
}
