import { useMutation } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { DropZone } from "../components/DropZone";
import { btn, card } from "../components/ui/styles";
import { apiPost, type ApiError } from "../lib/api";
import type { CaseDetail } from "../lib/api-types";
import { buildCaseForm } from "../lib/case-form";

/** Nouvelle investigation : fichiers de journaux et/ou alerte collée, titre facultatif. */
export default function NewCasePage() {
  const navigate = useNavigate();
  const [files, setFiles] = useState<File[]>([]);
  const [alertText, setAlertText] = useState("");
  const [title, setTitle] = useState("");

  const upload = useMutation<CaseDetail, ApiError>({
    mutationFn: () => apiPost<CaseDetail>("/api/cases", buildCaseForm(files, alertText, title)),
    onSuccess: (created) => navigate(`/cas/${created.id}`),
  });

  const empty = files.length === 0 && !alertText.trim();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!empty) upload.mutate();
  };

  return (
    <main className="mx-auto flex max-w-[900px] flex-col gap-6 px-6 py-9 md:px-10">
      <div>
        <h1 className="m-0 text-[32px] leading-tight">Nouvelle investigation</h1>
        <p className="mt-2 mb-0 text-muted">
          Importer des journaux, coller une alerte, ou les deux. Les règles Sigma tournent à
          l'import ; l'analyse se lance ensuite depuis le cas.
        </p>
      </div>
      <form onSubmit={submit} className={`${card} flex flex-col gap-5 p-6`}>
        <DropZone files={files} onChange={setFiles} />
        <div className="flex flex-col gap-1.5">
          <label htmlFor="alert-text" className="font-medium">
            Alerte collée
          </label>
          <textarea
            id="alert-text"
            rows={6}
            value={alertText}
            onChange={(e) => setAlertText(e.target.value)}
            placeholder="JSON, XML d'événement Windows ou texte brut"
            className="rounded-lg border border-line-strong bg-sunken p-3 font-mono text-[13px]"
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <label htmlFor="case-title" className="font-medium">
            Titre (facultatif)
          </label>
          <input
            id="case-title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            className="rounded-lg border border-line-strong bg-sunken px-3 py-2"
          />
        </div>
        {upload.isError && (
          <p role="alert" className="m-0 rounded-lg bg-error-soft px-3 py-2 text-error">
            {upload.error.message}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-3">
          <button type="submit" className={btn.signal} disabled={empty || upload.isPending}>
            Importer le cas
          </button>
          {upload.isPending && (
            <span role="status" className="text-muted">
              Import et détection Sigma en cours…
            </span>
          )}
        </div>
      </form>
    </main>
  );
}
