import { useId, useState, type DragEvent } from "react";
import { btn } from "./ui/styles";

const ACCEPT = ".json,.jsonl,.ndjson,.csv,.evtx,.zip,.xml,.txt";

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} o`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} Ko`;
  return `${(bytes / 1024 / 1024).toFixed(1)} Mo`;
}

/** Zone de dépôt de fichiers : glisser-déposer ou sélection, liste avec retrait. */
export function DropZone({ files, onChange }: { files: File[]; onChange: (f: File[]) => void }) {
  const inputId = useId();
  const [over, setOver] = useState(false);

  const add = (added: FileList | null) => {
    if (!added) return;
    const known = new Set(files.map((f) => `${f.name}:${f.size}`));
    onChange([...files, ...Array.from(added).filter((f) => !known.has(`${f.name}:${f.size}`))]);
  };

  const onDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setOver(false);
    add(event.dataTransfer.files);
  };

  return (
    <div className="flex flex-col gap-3">
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={onDrop}
        className={`flex flex-col items-center gap-2 rounded-card border-2 border-dashed px-6 py-10 text-center ${
          over ? "border-signal bg-signal-soft" : "border-line-strong bg-sunken"
        }`}
      >
        <p className="m-0 font-medium">Déposer les journaux ici</p>
        <p className="m-0 text-muted">
          JSON, JSON Lines, CSV, EVTX, archive ZIP ; plusieurs fichiers
        </p>
        <label htmlFor={inputId} className={`${btn.ghost} mt-2 cursor-pointer`}>
          Fichiers de journaux
        </label>
        <input
          id={inputId}
          type="file"
          multiple
          accept={ACCEPT}
          className="sr-only"
          onChange={(e) => {
            add(e.target.files);
            e.target.value = "";
          }}
        />
      </div>
      {files.length > 0 && (
        <ul className="m-0 flex list-none flex-col gap-1.5 p-0">
          {files.map((file) => (
            <li
              key={`${file.name}:${file.size}`}
              className="flex items-center gap-3 rounded-lg border border-line bg-surface px-3 py-2"
            >
              <span className="font-mono text-[13px]">{file.name}</span>
              <span className="text-muted">{formatSize(file.size)}</span>
              <span className="grow" />
              <button
                type="button"
                aria-label={`Retirer ${file.name}`}
                className="rounded-full px-2 text-muted hover:bg-chip hover:text-ink"
                onClick={() => onChange(files.filter((f) => f !== file))}
              >
                ×
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
