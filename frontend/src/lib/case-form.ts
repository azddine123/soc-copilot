/** Corps multipart de `POST /api/cases` (champs `files`, `alert_text`, `title`). */
export function buildCaseForm(files: File[], alertText: string, title: string): FormData {
  const form = new FormData();
  files.forEach((file) => form.append("files", file, file.name));
  if (alertText.trim()) form.append("alert_text", alertText);
  if (title.trim()) form.append("title", title.trim());
  return form;
}
