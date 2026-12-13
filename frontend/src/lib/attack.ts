/** Lien vers la fiche ATT&CK d'un identifiant (technique, tactique, mitigation, logiciel). */
export function attackUrl(id: string): string | null {
  const technique = /^T(\d{4})(?:\.(\d{3}))?$/.exec(id);
  if (technique) {
    const sub = technique[2] ? `${technique[2]}/` : "";
    return `https://attack.mitre.org/techniques/T${technique[1]}/${sub}`;
  }
  if (/^TA\d{4}$/.test(id)) return `https://attack.mitre.org/tactics/${id}/`;
  if (/^M\d{4}$/.test(id)) return `https://attack.mitre.org/mitigations/${id}/`;
  if (/^S\d{4}$/.test(id)) return `https://attack.mitre.org/software/${id}/`;
  return null;
}
