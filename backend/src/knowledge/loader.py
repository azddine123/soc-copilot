"""Chargeurs des sources de la base de connaissances (cadrage § 5.5).

Chaque chargeur lit un fichier figé de ``data/raw/`` et renvoie des ``KnowledgeDocument`` ;
le découpage en extraits est fait ensuite par ``chunker``.

- **ATT&CK** (bundle STIX) : une fiche par technique active (description, analytiques de
  détection Windows, mitigations propres au couple), par mitigation, par tactique, par outil
  et par malware retenu (``knowledge.attack_malware``).
- **Sigma** (archive de la release) : une fiche par règle Windows retenue, avec les mêmes
  filtres que la conversion en SQL.
- **CISA** (PDF des playbooks) : une fiche par section du sommaire intégré au PDF.
"""

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

from src.detection.sigma_rules import read_windows_rules

Source = Literal["attack", "sigma", "playbook"]
ATTACK_PLATFORM = "Windows"
SIGMA_DETECTION_MAX_CHARS = 1200  # extrait de la logique de détection, pas la règle entière
SIGMA_REPOSITORY = "https://github.com/SigmaHQ/sigma/blob"
# Playbooks CISA : version unique publiée (novembre 2021), figée par son empreinte.
CISA_PLAYBOOKS_VERSION = "2021"
CISA_PLAYBOOKS_URL = (
    "https://www.cisa.gov/sites/default/files/publications/"
    "Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf"
)


@dataclass(frozen=True)
class KnowledgeDocument:
    """Un document de la base, avant découpage : des sections de texte et des métadonnées."""

    doc_id: str
    source: Source
    title: str
    sections: list[str]
    tactics: list[str] = field(default_factory=list)
    url: str = ""
    techniques: list[str] = field(default_factory=list)  # règles Sigma : tags attack.tNNNN


# --- ATT&CK ---------------------------------------------------------------------------------

_CITATION = re.compile(r"\(Citation:[^)]*\)")
_MARKDOWN_LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_HTML_TAG = re.compile(r"</?[a-zA-Z][^>]*>")
_SPACES = re.compile(r"[ \t]+")

StixObject = dict[str, Any]


def clean_attack_text(text: str) -> str:
    """Retire citations, liens Markdown et balises HTML : ils n'apportent rien aux embeddings."""
    text = _CITATION.sub("", text)
    text = _MARKDOWN_LINK.sub(r"\1", text)
    text = _HTML_TAG.sub("", text)
    lines = (_SPACES.sub(" ", line).strip() for line in text.splitlines())
    return "\n".join(line for line in lines if line)


def _attack_reference(obj: StixObject) -> tuple[str, str] | None:
    for reference in obj.get("external_references", []):
        if reference.get("source_name") == "mitre-attack" and reference.get("external_id"):
            return reference["external_id"], reference.get("url", "")
    return None


def _active(obj: StixObject) -> bool:
    return not (obj.get("revoked") or obj.get("x_mitre_deprecated"))


@dataclass
class _AttackIndex:
    """Objets STIX et relations utiles, indexés une fois pour tout le bundle."""

    by_stix_id: dict[str, StixObject]
    names: dict[str, str]  # identifiant ATT&CK → nom (titre des sous-techniques)
    strategies_of: dict[str, list[StixObject]]  # technique (id STIX) → stratégies
    mitigations_of: dict[str, list[tuple[StixObject, str]]]  # → (mitigation, texte du couple)
    mitigated_by: dict[str, list[str]]  # mitigation (id STIX) → techniques (id STIX)

    @classmethod
    def build(cls, objects: list[StixObject]) -> "_AttackIndex":
        by_stix_id = {obj["id"]: obj for obj in objects if "id" in obj}
        strategies_of: dict[str, list[StixObject]] = defaultdict(list)
        mitigations_of: dict[str, list[tuple[StixObject, str]]] = defaultdict(list)
        mitigated_by: dict[str, list[str]] = defaultdict(list)
        for relation in objects:
            if relation.get("type") != "relationship" or not _active(relation):
                continue
            source = by_stix_id.get(relation.get("source_ref", ""))
            if source is None or not _active(source):
                continue
            if relation.get("relationship_type") == "detects":
                strategies_of[relation["target_ref"]].append(source)
            elif relation.get("relationship_type") == "mitigates":
                target = by_stix_id.get(relation["target_ref"])
                if target is None or not _active(target):
                    continue
                mitigations_of[relation["target_ref"]].append(
                    (source, relation.get("description", ""))
                )
                mitigated_by[relation["source_ref"]].append(relation["target_ref"])
        names = {
            reference[0]: obj.get("name", "")
            for obj in objects
            if obj.get("type") == "attack-pattern" and (reference := _attack_reference(obj))
        }
        return cls(by_stix_id, names, strategies_of, mitigations_of, mitigated_by)


def load_attack(
    path: Path, *, malware_ids: frozenset[str] = frozenset()
) -> list[KnowledgeDocument]:
    """Fiches ATT&CK : techniques, mitigations, tactiques, outils et malwares retenus, triées.

    Args:
        path: bundle STIX ``enterprise-attack-<version>.json``.
        malware_ids: identifiants des malwares à garder (``S0154``…) ; les autres sont écartés.
    """
    objects: list[StixObject] = json.loads(path.read_text(encoding="utf-8"))["objects"]
    index = _AttackIndex.build(objects)
    documents: list[KnowledgeDocument] = []
    for obj in objects:
        reference = _attack_reference(obj)
        if reference is None or not _active(obj):
            continue
        attack_id, url = reference
        kind = obj.get("type")
        if kind == "attack-pattern":
            documents.append(_technique_document(obj, attack_id, url, index))
        elif kind == "x-mitre-tactic":
            documents.append(
                KnowledgeDocument(
                    doc_id=attack_id,
                    source="attack",
                    title=f"{attack_id} — {obj.get('name', '')}",
                    sections=[clean_attack_text(obj.get("description", ""))],
                    tactics=[obj.get("x_mitre_shortname", "")],
                    url=url,
                )
            )
        elif kind == "course-of-action":
            documents.append(_mitigation_document(obj, attack_id, url, index))
        elif kind == "tool" or (kind == "malware" and attack_id in malware_ids):
            documents.append(_software_document(obj, attack_id, url))
    return sorted(documents, key=lambda doc: doc.doc_id)


def _technique_title(obj: StixObject, attack_id: str, index: _AttackIndex) -> str:
    name = obj.get("name", "")
    if "." in attack_id:  # sous-technique : « Parent: Sous-technique »
        name = f"{index.names.get(attack_id.split('.')[0], '')}: {name}"
    return f"{attack_id} — {name}"


def _mitigation_document(
    obj: StixObject, attack_id: str, url: str, index: _AttackIndex
) -> KnowledgeDocument:
    techniques = sorted(
        _technique_title(technique, reference[0], index)
        for stix_id in index.mitigated_by.get(obj["id"], [])
        if (technique := index.by_stix_id.get(stix_id))
        and (reference := _attack_reference(technique))
    )
    sections = [clean_attack_text(obj.get("description", ""))]
    if techniques:
        sections.append(f"Mitigates: {'; '.join(techniques)}")
    return KnowledgeDocument(
        doc_id=attack_id,
        source="attack",
        title=f"{attack_id} — {obj.get('name', '')}",
        sections=[section for section in sections if section],
        url=url,
    )


def _technique_document(
    obj: StixObject, attack_id: str, url: str, index: _AttackIndex
) -> KnowledgeDocument:
    sections = [clean_attack_text(obj.get("description", ""))]
    for strategy in index.strategies_of.get(obj["id"], []):
        for analytic_ref in strategy.get("x_mitre_analytic_refs", []):
            analytic = index.by_stix_id.get(analytic_ref)
            if (
                analytic
                and _active(analytic)
                and ATTACK_PLATFORM in analytic.get("x_mitre_platforms", [])
            ):
                sections.append(_analytic_section(strategy, analytic))
    for mitigation, description in index.mitigations_of.get(obj["id"], []):
        reference = _attack_reference(mitigation)
        mitigation_id = reference[0] if reference else ""
        sections.append(
            f"Mitigation {mitigation_id} — {mitigation.get('name', '')}: "
            f"{clean_attack_text(description or mitigation.get('description', ''))}"
        )
    return KnowledgeDocument(
        doc_id=attack_id,
        source="attack",
        title=_technique_title(obj, attack_id, index),
        sections=[section for section in sections if section],
        tactics=[
            phase["phase_name"]
            for phase in obj.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack"
        ],
        url=url,
    )


def _analytic_section(strategy: StixObject, analytic: StixObject) -> str:
    sources = ", ".join(
        f"{ref.get('name', '')} {ref.get('channel', '')}".strip()
        for ref in analytic.get("x_mitre_log_source_references", [])
    )
    text = (
        f"Detection ({ATTACK_PLATFORM}) — {strategy.get('name', '')}: "
        f"{clean_attack_text(analytic.get('description', ''))}"
    )
    return f"{text}\nLog sources: {sources}" if sources else text


def _software_document(obj: StixObject, attack_id: str, url: str) -> KnowledgeDocument:
    name = obj.get("name", "")
    aliases = [alias for alias in obj.get("x_mitre_aliases", []) if alias != name]
    sections = [clean_attack_text(obj.get("description", ""))]
    if aliases:
        sections.append(f"Aliases: {', '.join(aliases)}")
    platforms = obj.get("x_mitre_platforms", [])
    if platforms:
        sections.append(f"Platforms: {', '.join(platforms)}")
    return KnowledgeDocument(
        doc_id=attack_id,
        source="attack",
        title=f"{attack_id} — {name} ({obj.get('type')})",
        sections=[section for section in sections if section],
        url=url,
    )


# --- Sigma ----------------------------------------------------------------------------------


def load_sigma(archive_path: Path, *, release: str) -> list[KnowledgeDocument]:
    """Une fiche par règle Windows retenue (mêmes filtres que ``build_sigma_ruleset``).

    Le titre reste celui de la règle ; les tags ATT&CK restent dans le texte, car la base est
    de la documentation (elle n'est jamais présentée comme une alerte au LLM).
    """
    documents: dict[str, KnowledgeDocument] = {}
    for rule_file in read_windows_rules(archive_path):
        rule = rule_file.rule
        rule_id = str(rule.get("id", "")) or rule_file.path
        tags = [str(tag) for tag in rule.get("tags") or []]
        logsource = rule.get("logsource") or {}
        detection = yaml.safe_dump(
            rule.get("detection") or {}, sort_keys=False, allow_unicode=True
        ).strip()
        if len(detection) > SIGMA_DETECTION_MAX_CHARS:
            detection = detection[:SIGMA_DETECTION_MAX_CHARS].rstrip() + "\n[…]"
        lines = [
            f"Sigma rule: {rule.get('title', '')}",
            f"Description: {rule.get('description', '')}",
            "Log source: " + ", ".join(f"{key}={value}" for key, value in logsource.items()),
            f"Tags: {', '.join(tags)}",
            "Detection:",
            detection,
            f"False positives: {', '.join(str(fp) for fp in rule.get('falsepositives') or [])}",
            f"Level: {rule.get('level', '')}",
        ]
        documents[rule_id] = KnowledgeDocument(
            doc_id=rule_id,
            source="sigma",
            title=str(rule.get("title", "")),
            sections=["\n".join(lines)],
            tactics=[
                tag.removeprefix("attack.")
                for tag in tags
                if tag.startswith("attack.") and not re.fullmatch(r"attack\.[tgs]\d+.*", tag)
            ],
            url=f"{SIGMA_REPOSITORY}/{release}/{rule_file.path}",
            techniques=[
                tag.removeprefix("attack.").upper()
                for tag in tags
                if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", tag)
            ],
        )
    return sorted(documents.values(), key=lambda doc: doc.doc_id)


# --- Playbooks CISA -------------------------------------------------------------------------


@dataclass(frozen=True)
class OutlineEntry:
    """Une entrée du sommaire intégré au PDF : titre, page (indice 0) et profondeur."""

    title: str
    page: int
    depth: int


_PDF_NOISE = re.compile(
    r"^(TLP:CLEAR|CISA \| Cybersecurity and Infrastructure Security Agency \d*)$"
)
_NEW_LINE_ITEM = re.compile(r"^([•\-o]|\d+[a-z]?[.)])\s")
_LONE_BULLET = {"•", ""}
_CISA_PLAYBOOK_CODES = {
    "Incident Response Playbook": "ir",
    "Vulnerability Response Playbook": "vr",
}
_EXCLUDED_CISA_SECTIONS = ("Appendix F", "Appendix G")  # texte du décret présidentiel


def _heading_pattern(title: str) -> re.Pattern[str]:
    """Titre insensible aux espaces et à la casse (« Detection& Analysis », « APPENDIX A »)."""
    compact = re.sub(r"\s+", "", title).rstrip(":")
    flexible = r"\s*".join(re.escape(char) for char in compact)
    return re.compile(rf"^[ \t]*{flexible}[ \t]*:?[ \t]*$", re.MULTILINE | re.IGNORECASE)


def _clean_pdf_lines(text: str) -> list[str]:
    lines = [line.strip() for line in text.splitlines()]
    return [line for line in lines if line and not _PDF_NOISE.match(line)]


def _reflow(text: str) -> str:
    """Recolle les lignes coupées par la mise en page ; une puce ou un numéro ouvre une ligne."""
    paragraphs: list[str] = []
    pending_bullet = ""
    for line in _clean_pdf_lines(text):
        if line in _LONE_BULLET:  # puce seule sur sa ligne : elle préfixe la suivante
            pending_bullet = "• "
            continue
        if pending_bullet:
            paragraphs.append(pending_bullet + line)
            pending_bullet = ""
        elif not paragraphs or _NEW_LINE_ITEM.match(line):
            paragraphs.append(line)
        else:
            paragraphs[-1] = f"{paragraphs[-1]} {line}"
    return "\n".join(paragraphs)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _cisa_doc_id(root_title: str, title: str, depth: int) -> str:
    """``cisa-ir-<section>`` (réponse aux incidents), ``cisa-vr-<section>``, ``cisa-<titre>``."""
    code = _CISA_PLAYBOOK_CODES.get(root_title)
    if code is None:
        full_title = title if depth == 0 else f"{root_title} {title}"
        return f"cisa-{_slug(full_title)}"
    return f"cisa-{code}" if depth == 0 else f"cisa-{code}-{_slug(title)}"


def split_on_outline(
    pages: list[str], outline: list[OutlineEntry], *, url: str
) -> list[KnowledgeDocument]:
    """Découpe le texte des pages selon le sommaire du PDF.

    Un document par entrée de profondeur 0 ou 1 ; ses sous-entrées deviennent des sections
    (« Titre » puis le corps). Le texte qui précède le premier titre trouvé (couverture,
    sommaire) est ignoré, ainsi que les titres introuvables dans le texte.
    """
    full_text = ""
    page_starts: list[int] = []
    for page in pages:
        page_starts.append(len(full_text))
        full_text += page + "\n"

    # Position de chaque titre dans le texte, dans l'ordre du sommaire.
    located: list[tuple[OutlineEntry, int, int]] = []  # (entrée, début du titre, fin du titre)
    cursor = 0
    for entry in outline:
        start = max(cursor, page_starts[min(entry.page, len(pages) - 1)] if pages else 0)
        match = _heading_pattern(entry.title).search(full_text, start)
        if match is None:
            match = _heading_pattern(entry.title).search(full_text, cursor)
        if match is None:
            located.append((entry, -1, -1))
            continue
        located.append((entry, match.start(), match.end()))
        cursor = match.end()

    # Corps de chaque entrée trouvée : jusqu'au titre trouvé suivant.
    found = [item for item in located if item[1] >= 0]
    bodies: dict[int, str] = {}
    for position, (_, _, body_start) in enumerate(found):
        body_end = found[position + 1][1] if position + 1 < len(found) else len(full_text)
        bodies[id(found[position][0])] = _reflow(full_text[body_start:body_end])

    documents: list[KnowledgeDocument] = []
    used_ids: set[str] = set()
    root_title = ""
    current: KnowledgeDocument | None = None
    for entry, _, _ in located:
        title = entry.title.strip().rstrip(":").strip()
        body = bodies.get(id(entry), "")
        if entry.depth == 0:
            root_title = title
        if entry.depth <= 1:
            full_title = title if entry.depth == 0 else f"{root_title} — {title}"
            base_id = _cisa_doc_id(root_title, title, entry.depth)
            doc_id, suffix = base_id, 2
            while doc_id in used_ids:
                doc_id = f"{base_id}-{suffix}"
                suffix += 1
            used_ids.add(doc_id)
            current = KnowledgeDocument(
                doc_id=doc_id,
                source="playbook",
                title=full_title,
                sections=[body] if body else [],
                url=url,
            )
            documents.append(current)
        elif current is not None and body:
            current.sections.append(f"{title}\n{body}")
    return [doc for doc in documents if doc.sections]


def load_cisa(pdf_path: Path, *, url: str) -> list[KnowledgeDocument]:
    """Playbooks CISA : texte extrait par pypdf, découpé selon le sommaire intégré au PDF."""
    from pypdf import PdfReader  # outil de préparation : pas une dépendance du runtime

    reader = PdfReader(pdf_path)
    outline: list[OutlineEntry] = []

    def walk(items: list[Any], depth: int) -> None:
        for item in items:
            if isinstance(item, list):
                walk(item, depth + 1)
            else:
                page = reader.get_destination_page_number(item)
                if page is not None:  # signet sans page cible : ignoré
                    outline.append(OutlineEntry(title=str(item.title), page=page, depth=depth))

    walk(reader.outline, 0)
    pages = [page.extract_text() or "" for page in reader.pages]
    documents = split_on_outline(pages, outline, url=url)
    return [doc for doc in documents if not doc.title.startswith(_EXCLUDED_CISA_SECTIONS)]
