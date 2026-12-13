"""Découpage des documents de la base en extraits de ``rag.chunk_max_tokens`` tokens au plus.

Règles (plan de la Phase 3) :

- découpe d'abord par paragraphe (ligne), puis par phrase, puis en dur (mots, puis caractères)
  pour un morceau qui reste trop long ;
- les morceaux consécutifs d'une même section sont regroupés tant que la limite est tenue ;
- le titre du document est préfixé au premier extrait de chaque section, pour que l'extrait
  reste compréhensible seul ;
- identifiant stable ``<doc_id>#<index>`` et empreinte SHA-256 du texte (reprise de
  l'indexation).

Les tokens sont comptés avec l'encodeur du modèle d'analyse (``count_tokens``) : c'est lui qui
reçoit les extraits dans le bloc [CONTEXTE RAG].
"""

import hashlib
import re
from dataclasses import dataclass

from src.core.tokens import count_tokens
from src.knowledge.loader import KnowledgeDocument

_SENTENCE_END = re.compile(r"(?<=[.!?;:])\s+")

Metadata = dict[str, str | int]


@dataclass(frozen=True)
class KnowledgeChunk:
    """Un extrait prêt à être indexé dans ChromaDB."""

    chunk_id: str
    doc_id: str
    source: str
    title: str
    text: str
    metadata: Metadata


def _hard_split(text: str, max_tokens: int) -> list[str]:
    """Coupe ``text`` par mots, ou par caractères si un mot seul dépasse la limite."""
    pieces: list[str] = []
    current = ""
    for word in text.split():
        candidate = f"{current} {word}" if current else word
        if count_tokens(candidate) <= max_tokens:
            current = candidate
            continue
        if current:
            pieces.append(current)
        if count_tokens(word) <= max_tokens:
            current = word
            continue
        # Mot géant (base64, chemin…) : tranches de caractères, réduites jusqu'à tenir.
        current = ""
        start = 0
        while start < len(word):
            size = max(1, min(len(word) - start, max_tokens * 2))
            while size > 1 and count_tokens(word[start : start + size]) > max_tokens:
                size = size * 3 // 4
            pieces.append(word[start : start + size])
            start += size
    if current:
        pieces.append(current)
    return pieces


def _units(section: str, max_tokens: int) -> list[str]:
    """Morceaux élémentaires d'une section, chacun sous la limite."""
    units: list[str] = []
    for paragraph in (line.strip() for line in section.splitlines()):
        if not paragraph:
            continue
        if count_tokens(paragraph) <= max_tokens:
            units.append(paragraph)
            continue
        for sentence in _SENTENCE_END.split(paragraph):
            if count_tokens(sentence) <= max_tokens:
                units.append(sentence)
            else:
                units.extend(_hard_split(sentence, max_tokens))
    return units


def _pack(units: list[str], prefix: str, max_tokens: int) -> list[str]:
    """Regroupe les morceaux (séparés par un saut de ligne) sans dépasser la limite.

    Le préfixe (titre) ouvre le premier extrait ; il est réservé dans le budget des morceaux.
    """
    chunks: list[str] = []
    current = prefix
    for unit in units:
        candidate = f"{current}\n{unit}" if current else unit
        if count_tokens(candidate) <= max_tokens:
            current = candidate
            continue
        if current and current != prefix:
            chunks.append(current)
        current = unit
    if current and current != prefix:
        chunks.append(current)
    return chunks


def chunk_document(
    document: KnowledgeDocument, *, max_tokens: int, kb_version: str
) -> list[KnowledgeChunk]:
    """Extraits d'un document, dans l'ordre des sections."""
    prefix = document.title.strip()
    unit_limit = max_tokens - count_tokens(prefix) - 1  # place du titre et du saut de ligne
    texts: list[str] = []
    for section in document.sections:
        texts.extend(_pack(_units(section, unit_limit), prefix, max_tokens))
    extra: Metadata = {"techniques": ",".join(document.techniques)} if document.techniques else {}
    return [
        KnowledgeChunk(
            chunk_id=f"{document.doc_id}#{index}",
            doc_id=document.doc_id,
            source=document.source,
            title=document.title,
            text=text,
            metadata={
                "source": document.source,
                "doc_id": document.doc_id,
                "title": document.title,
                "tactics": ",".join(document.tactics),
                "url": document.url,
                "kb_version": kb_version,
                "chunk_index": index,
                "content_hash": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                **extra,
            },
        )
        for index, text in enumerate(texts)
    ]
