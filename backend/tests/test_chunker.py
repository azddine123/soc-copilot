"""Découpage des documents de la base en extraits d'au plus ``max_tokens`` tokens."""

import hashlib

from src.core.tokens import count_tokens
from src.knowledge.chunker import chunk_document
from src.knowledge.loader import KnowledgeDocument

KB_VERSION = "attack-20.1+sigma-r2026-07-01+cisa-2021"


def _document(sections: list[str]) -> KnowledgeDocument:
    return KnowledgeDocument(
        doc_id="T1003.001",
        source="attack",
        title="T1003.001 — OS Credential Dumping: LSASS Memory",
        sections=sections,
        tactics=["credential-access", "defense-evasion"],
        url="https://attack.mitre.org/techniques/T1003/001",
    )


def test_chunker_never_exceeds_limit():
    long_sentence = "lsass " * 400  # une seule « phrase » de plus de 300 tokens
    long_paragraph = " ".join(f"Sentence number {i} about credential dumping." for i in range(120))
    unbreakable = "A" * 5000  # aucun espace : découpe en dur
    document = _document([long_paragraph, long_sentence, unbreakable, "Short.\nAlso short."])
    chunks = chunk_document(document, max_tokens=300, kb_version=KB_VERSION)
    assert len(chunks) > 5
    assert all(count_tokens(chunk.text) <= 300 for chunk in chunks)
    # Rien n'est perdu : chaque phrase du long paragraphe se retrouve dans un extrait.
    joined = "\n".join(chunk.text for chunk in chunks)
    assert all(f"Sentence number {i} " in joined for i in range(120))
    assert joined.count("A") >= 5000


def test_title_prefixes_first_chunk_of_each_section():
    document = _document(["First section.", "Second section."])
    chunks = chunk_document(document, max_tokens=300, kb_version=KB_VERSION)
    assert [chunk.text for chunk in chunks] == [
        f"{document.title}\nFirst section.",
        f"{document.title}\nSecond section.",
    ]


def test_chunk_ids_are_stable():
    document = _document(["Para one.\nPara two.", "x " * 500])
    first = chunk_document(document, max_tokens=120, kb_version=KB_VERSION)
    second = chunk_document(document, max_tokens=120, kb_version=KB_VERSION)
    assert [c.chunk_id for c in first] == [f"T1003.001#{i}" for i in range(len(first))]
    assert [(c.chunk_id, c.text) for c in first] == [(c.chunk_id, c.text) for c in second]


def test_metadata_are_scalars():
    chunk = chunk_document(_document(["Body."]), max_tokens=300, kb_version=KB_VERSION)[0]
    assert all(isinstance(value, str | int) for value in chunk.metadata.values())
    assert chunk.metadata == {
        "source": "attack",
        "doc_id": "T1003.001",
        "title": "T1003.001 — OS Credential Dumping: LSASS Memory",
        "tactics": "credential-access,defense-evasion",
        "url": "https://attack.mitre.org/techniques/T1003/001",
        "kb_version": KB_VERSION,
        "chunk_index": 0,
        "content_hash": hashlib.sha256(chunk.text.encode("utf-8")).hexdigest(),
    }


def test_short_document_is_one_chunk():
    document = _document(["Line one.\nLine two."])
    chunks = chunk_document(document, max_tokens=300, kb_version=KB_VERSION)
    assert len(chunks) == 1
    assert chunks[0].text == f"{document.title}\nLine one.\nLine two."
    assert chunks[0].doc_id == "T1003.001"
    assert chunks[0].source == "attack"


def test_sigma_techniques_are_in_metadata_only_when_present():
    sigma = KnowledgeDocument(
        doc_id="a49fa4d5-11db-418c-8473-1e014a8dd462",
        source="sigma",
        title="Lsass Memory Dump via Comsvcs DLL",
        sections=["Body."],
        techniques=["T1003.001", "T1218.011"],
    )
    chunk = chunk_document(sigma, max_tokens=300, kb_version=KB_VERSION)[0]
    assert chunk.metadata["techniques"] == "T1003.001,T1218.011"
    # Les extraits ATT&CK déjà indexés n'ont pas cette clé : rien ne change pour eux.
    attack = chunk_document(_document(["Body."]), max_tokens=300, kb_version=KB_VERSION)[0]
    assert "techniques" not in attack.metadata
