"""Comptage de tokens avec l'encodeur de gpt-oss (``o200k_harmony``).

Sert à respecter le budget d'une requête d'analyse (cadrage § 3.4) avant tout appel à l'API.
"""

from functools import lru_cache

import tiktoken

ENCODING_NAME = "o200k_harmony"


@lru_cache(maxsize=1)
def _encoding() -> tiktoken.Encoding:
    return tiktoken.get_encoding(ENCODING_NAME)


def count_tokens(text: str) -> int:
    """Nombre de tokens de ``text``.

    Les chaînes qui ressemblent à des tokens spéciaux (« <|endoftext|> ») sont comptées comme
    du texte ordinaire : elles peuvent venir de logs écrits par un attaquant.
    """
    if not text:
        return 0
    return len(_encoding().encode(text, disallowed_special=()))


def truncate_to_tokens(text: str, max_tokens: int) -> str:
    """Début de ``text`` qui tient dans ``max_tokens`` tokens (``text`` s'il tient déjà)."""
    tokens = _encoding().encode(text, disallowed_special=())
    if len(tokens) <= max_tokens:
        return text
    cut = _encoding().decode(tokens[:max_tokens])
    # Un caractère coupé en deux tokens se décode en « � » : on le retire.
    while cut and (cut[-1] == "�" or count_tokens(cut) > max_tokens):
        cut = cut[:-1]
    return cut
