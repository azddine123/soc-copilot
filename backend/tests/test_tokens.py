"""Comptage de tokens avec l'encodeur de gpt-oss."""

from src.core.tokens import count_tokens


def test_count_tokens_known_values():
    assert count_tokens("") == 0
    assert count_tokens("hello world") == 2


def test_special_token_text_in_logs_is_counted_not_rejected():
    # Un attaquant peut écrire « <|endoftext|> » dans une ligne de commande.
    assert count_tokens("cmd /c echo <|endoftext|>") > 0


def test_truncate_to_tokens_bounds_text():
    from src.core.tokens import truncate_to_tokens

    text = "powershell -enc " + "QUJD" * 200
    cut = truncate_to_tokens(text, 20)
    assert count_tokens(cut) <= 20
    assert text.startswith(cut)
    assert truncate_to_tokens("court", 20) == "court"
