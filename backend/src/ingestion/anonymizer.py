r"""Pseudonymisation des hôtes, comptes et adresses IP avant tout envoi à une API (§ 5.12).

- **Déterministe** : HMAC-SHA256 avec un sel secret (``ANONYMIZATION_SALT``). La même valeur
  donne toujours le même pseudonyme, ce qui garde le cache des réponses valide.
- **Typée** : ``HOST_3f9a2c1b``, ``USER_…``, ``IP_…`` ; le LLM sait encore de quoi il s'agit.
- **Complète** : les valeurs apprises sont aussi remplacées dans le texte libre (lignes de
  commande, chemins ``C:\Users\alice\…``), ainsi que toute IPv4 restante.
- **Réversible côté serveur** : ``deanonymize`` sert à la vérification des preuves et à
  l'affichage des IoC ; la correspondance ne quitte jamais le backend.
"""

import hashlib
import hmac
import re
from collections.abc import Iterable
from typing import Literal

Kind = Literal["HOST", "USER", "IP"]

_MIN_LENGTH = 3
_WELL_KNOWN_ACCOUNTS = {"system", "local service", "network service", "anonymous logon"}
_IPV4 = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"
)
_PSEUDONYM = re.compile(r"\b(?:HOST|USER|IP)_[0-9a-f]{8}\b")
_FIELDS: dict[Kind, tuple[str, ...]] = {
    "HOST": ("host.name",),
    "USER": ("user.name", "user.target.name"),
    "IP": ("source.ip", "destination.ip"),
}


class Pseudonymizer:
    """Remplace hôtes, comptes et IP par des pseudonymes stables, et sait les retraduire."""

    def __init__(self, salt: bytes) -> None:
        self._salt = salt
        self._known: dict[str, tuple[Kind, str]] = {}  # valeur en minuscules → (type, valeur)
        self._reverse: dict[str, str] = {}
        self._pattern: re.Pattern[str] | None = None

    def pseudonym(self, kind: Kind, value: str) -> str:
        """Pseudonyme typé d'une valeur (insensible à la casse)."""
        digest = hmac.new(self._salt, f"{kind}:{value.lower()}".encode(), hashlib.sha256)
        pseudonym = f"{kind}_{digest.hexdigest()[:8]}"
        self._reverse.setdefault(pseudonym, value)
        return pseudonym

    def _remember(self, kind: Kind, value: str) -> None:
        cleaned = value.strip()
        if len(cleaned) < _MIN_LENGTH or cleaned.lower() in _WELL_KNOWN_ACCOUNTS:
            return
        if cleaned.lower() not in self._known:
            self._known[cleaned.lower()] = (kind, cleaned)
            self._pattern = None

    def learn(self, normalized_events: Iterable[dict[str, str]]) -> None:
        """Apprend les hôtes (nom complet et nom court), comptes et IP d'un cas."""
        for event in normalized_events:
            for kind, names in _FIELDS.items():
                for name in names:
                    value = event.get(name)
                    if not value:
                        continue
                    self._remember(kind, value)
                    if kind == "HOST" and "." in value:
                        self._remember("HOST", value.split(".", 1)[0])

    def _known_pattern(self) -> re.Pattern[str] | None:
        if self._pattern is None and self._known:
            values = sorted(self._known, key=len, reverse=True)  # les plus longues d'abord
            alternatives = "|".join(re.escape(v) for v in values)
            self._pattern = re.compile(rf"(?<![\w-])(?:{alternatives})(?![\w-])", re.IGNORECASE)
        return self._pattern

    def anonymize(self, text: str) -> str:
        """Remplace les valeurs apprises puis toute IPv4 restante."""
        pattern = self._known_pattern()
        if pattern is not None:
            text = pattern.sub(lambda m: self.pseudonym(*self._known[m.group(0).lower()]), text)
        return _IPV4.sub(lambda m: self.pseudonym("IP", m.group(0)), text)

    def deanonymize(self, text: str) -> str:
        """Retraduit les pseudonymes produits par cette instance."""
        return _PSEUDONYM.sub(lambda m: self._reverse.get(m.group(0), m.group(0)), text)
