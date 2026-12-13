"""Télécharge les sources figées dans data/raw/ (reprenable) et écrit sources.lock.json.

Sources (versions dans config/settings.yaml) :

- ATT&CK Enterprise (bundle STIX) ;
- release SigmaHQ (``sigma_all_rules.zip``) ;
- OTRF Security-Datasets (Mordor) : métadonnées des datasets Windows et archives d'hôtes ;
- EVTX-ATTACK-SAMPLES : archive du dépôt, dont seuls les ``.evtx`` et ``.csv`` sont extraits ;
- playbooks de réponse aux incidents de la CISA (PDF de novembre 2021).

Usage : backend/.venv/bin/python scripts/fetch_sources.py
"""

import hashlib
import io
import json
import logging
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

import yaml

from src.core.config import get_settings
from src.core.logging import configure_logging
from src.knowledge.loader import CISA_PLAYBOOKS_URL

logger = logging.getLogger("fetch_sources")
_USER_AGENT = {"User-Agent": "soc-copilot-fetch"}
_MORDOR = "OTRF/Security-Datasets"
_EVTX = "sbousseaden/EVTX-ATTACK-SAMPLES"


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers=_USER_AGENT)  # noqa: S310 — URL https fixe
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        return response.read()


def _download(url: str, target: Path, lock: dict[str, dict[str, object]]) -> Path:
    """Télécharge ``url`` vers ``target`` sauf s'il existe déjà ; consigne taille et sha256."""
    if not target.exists() or target.stat().st_size == 0:
        target.parent.mkdir(parents=True, exist_ok=True)
        data = _get(url)
        target.write_bytes(data)
        logger.info("Téléchargé : %s (%d octets)", target.name, len(data))
    data = target.read_bytes()
    lock[str(target)] = {"url": url, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return target


def _mordor(raw: Path, commit: str, lock: dict[str, dict[str, object]]) -> int:
    tree_url = f"https://api.github.com/repos/{_MORDOR}/git/trees/{commit}?recursive=1"
    tree = json.loads(_get(tree_url))["tree"]
    metadata_paths = [
        node["path"]
        for node in tree
        if node["path"].startswith("datasets/atomic/_metadata/SDWIN-")
        and node["path"].endswith(".yaml")
    ]
    base = f"https://raw.githubusercontent.com/{_MORDOR}/{commit}/"
    archives = 0
    for path in metadata_paths:
        target = raw / "mordor" / "_metadata" / PurePosixPath(path).name
        metadata = yaml.safe_load(_download(base + path, target, lock).read_text(encoding="utf-8"))
        for entry in metadata.get("files") or []:
            link = entry.get("link", "")
            if entry.get("type") != "Host" or "/datasets/" not in link:
                continue
            relative = link.split("/datasets/", 1)[1]
            try:
                _download(f"{base}datasets/{relative}", raw / "mordor" / relative, lock)
            except urllib.error.HTTPError as exc:  # métadonnée amont qui cite une archive absente
                logger.warning("Archive absente du dépôt (%s) : %s", exc.code, relative)
                continue
            archives += 1
    logger.info("Mordor : %d métadonnées, %d archives d'hôtes", len(metadata_paths), archives)
    return archives


def _evtx(raw: Path, commit: str, lock: dict[str, dict[str, object]]) -> int:
    archive_path = _download(
        f"https://codeload.github.com/{_EVTX}/zip/{commit}", raw / "evtx-archive.zip", lock
    )
    target_root = (raw / "evtx").resolve()
    extracted = 0
    with zipfile.ZipFile(io.BytesIO(archive_path.read_bytes())) as archive:
        for info in archive.infolist():
            parts = PurePosixPath(info.filename).parts[1:]  # retire le dossier racine
            if info.is_dir() or not parts or not info.filename.endswith((".evtx", ".csv")):
                continue
            destination = target_root.joinpath(*parts).resolve()
            if not destination.is_relative_to(target_root):  # chemin piégé (« ../ »)
                logger.warning("Entrée ignorée : %s", info.filename)
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(archive.read(info))
            extracted += 1
    logger.info("EVTX-ATTACK-SAMPLES : %d fichiers extraits", extracted)
    return extracted


def main() -> int:
    """Télécharge toutes les sources et écrit le fichier de verrouillage."""
    settings = get_settings()
    configure_logging(settings.app.log_level)
    raw = settings.paths.data_dir / "raw"
    lock: dict[str, dict[str, object]] = {}
    attack = settings.knowledge.attack_version
    sigma = settings.knowledge.sigma_release
    _download(
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
        f"enterprise-attack/enterprise-attack-{attack}.json",
        raw / "attack" / f"enterprise-attack-{attack}.json",
        lock,
    )
    _download(
        f"https://github.com/SigmaHQ/sigma/releases/download/{sigma}/sigma_all_rules.zip",
        raw / "sigma" / f"sigma_all_rules-{sigma}.zip",
        lock,
    )
    _download(CISA_PLAYBOOKS_URL, raw / "playbooks" / "cisa-ir-playbooks-2021.pdf", lock)
    _mordor(raw, settings.sources.mordor_commit, lock)
    _evtx(raw, settings.sources.evtx_commit, lock)
    lock_path = raw / "sources.lock.json"
    lock_path.write_text(json.dumps(lock, indent=1, sort_keys=True), encoding="utf-8")
    logger.info("Verrou écrit : %s (%d fichiers)", lock_path, len(lock))
    return 0


if __name__ == "__main__":
    sys.exit(main())
