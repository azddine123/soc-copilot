"""Lecture des formats d'entrée et mise à plat des événements.

Formats acceptés (cadrage § 5.3) :

- JSON (objet ou tableau) et JSON Lines (format des datasets Mordor) ;
- archives zip contenant ces fichiers, avec des limites contre les archives piégées ;
- CSV aux noms de champs Windows, ou au format timeline de Hayabusa ;
- EVTX (journaux Windows natifs) ;
- exports de SIEM : NDJSON au format ECS (Elastic) et ``alerts.json`` de Wazuh ;
- alerte collée : JSON, XML d'événement Windows, ou texte libre.

Chaque événement devient un ``RawRecord`` : des champs **plats** aux noms Windows
(``EventID``, ``Image``, ``CommandLine``…), toutes valeurs en chaînes, plus le texte brut
d'origine, conservé intact comme preuve. Les titres de règles des SIEM ne sont jamais repris
dans les champs : ils trahiraient la réponse au LLM.
"""

import csv
import hashlib
import io
import json
import logging
import re
import tarfile
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from typing import Any

from evtx import PyEvtxParser

from src.core.config import IngestionSection
from src.storage.models import SourceFormat

_EVTX_MAGIC = b"ElfFile\x00"
_ZIP_MAGIC = b"PK\x03\x04"
_GZIP_MAGIC = b"\x1f\x8b"
# Captures réseau livrées avec certains datasets : pas des journaux d'hôte, ignorées.
_CAPTURE_SUFFIXES = (".cap", ".pcap", ".pcapng")
logger = logging.getLogger(__name__)
_PASTE_FILENAME = "alerte-collee"

# Abréviations de la colonne « Details » de Hayabusa → noms de champs Windows.
_HAYABUSA_KEYS = {
    "Cmdline": "CommandLine",
    "Proc": "Image",
    "ParentCmdline": "ParentCommandLine",
    "ParentProc": "ParentImage",
    "User": "User",
    "PID": "ProcessId",
    "PGUID": "ProcessGuid",
    "TgtUser": "TargetUserName",
    "SrcUser": "SubjectUserName",
    "SrcIP": "IpAddress",
    "Type": "LogonType",
    "Svc": "ServiceName",
    "Path": "ImagePath",
    "TgtFile": "TargetFilename",
    "SrcProc": "SourceImage",
    "TgtProc": "TargetImage",
    "Access": "GrantedAccess",
    "Query": "QueryName",
    "DstIP": "DestinationIp",
    "DstPort": "DestinationPort",
}
_HAYABUSA_COLUMNS = {"Timestamp": "@timestamp", "Computer": "Computer", "Channel": "Channel"}


class IngestionError(ValueError):
    """Import refusé : format illisible, fichier trop gros ou archive suspecte."""


class TooLargeError(IngestionError):
    """Import refusé parce qu'il dépasse une limite de taille ou de nombre (HTTP 413)."""


@dataclass(frozen=True)
class RawRecord:
    """Un événement mis à plat, avec son texte d'origine."""

    fields: dict[str, str]
    raw: str


@dataclass
class ParsedSource:
    """Un fichier lu (ou une alerte collée) et ses événements."""

    filename: str
    file_format: SourceFormat
    records: list[RawRecord] = field(default_factory=list)
    size_bytes: int = 0
    sha256: str = ""


# --- Utilitaires -----------------------------------------------------------------------------


def _as_text(value: object) -> str:
    """Valeur scalaire en chaîne ; listes et objets en JSON compact."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _flatten(mapping: dict[str, Any], prefix: str = "") -> dict[str, str]:
    """Met à plat un objet JSON (clés imbriquées jointes par des points), sans valeurs vides."""
    flat: dict[str, str] = {}
    for key, value in mapping.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            flat.update(_flatten(value, f"{name}."))
        elif value is not None and value != "":
            flat[name] = _as_text(value)
    return flat


def _upper_first(key: str) -> str:
    return key[:1].upper() + key[1:]


def _check_count(count: int, limits: IngestionSection) -> None:
    if count > limits.max_events:
        msg = f"Trop d'événements ({count}) : la limite est de {limits.max_events} par cas."
        raise TooLargeError(msg)


def _decode(data: bytes, filename: str) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        msg = f"Format non reconnu pour {filename} : ni texte UTF-8, ni EVTX, ni zip."
        raise IngestionError(msg) from exc


# --- Objets JSON : Mordor, ECS, Wazuh, EVTX ------------------------------------------------


def _is_ecs(obj: dict[str, Any]) -> bool:
    return isinstance(obj.get("winlog"), dict) or ("ecs" in obj and "event" in obj)


def _is_wazuh(obj: dict[str, Any]) -> bool:
    data = obj.get("data")
    return "rule" in obj and isinstance(data, dict) and isinstance(data.get("win"), dict)


def _from_ecs(obj: dict[str, Any]) -> dict[str, str]:
    """Événement ECS (Winlogbeat, Elastic) → noms Windows."""
    winlog = obj.get("winlog") or {}
    fields = _flatten(winlog.get("event_data") or {})
    host = obj.get("host") or {}
    process = obj.get("process") or {}
    mapped = {
        "@timestamp": obj.get("@timestamp"),
        "EventID": winlog.get("event_id") or (obj.get("event") or {}).get("code"),
        "Channel": winlog.get("channel"),
        "Computer": winlog.get("computer_name") or host.get("name"),
        "Provider_Name": winlog.get("provider_name"),
        "Image": process.get("executable"),
        "CommandLine": process.get("command_line"),
        "ParentImage": (process.get("parent") or {}).get("executable"),
        "ParentCommandLine": (process.get("parent") or {}).get("command_line"),
    }
    for name, value in mapped.items():
        if value not in (None, "") and name not in fields:
            fields[name] = _as_text(value)
    return fields


def _from_wazuh(obj: dict[str, Any]) -> dict[str, str]:
    """Alerte Wazuh → noms Windows (``commandLine`` → ``CommandLine``), sans titre de règle."""
    win = obj["data"]["win"]
    fields: dict[str, str] = {}
    for part in ("system", "eventdata"):
        for key, value in (win.get(part) or {}).items():
            if value not in (None, ""):
                fields[_upper_first(key)] = _as_text(value)
    if "EventID" not in fields and "EventId" in fields:
        fields["EventID"] = fields.pop("EventId")
    return fields


def flatten_evtx_event(event: dict[str, Any]) -> dict[str, str]:
    """Met à plat un événement EVTX lu par la bibliothèque ``evtx`` (System + données).

    Args:
        event: le JSON d'un enregistrement (``{"Event": {"System": …, "EventData": …}}``).

    Returns:
        Les champs aux noms Windows, valeurs en chaînes, sans valeurs vides.
    """
    root = event.get("Event", event)
    system = root.get("System") or {}
    fields: dict[str, str] = {}

    provider = (system.get("Provider") or {}).get("#attributes") or {}
    if provider.get("Name"):
        fields["Provider_Name"] = provider["Name"]
    event_id = system.get("EventID")
    if isinstance(event_id, dict):
        event_id = event_id.get("#text")
    if event_id is not None:
        fields["EventID"] = _as_text(event_id)
    created = (system.get("TimeCreated") or {}).get("#attributes") or {}
    if created.get("SystemTime"):
        fields["SystemTime"] = created["SystemTime"]
    for key in ("EventRecordID", "Channel", "Computer"):
        if system.get(key) not in (None, ""):
            fields[key] = _as_text(system[key])

    data = root.get("EventData")
    if data is None and isinstance(root.get("UserData"), dict):
        # UserData contient un seul élément nommé (ex. ServiceInstall) qui porte les champs.
        inner = next(iter(root["UserData"].values()), {})
        data = inner if isinstance(inner, dict) else {}
    for key, value in (data or {}).items():
        if key == "#attributes" or value in (None, ""):
            continue
        fields[key] = _as_text(value)
    return fields


def _classify(obj: dict[str, Any]) -> tuple[dict[str, str], SourceFormat | None]:
    """Fields d'un objet JSON et format spécial détecté (ECS, Wazuh) le cas échéant."""
    if _is_ecs(obj):
        return _from_ecs(obj), SourceFormat.ECS_NDJSON
    if _is_wazuh(obj):
        return _from_wazuh(obj), SourceFormat.WAZUH_ALERTS
    if isinstance(obj.get("Event"), dict):
        return flatten_evtx_event(obj), None
    return _flatten(obj), None


def _parse_json_text(text: str, limits: IngestionSection) -> tuple[list[RawRecord], SourceFormat]:
    """JSON (objet ou tableau) ou JSON Lines."""
    stripped = text.strip()
    objects: list[tuple[Any, str]]
    base_format = SourceFormat.JSON
    try:
        document = json.loads(stripped)
        items = document if isinstance(document, list) else [document]
        objects = [(item, json.dumps(item, ensure_ascii=False)) for item in items]
    except json.JSONDecodeError:
        base_format = SourceFormat.JSONL
        objects = []
        for number, line in enumerate(stripped.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                objects.append((json.loads(line), line))
            except json.JSONDecodeError as exc:
                msg = f"JSON invalide à la ligne {number} : {exc.msg}."
                raise IngestionError(msg) from exc
            _check_count(len(objects), limits)
    _check_count(len(objects), limits)

    records: list[RawRecord] = []
    detected: SourceFormat | None = None
    for item, raw in objects:
        if not isinstance(item, dict):
            msg = "Chaque événement JSON doit être un objet."
            raise IngestionError(msg)
        fields, special = _classify(item)
        detected = detected or special
        records.append(RawRecord(fields=fields, raw=raw))
    return records, detected or base_format


# --- CSV ------------------------------------------------------------------------------------


def _hayabusa_fields(row: dict[str, str]) -> dict[str, str]:
    """Ligne de timeline Hayabusa → champs Windows ; « RuleTitle » est volontairement ignoré."""
    fields = {
        target: row[column] for column, target in _HAYABUSA_COLUMNS.items() if row.get(column)
    }
    if row.get("EventID"):
        fields["EventID"] = row["EventID"]
    for part in (row.get("Details") or "").split("¦"):
        key, sep, value = part.partition(":")
        if sep and key.strip() in _HAYABUSA_KEYS and value.strip():
            fields[_HAYABUSA_KEYS[key.strip()]] = value.strip()
    return fields


def _parse_csv_text(text: str, limits: IngestionSection) -> list[RawRecord]:
    reader = csv.DictReader(io.StringIO(text))
    headers = set(reader.fieldnames or [])
    hayabusa = {"Timestamp", "RuleTitle", "Details"} <= headers
    lines = text.splitlines()
    records: list[RawRecord] = []
    for index, row in enumerate(reader, start=1):
        clean = {k: v for k, v in row.items() if k and v not in (None, "")}
        fields = _hayabusa_fields(clean) if hayabusa else clean
        raw = lines[index] if index < len(lines) else json.dumps(row, ensure_ascii=False)
        records.append(RawRecord(fields=fields, raw=raw))
        _check_count(len(records), limits)
    return records


# --- EVTX -----------------------------------------------------------------------------------


def _parse_evtx(data: bytes, limits: IngestionSection) -> list[RawRecord]:
    records: list[RawRecord] = []
    try:
        for record in PyEvtxParser(io.BytesIO(data)).records_json():
            event = json.loads(record["data"])
            records.append(RawRecord(fields=flatten_evtx_event(event), raw=record["data"]))
            _check_count(len(records), limits)
    except (OSError, RuntimeError, ValueError) as exc:
        if isinstance(exc, IngestionError):
            raise
        msg = f"Fichier EVTX illisible : {exc}"
        raise IngestionError(msg) from exc
    return records


# --- Zip ------------------------------------------------------------------------------------


def _parse_zip(filename: str, data: bytes, limits: IngestionSection) -> list[ParsedSource]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        msg = f"Archive zip illisible : {filename}."
        raise IngestionError(msg) from exc
    members = [
        info
        for info in archive.infolist()
        if not info.is_dir() and not info.filename.startswith("__MACOSX/")
    ]
    if len(members) > limits.zip_max_members:
        count, limit = len(members), limits.zip_max_members
        msg = f"L'archive contient trop de fichiers ({count}, limite {limit})."
        raise TooLargeError(msg)
    sources: list[ParsedSource] = []
    for info in members:
        if info.filename.lower().endswith(_CAPTURE_SUFFIXES):
            logger.warning("Capture réseau ignorée dans %s : %s", filename, info.filename)
            continue
        ratio = info.file_size / max(info.compress_size, 1)
        if ratio > limits.zip_max_ratio:
            msg = (
                f"Taux de compression suspect pour {info.filename} ({ratio:.0f}, limite "
                f"{limits.zip_max_ratio}) : archive refusée."
            )
            raise TooLargeError(msg)
        if info.file_size > limits.max_file_bytes:
            msg = f"{info.filename} est trop volumineux une fois décompressé."
            raise TooLargeError(msg)
        with archive.open(info) as member:
            content = member.read(limits.max_file_bytes + 1)  # ne jamais lire au-delà
        if len(content) > limits.max_file_bytes:
            msg = f"{info.filename} est trop volumineux une fois décompressé."
            raise TooLargeError(msg)
        if content.startswith(_ZIP_MAGIC):
            msg = f"Archive imbriquée refusée : {info.filename}."
            raise IngestionError(msg)
        sources.extend(parse_file(info.filename, content, limits))
    return sources


def _read_tar_members(
    archive: tarfile.TarFile, filename: str, data: bytes, limits: IngestionSection
) -> list[ParsedSource]:
    members = [m for m in archive.getmembers() if m.isfile()]
    if len(members) > limits.zip_max_members:
        msg = f"L'archive contient trop de fichiers ({len(members)})."
        raise TooLargeError(msg)
    total = sum(m.size for m in members)
    if total > limits.max_file_bytes or total / max(len(data), 1) > limits.zip_max_ratio:
        msg = f"Archive suspecte ou trop volumineuse une fois décompressée : {filename}."
        raise TooLargeError(msg)
    sources: list[ParsedSource] = []
    for member in members:
        handle = archive.extractfile(member)
        if handle is None or member.name.lower().endswith(_CAPTURE_SUFFIXES):
            continue
        content = handle.read(limits.max_file_bytes + 1)
        if content.startswith((_ZIP_MAGIC, _GZIP_MAGIC)):
            msg = f"Archive imbriquée refusée : {member.name}."
            raise IngestionError(msg)
        sources.extend(parse_file(member.name, content, limits))
    return sources


def _parse_tar_gz(filename: str, data: bytes, limits: IngestionSection) -> list[ParsedSource]:
    """Archive ``.tar.gz`` (anciens datasets Mordor), avec les mêmes limites que le zip."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            return _read_tar_members(archive, filename, data, limits)
    except (tarfile.TarError, OSError, EOFError) as exc:
        msg = f"Archive tar.gz illisible : {filename}."
        raise IngestionError(msg) from exc


# --- Points d'entrée ------------------------------------------------------------------------


def parse_file(filename: str, data: bytes, limits: IngestionSection) -> list[ParsedSource]:
    """Lit un fichier importé ; une archive zip donne une source par fichier qu'elle contient.

    Args:
        filename: nom du fichier (sert à deviner le format, jamais envoyé au LLM).
        data: contenu brut.
        limits: limites d'import de la configuration.

    Returns:
        Les sources lues, chacune avec ses événements mis à plat.

    Raises:
        IngestionError: format non reconnu, fichier trop gros, archive suspecte.
    """
    lowered = filename.lower()
    if data.startswith(_ZIP_MAGIC) or lowered.endswith(".zip"):
        return _parse_zip(filename, data, limits)
    if data.startswith(_GZIP_MAGIC) or lowered.endswith((".tar.gz", ".tgz")):
        return _parse_tar_gz(filename, data, limits)
    if len(data) > limits.max_file_bytes:
        msg = (
            f"{filename} est trop volumineux ({len(data)} octets, limite {limits.max_file_bytes})."
        )
        raise TooLargeError(msg)

    if data.startswith(_EVTX_MAGIC) or lowered.endswith(".evtx"):
        file_format, records = SourceFormat.EVTX, _parse_evtx(data, limits)
    else:
        text = _decode(data, filename)
        if lowered.endswith(".csv"):
            file_format, records = SourceFormat.CSV, _parse_csv_text(text, limits)
        elif text.lstrip().startswith(("{", "[")):
            records, file_format = _parse_json_text(text, limits)
        else:
            msg = f"Format non reconnu pour {filename} : attendu JSON, CSV, EVTX ou zip."
            raise IngestionError(msg)

    return [
        ParsedSource(
            filename=filename,
            file_format=file_format,
            records=records,
            size_bytes=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
        )
    ]


def _strip_namespace(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_windows_xml(text: str) -> list[RawRecord]:
    """XML d'événement(s) Windows (``<Event>`` ou ``<Events><Event>…``)."""
    try:
        root = ET.fromstring(text)  # noqa: S314 — expat ne résout pas les entités externes
    except ET.ParseError as exc:
        msg = f"XML illisible : {exc}."
        raise IngestionError(msg) from exc
    events = [root] if _strip_namespace(root.tag) == "Event" else list(root)
    records: list[RawRecord] = []
    for event in events:
        fields: dict[str, str] = {}
        for section in event:
            name = _strip_namespace(section.tag)
            for child in section:
                tag = _strip_namespace(child.tag)
                if name == "System":
                    if tag == "Provider" and child.get("Name"):
                        fields["Provider_Name"] = child.get("Name", "")
                    elif tag == "TimeCreated" and child.get("SystemTime"):
                        fields["SystemTime"] = child.get("SystemTime", "")
                    elif child.text and child.text.strip():
                        fields[tag] = child.text.strip()
                elif tag == "Data" and child.get("Name") and child.text:
                    fields[child.get("Name", "")] = child.text.strip()
        records.append(RawRecord(fields=fields, raw=ET.tostring(event, encoding="unicode")))
    return records


_XML_START = re.compile(r"^\s*<")


def parse_paste(text: str) -> ParsedSource:
    """Lit une alerte collée : JSON, XML d'événement Windows, ou texte libre en dernier recours."""
    data = text.encode("utf-8")
    stripped = text.strip()
    unlimited = IngestionSection(
        max_file_bytes=len(data) + 1, max_events=10_000, zip_max_members=1, zip_max_ratio=2
    )
    if _XML_START.match(stripped):
        file_format, records = SourceFormat.PASTE_XML, _parse_windows_xml(stripped)
    elif stripped.startswith(("{", "[")):
        records, _ = _parse_json_text(stripped, unlimited)
        file_format = SourceFormat.PASTE_JSON
    else:
        file_format = SourceFormat.PASTE_TEXT
        records = [RawRecord(fields={"Message": stripped}, raw=stripped)]
    return ParsedSource(
        filename=_PASTE_FILENAME,
        file_format=file_format,
        records=records,
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
    )
