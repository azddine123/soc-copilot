"""Normalisation des événements Windows vers des champs ECS (Elastic Common Schema).

Le résultat est un dictionnaire à clés pointées (``process.command_line``, ``host.name``…),
sans valeurs vides. Il alimente le graphe d'attaque, le résumé du cas et les colonnes
indexées de la table ``events`` ; les champs Windows d'origine restent disponibles à côté.

Pièges des données réelles traités ici (cadrage § 5.3) :

- le champ ``host`` des datasets Mordor désigne le **collecteur**, pas la machine observée ;
- ``AccountName`` est le compte du service de journalisation, pas l'utilisateur ;
- le canal Security est parfois écrit ``security`` ;
- les PID des événements Security 4688 sont en hexadécimal.
"""

import re
from datetime import UTC, datetime, timedelta, timezone

_CANONICAL_CHANNELS = {
    name.lower(): name
    for name in (
        "Security",
        "System",
        "Application",
        "Microsoft-Windows-Sysmon/Operational",
        "Windows PowerShell",
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-WMI-Activity/Operational",
        "Microsoft-Windows-TaskScheduler/Operational",
        "Microsoft-Windows-Windows Defender/Operational",
    )
}
_EMPTY = {"", "-", "null", "None"}
_TIMESTAMP = re.compile(
    r"(?P<date>\d{4}-\d{2}-\d{2})[T ](?P<time>\d{2}:\d{2}:\d{2})(?:\.(?P<frac>\d+))?"
    r"\s*(?P<tz>Z|[+-]\d{2}:?\d{2})?"
)
_SHA256 = re.compile(r"SHA256=([0-9A-Fa-f]+)")

# Champs ECS simples : premier champ Windows non vide de la liste.
_SIMPLE = {
    "host.name": ("Computer", "Hostname"),
    "event.code": ("EventID",),
    "event.provider": ("Provider_Name", "SourceName"),
    "user.target.name": ("TargetUserName",),
    "dll.path": ("ImageLoaded",),
    "file.path": ("TargetFilename",),
    "source.ip": ("SourceIp", "IpAddress", "SourceAddress"),
    "source.port": ("SourcePort",),
    "destination.ip": ("DestinationIp", "DestAddress"),
    "destination.port": ("DestinationPort", "DestPort"),
    "destination.domain": ("DestinationHostname",),
    "dns.question.name": ("QueryName",),
    "registry.path": ("TargetObject",),
    "registry.data.strings": ("Details",),
    "winlog.logon.type": ("LogonType",),
    "service.name": ("ServiceName",),
}


def _first(fields: dict[str, str], *names: str) -> str | None:
    for name in names:
        value = fields.get(name)
        if value is not None and value.strip() not in _EMPTY:
            return value.strip()
    return None


def _decimal_pid(value: str | None) -> str | None:
    """PID en décimal ; les PID Security sont écrits en hexadécimal (``0x1d4``)."""
    if value is None:
        return None
    if value.lower().startswith("0x"):
        try:
            return str(int(value, 16))
        except ValueError:
            return value
    return value


def parse_timestamp(value: str | None) -> datetime | None:
    """Lit les formats de date rencontrés (Sysmon, EVTX, Mordor, Hayabusa) ; UTC par défaut."""
    if not value:
        return None
    match = _TIMESTAMP.search(value)
    if not match:
        return None
    frac = (match["frac"] or "0")[:6].ljust(6, "0")
    moment = datetime.fromisoformat(f"{match['date']}T{match['time']}.{frac}")
    tz = match["tz"]
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
        return moment.replace(tzinfo=timezone(sign * offset)).astimezone(UTC)
    return moment.replace(tzinfo=UTC)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def normalize(fields: dict[str, str]) -> dict[str, str]:
    """Champs ECS d'un événement Windows mis à plat.

    Args:
        fields: champs aux noms Windows (sortie des parsers).

    Returns:
        Un dictionnaire ECS à clés pointées, sans valeurs vides.
    """
    out: dict[str, str | None] = {
        name: _first(fields, *sources) for name, sources in _SIMPLE.items()
    }

    moment = parse_timestamp(_first(fields, "UtcTime", "SystemTime", "@timestamp", "EventTime"))
    out["@timestamp"] = _iso(moment) if moment else None

    channel = _first(fields, "Channel")
    out["winlog.channel"] = _CANONICAL_CHANNELS.get(channel.lower(), channel) if channel else None

    user = _first(fields, "User")
    if user and "\\" in user:
        out["user.domain"], out["user.name"] = user.split("\\", 1)
    else:
        out["user.name"] = user or _first(fields, "SubjectUserName")
        out["user.domain"] = _first(fields, "SubjectDomainName")

    if _first(fields, "NewProcessName"):  # Security 4688
        out["process.executable"] = _first(fields, "NewProcessName")
        out["process.pid"] = _decimal_pid(_first(fields, "NewProcessId"))
        out["process.parent.pid"] = _decimal_pid(_first(fields, "ProcessId"))
        out["process.parent.executable"] = _first(fields, "ParentProcessName")
        out["process.command_line"] = _first(fields, "CommandLine")
    elif _first(fields, "SourceImage"):  # Sysmon 8 et 10 : source → cible
        out["process.executable"] = _first(fields, "SourceImage")
        out["process.entity_id"] = _first(fields, "SourceProcessGuid", "SourceProcessGUID")
        out["process.pid"] = _first(fields, "SourceProcessId")
        out["target.process.executable"] = _first(fields, "TargetImage")
        out["target.process.entity_id"] = _first(fields, "TargetProcessGuid", "TargetProcessGUID")
        out["target.process.pid"] = _first(fields, "TargetProcessId")
    else:
        # processPath : créateur d'un job BITS (Bits-Client 3), handoff 4b § 5.1.
        out["process.executable"] = _first(fields, "Image", "Application", "processPath")
        out["process.command_line"] = _first(fields, "CommandLine")
        out["process.pid"] = _first(fields, "ProcessId")
        out["process.entity_id"] = _first(fields, "ProcessGuid")
        out["process.parent.executable"] = _first(fields, "ParentImage")
        out["process.parent.command_line"] = _first(fields, "ParentCommandLine")
        out["process.parent.pid"] = _first(fields, "ParentProcessId")
        out["process.parent.entity_id"] = _first(fields, "ParentProcessGuid")

    hashes = _first(fields, "Hashes")
    sha256 = _SHA256.search(hashes) if hashes else None
    out["process.hash.sha256"] = sha256.group(1).lower() if sha256 else None

    return {name: value for name, value in out.items() if value}


def event_timestamp(normalized: dict[str, str]) -> datetime | None:
    """Horodatage d'un événement normalisé, ou ``None`` s'il n'en a pas."""
    return parse_timestamp(normalized.get("@timestamp"))
