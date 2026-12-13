"""Vue compacte d'un événement : exactement ce que le LLM verra (cadrage § 5.4 et § 5.7).

Une liste blanche de champs Windows informatifs, des valeurs tronquées au-delà d'une taille
fixe, et une ligne JSON par événement. Le bruit de collecte (``Keywords``, ``Opcode``…) et
tout ce qui pourrait révéler la réponse (nom de fichier, titre de règle, métadonnées des
datasets) en sont exclus.

Repli générique (sélection v2) : un événement qui garde moins de ``min_fields`` champs de la
liste blanche reçoit aussi ses autres champs non vides, hors bruit (``NOISE``), tronqués court
et dans l'ordre alphabétique. Les journaux hors Sysmon et Security (BITS, System…) ne sont
ainsi plus réduits à leur contexte.

Deux champs coûteux sont réduits (``REDUCERS``) : ``CallTrace`` (Sysmon 10) aux noms de
modules, ``Hashes`` au seul SHA256. La vérification compare aux champs d'origine et accepte
aussi ces formes réduites (``analysis.verifier``).
"""

import json
import re
from collections.abc import Callable

TRUNCATION_MARK = " …[tronqué]"

WHITELIST = (
    "Image",
    "CommandLine",
    "ParentImage",
    "ParentCommandLine",
    "User",
    "CurrentDirectory",
    "IntegrityLevel",
    "OriginalFileName",
    "TargetFilename",
    "ImageLoaded",
    "TargetObject",
    "Details",
    "DestinationIp",
    "DestinationPort",
    "DestinationHostname",
    "SourceIp",
    "QueryName",
    "QueryResults",
    "SourceImage",
    "TargetImage",
    "GrantedAccess",
    "CallTrace",
    "PipeName",
    "ScriptBlockText",
    "Payload",
    "HostApplication",
    "ServiceName",
    "ImagePath",
    "TaskName",
    "TaskContent",
    "SubjectUserName",
    "TargetUserName",
    "LogonType",
    "IpAddress",
    "WorkstationName",
    "NewProcessName",
    "ParentProcessName",
    "ObjectName",
    "ObjectType",
    "Properties",
    "AccessMask",
    "ShareName",
    "RelativeTargetName",
    "Hashes",
    # Sélection v2 : champs descriptifs lus dans data/processed/field_inventory.csv.
    "url",  # Bits-Client 59, 60, 61
    "name",
    "jobTitle",  # Bits-Client 3, 4, 5
    "jobOwner",
    "processPath",
    "jobName",  # Bits-Client 209
    "Status",  # Kerberos 4768, 4769, 4771 ; 4625, 4776
    "SubStatus",
    "FailureReason",
    "PreAuthType",
    "TicketEncryptionType",
    "AuthenticationPackageName",  # 4624, 4625
    "LogonProcessName",
    "Workstation",  # 4776
    "ProcessName",  # 4656, 4658, 4663, 4673, 4689, 4703…
    "CallerProcessName",  # 4798, 4799
    "Application",  # pare-feu 5156, 5157, 5158
    "SourceAddress",
    "DestAddress",
    "DestPort",
    "Direction",
    "ServiceFileName",  # 4697
    "TaskContentNew",  # 4702
    "TargetServerName",  # 4648
    "ObjectValueName",  # 4657
    "NewValue",
    "TargetName",  # 5379
    "Message",
)

# Bruit de collecte et métadonnées des datasets (nxlog, winlogbeat, Mordor) : jamais ajoutés par
# le repli. Les noms sont comparés tels quels (``ProcessID`` du collecteur ≠ ``ProcessId``).
NOISE = frozenset(
    {
        # en-tête de l'événement (déjà dans le contexte, ou sans valeur pour l'analyse)
        "Channel",
        "EventID",
        "Computer",
        "Hostname",
        "Provider_Name",
        "ProviderGuid",
        "SourceName",
        "EventRecordID",
        "RecordNumber",
        "SystemTime",
        "UtcTime",
        "TimeCreated",
        "EventTime",
        "EventReceivedTime",
        "Keywords",
        "Opcode",
        "OpcodeValue",
        "Version",
        "Level",
        "Task",
        "Category",
        "EventType",
        "Severity",
        "SeverityValue",
        "ActivityID",
        "RelatedActivityID",
        "ERROR_EVT_UNRESOLVED",
        # collecteur (nxlog) et compte du service de journalisation
        "ProcessID",
        "ThreadID",
        "ExecutionProcessID",
        "SourceModuleName",
        "SourceModuleType",
        "AccountName",
        "AccountType",
        "Domain",
        "UserID",
        # étiquette de détection de la configuration Sysmon (« technique_id=T1003… ») : un
        # titre de règle, jamais envoyé au LLM (anti-fuite, cadrage § 5.4)
        "RuleName",
        # métadonnées des datasets (Mordor : tags « mordorDataset », type « nxlog-mordor »…)
        "host",
        "port",
        "tags",
        "type",
        # winlogbeat
        "computer_name",
        "log_name",
        "source_name",
        "record_number",
        "event_id",
        "provider_guid",
        "process_id",
        "thread_id",
        "opcode",
        "task",
        "level",
        "version",
        "keywords",
        "message",
    }
)
NOISE_PREFIXES = ("@", "beat.")  # @timestamp, @version, @metadata.*, beat.*
_WHITELISTED = frozenset(WHITELIST)
_EMPTY = {"", "-"}


_SHA256 = re.compile(r"SHA256=[0-9A-Fa-f]+")


def reduce_call_trace(value: str) -> str:
    r"""Modules d'une pile d'appels, dédoublonnés dans l'ordre.

    ``C:\Windows\SYSTEM32\ntdll.dll+9d1e4|UNKNOWN(000001A2…)`` → ``ntdll.dll|UNKNOWN``.
    """
    modules: dict[str, str] = {}
    for frame in value.split("|"):
        module = re.split(r"[+(]", frame.strip(), maxsplit=1)[0].replace("/", "\\")
        module = module.rsplit("\\", 1)[-1]
        if module:
            modules.setdefault(module.lower(), module)
    return "|".join(modules.values())


def reduce_hashes(value: str) -> str:
    """``SHA1=…,MD5=…,SHA256=…`` → ``SHA256=…`` ; sans SHA256, la valeur d'origine."""
    match = _SHA256.search(value)
    return match.group(0) if match else value


# Champs réduits dans la vue compacte (budget, sélection v2).
REDUCERS: dict[str, Callable[[str], str]] = {
    "CallTrace": reduce_call_trace,
    "Hashes": reduce_hashes,
}


def _present(value: str | None) -> bool:
    return value is not None and value.strip() not in _EMPTY


def _is_noise(name: str) -> bool:
    # Le dernier segment compte aussi : ``event_data.RuleName`` (winlogbeat) = ``RuleName``.
    return name in NOISE or name.rsplit(".", 1)[-1] in NOISE or name.startswith(NOISE_PREFIXES)


def _truncate(value: str, max_chars: int) -> str:
    return value if len(value) <= max_chars else value[:max_chars] + TRUNCATION_MARK


def compact_event(
    event_ref: str,
    fields: dict[str, str],
    normalized: dict[str, str],
    *,
    value_max_chars: int,
    duplicates: int = 0,
    min_fields: int = 0,
    fallback_value_chars: int = 120,
) -> dict[str, str]:
    """Vue d'un événement pour le LLM.

    Args:
        event_ref: référence courte de l'événement dans le cas (``E017``).
        fields: champs Windows d'origine.
        normalized: champs ECS (horodatage, hôte, canal, EventID).
        value_max_chars: taille maximale d'une valeur avant troncature.
        duplicates: nombre d'événements similaires repliés dans celui-ci.
        min_fields: en dessous de ce nombre de champs de la liste blanche (hors ``Message``),
            les autres champs non vides, hors bruit, sont ajoutés (0 : jamais).
        fallback_value_chars: taille maximale d'une valeur ajoutée par ce repli.

    Returns:
        Un dictionnaire ordonné : ``ref``, contexte, champs de la liste blanche, champs du
        repli (ordre alphabétique), puis ``Message`` s'il est le seul contenu.
    """
    view = {"ref": event_ref}
    for key, source in (
        ("time", "@timestamp"),
        ("host", "host.name"),
        ("channel", "winlog.channel"),
        ("event_id", "event.code"),
    ):
        if normalized.get(source):
            view[key] = normalized[source]
    context = len(view)
    for name in WHITELIST:
        value = fields.get(name)
        if name != "Message" and _present(value):
            reducer = REDUCERS.get(name)
            view[name] = _truncate(reducer(value) if reducer else value, value_max_chars)
    if len(view) - context < min_fields:
        for name in sorted(fields):
            value = fields[name]
            if name in view or name in _WHITELISTED or not _present(value) or _is_noise(name):
                continue
            view[name] = _truncate(value, min(fallback_value_chars, value_max_chars))
    # Le texte « Message » répète les champs structurés (4624, 4672, 4662…) et consommait
    # l'essentiel du budget : il n'est gardé que s'il est le seul contenu de l'événement (D57).
    message = fields.get("Message")
    if len(view) == context and _present(message):
        view["Message"] = _truncate(message, value_max_chars)
    if duplicates:
        view["repeated"] = str(duplicates)
    return view


def compact_line(view: dict[str, str]) -> str:
    """Une vue en une ligne JSON compacte (les retours à la ligne des valeurs sont échappés)."""
    return json.dumps(view, ensure_ascii=False, separators=(",", ":"))
