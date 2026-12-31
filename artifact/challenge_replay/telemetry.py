"""Load the eight telemetry families and locate the identities they carry."""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime
from functools import lru_cache
from pathlib import Path

Record = dict[str, object]
Corpus = dict[str, list[Record]]

FAMILIES = {
    "firewall": "firewall.json",
    "directory": "directory.json",
    "waf": "waf.json",
    "edr": "edr.json",
    "ips": "ips.json",
    "files": "files.json",
    "utm": "utm.json",
    "linux": "linux.json",
}
# The five host, address and account fields of the earlier release audit.
CORE_FIELDS = ("Source IP", "Destination IP", "Username", "Account Name (custom)",
               "Machine Identifier (custom)")
# Fields that also name a host, device, domain or address but were not audited.
EXTRA_FIELDS = ("Log Source", "User Domain (custom)", "Source Asset Name",
                "MasterSrcMAC (custom)", "F5_Host (custom)", "URL (custom)",
                "Fortinet Device Name (custom)")
IDENTITY_FIELDS = CORE_FIELDS + EXTRA_FIELDS
PLACEHOLDERS = {"", "-", "n/a", "null", "none"}
IPV4 = re.compile(r"(?<!\d)(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
# "Chrome/109.0.0.0", "rv:109.0.0.0" and "InstallerV1.2.3.4" name versions; "tcp/10.0.0.7" and
# "https://host/path/10.0.0.7" do not.
VERSION_PREFIX = re.compile(r"(?:rv:|[A-Za-z_]|(?<![A-Za-z/])(?!(?i:tcp|udp|icmp|ip)/)[A-Za-z]+/)$")
TIME_FORMATS = ("%b %d, %Y, %I:%M:%S %p", "%b %d, %Y, %H:%M:%S")


def load_corpus(root: Path) -> Corpus:
    return {family: json.loads((root / name).read_text(encoding="utf-8"))
            for family, name in FAMILIES.items()}


def text(record: Record, field: str) -> str:
    value = record.get(field)
    return "" if value is None else str(value).strip()


def is_present(value: str) -> bool:
    return value.lower() not in PLACEHOLDERS


@lru_cache(maxsize=None)
def is_ipv4(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


def address_matches(value: str) -> list[re.Match[str]]:
    """Addresses in free text, leaving out software versions that have the same shape."""
    if value.count(".") < 3:
        return []
    return [match for match in IPV4.finditer(value)
            if is_ipv4(match.group()) and not VERSION_PREFIX.search(value[:match.start()])]


def addresses_in(value: str) -> list[str]:
    return [match.group() for match in address_matches(value)]


def identities(record: Record, fields: tuple[str, ...] = IDENTITY_FIELDS) -> set[str]:
    """Identity values held in identity fields."""
    return {text(record, field) for field in fields if is_present(text(record, field))}


def all_identities(record: Record) -> set[str]:
    """Identity-field values plus every IPv4 address embedded in any field."""
    found = identities(record)
    for field in record:
        found.update(addresses_in(text(record, field)))
    return found


def start_time(record: Record) -> float | None:
    return _parse_time(text(record, "Start Time"))


@lru_cache(maxsize=None)
def _parse_time(value: str) -> float | None:
    if not is_present(value):
        return None
    for time_format in TIME_FORMATS:
        try:
            return datetime.strptime(value, time_format).timestamp()
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return float(value)
