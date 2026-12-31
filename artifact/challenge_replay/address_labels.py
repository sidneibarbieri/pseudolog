"""Fields that say one thing about an address, published beside its replacement."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress

from telemetry import IDENTITY_FIELDS, Corpus, Record, is_ipv4, text

NETWORK, INTERNAL = ".network", ".internal"  # suffixes of the new fields
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def network_code(address: str, scope: str, key: bytes = b"") -> str:
    """The same code for two addresses of one /24, with the network itself out of sight."""
    prefix = address.rsplit(".", 1)[0]
    digest = hmac.new(key + b"network/" + scope.encode(), prefix.encode(), hashlib.sha256).hexdigest()
    return f"net_{digest[:16]}"


def is_internal(address: str) -> bool:
    return any(ipaddress.ip_address(address) in network for network in PRIVATE)


def add_labels(original: Corpus, treated: Corpus, key: bytes = b"",
               fields: tuple[str, ...] = IDENTITY_FIELDS) -> Corpus:
    return {source: [_labelled(old, new, source, key, fields)
                     for old, new in zip(original[source], records, strict=True)]
            for source, records in treated.items()}


def _labelled(old: Record, new: Record, source: str, key: bytes, fields: tuple[str, ...]) -> Record:
    addresses = {f: text(old, f) for f in fields if f in old and is_ipv4(text(old, f))}
    if clash := {f + s for f in addresses for s in (NETWORK, INTERNAL)} & old.keys():
        raise ValueError(f"the export already has the fields {sorted(clash)}")
    networks = {f + NETWORK: network_code(a, source, key) for f, a in addresses.items()}
    sides = {f + INTERNAL: "yes" if is_internal(a) else "no" for f, a in addresses.items()}
    return new | networks | sides
