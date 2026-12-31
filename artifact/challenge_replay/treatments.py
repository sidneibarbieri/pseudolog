"""Privacy treatments that differ in what they rewrite and how far a token stays stable."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable

from telemetry import (CORE_FIELDS, IDENTITY_FIELDS, Corpus, Record, address_matches,
                       is_ipv4, is_present, text)

REDACTED = "<removido>"
MARK = re.compile(r"id_[0-9a-f]{16}|rede_\d+\.\d+\.\d+")  # replacements inside free text
MIN_NAME_LENGTH = 5  # shorter account names collide with ordinary words in commands

Rewrite = Callable[[str, str, int], str]  # (value, family, record index) -> replacement


@dataclass(frozen=True)
class Treatment:
    name: str
    fields: tuple[str, ...]
    embedded: bool
    rewrite: Rewrite | None


@dataclass
class Treated:
    corpus: Corpus
    origins: dict[str, dict[str, set[str]]]  # family -> replacement -> original values


@lru_cache(maxsize=None)
def token(value: str, scope: str, key: bytes = b"") -> str:
    """The measurements use no secret, which changes no count; a release must pass a key."""
    digest = hmac.new(key + scope.encode(), value.encode(), hashlib.sha256).hexdigest()
    return f"id_{digest[:16]}"


def _network24(value: str, family: str, index: int) -> str:
    return "rede_" + value.rsplit(".", 1)[0] if is_ipv4(value) else value


@lru_cache(maxsize=None)
def prefix_preserving(value: str, scope: str, key: bytes = b"") -> str:
    """Xu et al. (2002): bit i is flipped by a keyed function of the bits before it."""
    bits = f"{int(ipaddress.ip_address(value)):032b}"
    flips = (hmac.new(key + scope.encode(), b"p" + bits[:i].encode(), hashlib.sha256).digest()[0] & 1
             for i in range(32))
    return str(ipaddress.ip_address(int("".join(str(int(b) ^ f) for b, f in zip(bits, flips)), 2)))


TREATMENTS = (
    Treatment("candidate", (), False, None),
    Treatment("core_removed", CORE_FIELDS, False, lambda v, f, i: REDACTED),
    Treatment("all_removed", IDENTITY_FIELDS, True, lambda v, f, i: REDACTED),
    Treatment("ip_24", IDENTITY_FIELDS, True, _network24),
    Treatment("token_record", IDENTITY_FIELDS, True, lambda v, f, i: token(v, f"{f}/{i}")),
    Treatment("token_family", IDENTITY_FIELDS, True, lambda v, f, i: token(v, f)),
    Treatment("token_global", IDENTITY_FIELDS, True, lambda v, f, i: token(v, "release")),
    Treatment("prefix", IDENTITY_FIELDS, True,
              lambda v, f, i: prefix_preserving(v, f) if is_ipv4(v) else token(v, f)),
    Treatment("ip_24_token", IDENTITY_FIELDS, True,
              lambda v, f, i: _network24(v, f, i) if is_ipv4(v) else token(v, f)),
)


def _family_names(records: list[Record], fields: tuple[str, ...]) -> re.Pattern[str] | None:
    names = {text(record, field) for record in records for field in fields}
    names = {n for n in names
             if is_present(n) and len(n) >= MIN_NAME_LENGTH and not is_ipv4(n)}
    if not names:
        return None
    ordered = sorted(names, key=len, reverse=True)
    return re.compile(r"(?<![\w.])(?:" + "|".join(map(re.escape, ordered)) + r")(?![\w])")


def apply(treatment: Treatment, corpus: Corpus) -> Treated:
    if treatment.rewrite is None:
        return Treated(corpus, {family: {} for family in corpus})
    treated, origins = {}, {}
    for family, records in corpus.items():
        rewriter = _FamilyRewriter(treatment, family, records)
        treated[family] = [rewriter.record(record, i) for i, record in enumerate(records)]
        origins[family] = rewriter.origins
    return Treated(treated, origins)


class _FamilyRewriter:
    """Rewrites one family and remembers which originals each replacement stands for."""

    def __init__(self, treatment: Treatment, family: str, records: list[Record]) -> None:
        self.treatment = treatment
        self.family = family
        self.names = _family_names(records, treatment.fields) if treatment.embedded else None
        self.origins: dict[str, set[str]] = defaultdict(set)

    def record(self, record: Record, index: int) -> Record:
        return {field: self._field(field, text(record, field), index) for field in record}

    def _field(self, field: str, value: str, index: int) -> str:
        if not is_present(value):
            return value
        if field in self.treatment.fields:
            return self._replace(value, index)
        return self._embedded(value, index) if self.treatment.embedded else value

    def _embedded(self, value: str, index: int) -> str:
        if self.names is not None:
            value = self.names.sub(lambda match: self._replace(match.group(), index), value)
        for match in reversed(address_matches(value)):  # by position: 10.0.0.1 opens 10.0.0.10
            value = value[:match.start()] + self._replace(match.group(), index) + value[match.end():]
        return value

    def _replace(self, value: str, index: int) -> str:
        replacement = self.treatment.rewrite(value, self.family, index)
        self.origins[replacement].add(value)
        return replacement
