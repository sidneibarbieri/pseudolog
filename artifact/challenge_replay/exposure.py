"""Count what each treatment leaves readable and which links it keeps."""
from __future__ import annotations

import re
from collections import Counter

from linkage import family_identities
from telemetry import (IDENTITY_FIELDS, Corpus, Record, addresses_in, all_identities, is_ipv4,
                       is_present, text)
from treatments import MARK, REDACTED, Treated

# Independent screen: the treatments never use this rule to find identities.
USER_DIRECTORY = re.compile(r"(?:/home/|/Users/|[A-Za-z]:\\Users\\)([^\s/\\]+)", re.I)
SHARED_DIRECTORIES = {"public", "default", "all"}


def original_identities(corpus: Corpus) -> set[str]:
    return set().union(*map(family_identities, corpus.values()))


def readable_identities(treated: Treated, originals: set[str]) -> dict[str, int]:
    """Original identities still readable, as a whole field value or an embedded address.

    A replacement that happens to spell another address of the study is not a readable identity.
    """
    values: set[str] = set()
    records_exposed = 0
    for family, records in treated.corpus.items():
        replaced = {mark for mark, o in treated.origins[family].items() if o != {mark}}
        for record in records:
            found = (all_identities(record) & originals) - replaced
            values |= found
            records_exposed += bool(found)
    return {"values": len(values), "records": records_exposed}


def entity_links(treated: Treated) -> dict[str, int]:
    """Replacements that recur within a source and across sources, one entity each."""
    within, seen = 0, {}
    for family, records in treated.corpus.items():
        counts = Counter(value for record in records for value in _marks(record))
        origins = treated.origins[family]
        for value, count in counts.items():
            entity = origins.get(value, {value})
            if len(entity) != 1 or value == REDACTED:
                continue
            within += count > 1
            seen.setdefault(value, {})[family] = next(iter(entity))
    across = sum(len(by_family) > 1 and len(set(by_family.values())) == 1
                 for by_family in seen.values())
    return {"recurring_within": within, "recurring_across": across}


def _marks(record: Record) -> set[str]:
    """Identity marks of a treated record: field values, addresses and embedded tokens."""
    marks = {text(record, f) for f in IDENTITY_FIELDS if is_present(text(record, f))}
    for field in record:
        value = text(record, field)
        marks.update(addresses_in(value))
        marks.update(MARK.findall(value))
    return marks


def networks(corpus: Corpus) -> dict[str, int]:
    addresses = {value for value in original_identities(corpus) if is_ipv4(value)}
    return {"addresses": len(addresses),
            "networks_24": len({value.rsplit(".", 1)[0] for value in addresses})}


def personal_directories(corpus: Corpus) -> int:
    """Records that still show the name of a personal directory."""
    return sum(any(names_a_person(name) for name in USER_DIRECTORY.findall(
                   "\n".join(text(record, field) for field in record)))
               for records in corpus.values() for record in records)


def names_a_person(directory: str) -> bool:
    treated = MARK.fullmatch(directory) or directory == REDACTED
    return not treated and directory.lower() not in SHARED_DIRECTORIES


def unique_frequency(corpus: Corpus) -> int:
    """Identities singled out inside their source by how often they occur."""
    total = 0
    for records in corpus.values():
        counts = Counter(value for record in records for value in all_identities(record))
        frequencies = Counter(counts.values())
        total += sum(frequencies[count] == 1 for count in counts.values())
    return total
