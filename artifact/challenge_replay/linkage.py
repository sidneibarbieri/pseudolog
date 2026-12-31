"""Measure which identities each pair of sources shares and how far apart they were captured."""
from __future__ import annotations

import re
from collections import Counter
from itertools import combinations

from telemetry import (CORE_FIELDS, IDENTITY_FIELDS, Corpus, Record, all_identities, identities,
                       is_ipv4, start_time)

SECONDS_PER_DAY = 86400
SEPARATORS = re.compile(r"[\\/@\s]+")
MINIMUM_NAME = 4


def family_identities(records: list[Record]) -> set[str]:
    return set().union(*map(all_identities, records))


def capture_window(records: list[Record]) -> tuple[float, float] | None:
    times = [time for record in records if (time := start_time(record)) is not None]
    return (min(times), max(times)) if times else None


def relative_windows(corpus: Corpus) -> dict[str, list[float] | None]:
    """Start and end of each capture in days after the first one, so that no date is published."""
    windows = {family: capture_window(records) for family, records in corpus.items()}
    origin = min(w[0] for w in windows.values() if w)
    return {f: [round((t - origin) / 86400, 2) for t in w] if w else None for f, w in windows.items()}


def gap_days(a: tuple[float, float] | None, b: tuple[float, float] | None) -> float | None:
    """Days between two capture windows; 0 when they overlap; None without timestamps."""
    if a is None or b is None:
        return None
    return round(max(0.0, max(a[0], b[0]) - min(a[1], b[1])) / SECONDS_PER_DAY, 2)


def pair_matrix(corpus: Corpus) -> list[dict]:
    values = {family: family_identities(records) for family, records in corpus.items()}
    windows = {family: capture_window(records) for family, records in corpus.items()}
    return [{"a": a, "b": b, "shared": len(values[a] & values[b]),
             "smaller": min(len(values[a]), len(values[b])),
             "gap_days": gap_days(windows[a], windows[b])}
            for a, b in combinations(corpus, 2)]


def relaxed(value: str) -> set[str]:
    """Forms under which two sources could write one entity: network of an address, short names."""
    if is_ipv4(value):
        return {"net:" + value.rsplit(".", 1)[0]}
    parts = [part.split(".")[0] for part in SEPARATORS.split(value.lower())]
    return {part for part in parts if len(part) >= MINIMUM_NAME}


def relaxed_pairs(corpus: Corpus) -> list[dict]:
    """Repeat the pair count with short, case-free names and /24 networks instead of exact values."""
    forms = {family: set().union(*map(relaxed, family_identities(records)))
             for family, records in corpus.items()}
    result = []
    for a, b in combinations(corpus, 2):
        shared = forms[a] & forms[b]
        networks = sum(form.startswith("net:") for form in shared)
        result.append({"a": a, "b": b, "networks": networks, "names": len(shared) - networks})
    return result


def identity_summary(corpus: Corpus) -> dict:
    core, every, records_with = Counter(), Counter(), Counter()
    families: dict[str, set[str]] = {}
    for family, records in corpus.items():
        for record in records:
            core.update(identities(record, CORE_FIELDS))
            found = all_identities(record)
            every.update(found)
            records_with[family] += bool(found)
            for value in found:
                families.setdefault(value, set()).add(family)
    crossing = {value for value, seen in families.items() if len(seen) > 1}
    return {
        "core_identities": len(core),
        "identities": len(every),
        "addresses": sum(map(is_ipv4, every)),
        "in_one_record": sum(count == 1 for count in every.values()),
        "crossing": len(crossing),
        "crossing_addresses": sum(map(is_ipv4, crossing)),
        "records_touching_crossing": sum(
            bool(all_identities(record) & crossing)
            for records in corpus.values() for record in records),
        "records_with_identity": sum(records_with.values()),
    }


def split_control(corpus: Corpus) -> dict[str, dict[str, int]]:
    """Positive control: two interleaved halves of one source should share identities."""
    result = {}
    for family, records in corpus.items():
        even, odd = family_identities(records[::2]), family_identities(records[1::2])
        result[family] = {"shared": len(even & odd), "smaller": min(len(even), len(odd))}
    return result


def time_order(corpus: Corpus) -> dict[str, dict]:
    result = {}
    for family, records in corpus.items():
        times = [time for record in records if (time := start_time(record)) is not None]
        pairs = list(zip(times, times[1:]))
        result[family] = {
            "records": len(records), "with_time": len(times), "distinct_times": len(set(times)),
            "ascending": round(sum(a <= b for a, b in pairs) / len(pairs), 4) if pairs else None,
            "descending": round(sum(a >= b for a, b in pairs) / len(pairs), 4) if pairs else None,
        }
    return result
