"""Generate every query allowed by the protocol and count which answers each treatment keeps."""
from __future__ import annotations

import random
from collections import Counter, defaultdict
from dataclasses import dataclass

import prepared  # noqa: F401  (adds the study modules to the path)
from telemetry import IDENTITY_FIELDS, Corpus, Record, is_present, start_time, text
from treatments import REDACTED, Treated

OPERATIONS = ("distinct", "count", "top", "once", "first", "last")
TOP_VALUES, MIN_RECORDS, MIN_IDENTITIES, RESAMPLES = 10, 10, 2, 2000


@dataclass(frozen=True)
class Query:
    family: str
    select: str
    where: tuple[str, str] | None
    operation: str


def answer(values: list[str], times: list[float | None], operation: str) -> frozenset[str] | int:
    counts = Counter(v for v in values if is_present(v))
    if operation == "distinct":
        return frozenset(counts)
    if operation == "count":
        return len(counts)
    if operation == "top":
        peak = max(counts.values(), default=0)
        return frozenset(v for v, n in counts.items() if n == peak)
    if operation == "once":
        return frozenset(v for v, n in counts.items() if n == 1)
    known = [t for t in times if t is not None]
    edge = (min if operation == "first" else max)(known) if known else None
    return frozenset(v for v, t in zip(values, times) if t == edge and t is not None and is_present(v))


def fields_of(records: list[Record]) -> list[str]:
    """Every field of the source, even one that only some records have."""
    return list(dict.fromkeys(field for record in records for field in record))


def filters(records: list[Record]) -> list[tuple[str, str] | None]:
    chosen: list[tuple[str, str] | None] = [None]
    for field in fields_of(records):
        if field in IDENTITY_FIELDS or "Time" in field:
            continue
        counts = Counter(v for r in records if is_present(v := text(r, field)))
        ordered = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
        chosen += [(field, value) for value, count in ordered[:TOP_VALUES] if count >= MIN_RECORDS]
    return chosen


def select(records: list[Record], where: tuple[str, str] | None) -> list[Record]:
    return [r for r in records if where is None or text(r, where[0]) == where[1]]


def generate(corpus: Corpus) -> dict[Query, frozenset[str] | int]:
    """Queries with their answer on the input."""
    result = {}
    for family, records in corpus.items():
        timed = len({t for r in records if (t := start_time(r)) is not None}) > 1
        operations = OPERATIONS if timed else OPERATIONS[:4]
        for where in filters(records):
            chosen = select(records, where)
            if len(chosen) < MIN_RECORDS:
                continue
            times = [start_time(r) for r in chosen]
            for field in (f for f in fields_of(records) if f in IDENTITY_FIELDS):
                values = [text(r, field) for r in chosen]
                if len({v for v in values if is_present(v)}) < MIN_IDENTITIES:
                    continue
                for operation in operations:
                    if expected := answer(values, times, operation):
                        result[Query(family, field, where, operation)] = expected
    return result


def kept(treated: Treated, queries: dict[Query, frozenset[str] | int]) -> dict[Query, bool]:
    cache: dict[tuple, tuple] = {}
    result = {}
    for query, expected in queries.items():
        key = (query.family, query.where)
        if key not in cache:
            chosen = select(treated.corpus[query.family], query.where)
            cache[key] = chosen, [start_time(r) for r in chosen]
        chosen, times = cache[key]
        found = answer([text(r, query.select) for r in chosen], times, query.operation)
        if isinstance(found, frozenset):
            found = _restore(found, treated.origins[query.family])
        result[query] = found == expected
    return result


def _restore(found: frozenset[str], origins: dict[str, set[str]]) -> frozenset[str] | None:
    originals = [{value} if value not in origins else origins[value] for value in found]
    if REDACTED in found or any(len(o) != 1 for o in originals):
        return None
    restored = frozenset(next(iter(o)) for o in originals)
    return restored if len(restored) == len(found) else None


def interval(groups: list[list[bool]]) -> list[float]:
    """95% interval of the share kept, resampling whole groups of (source, field read)."""
    rng, blocks = random.Random(0), [(sum(g), len(g)) for g in groups]
    rates = []
    for _ in range(RESAMPLES):
        drawn = rng.choices(blocks, k=len(blocks))
        rates.append(sum(k for k, _ in drawn) / sum(n for _, n in drawn))
    rates.sort()
    return [round(rates[int(RESAMPLES * q)], 4) for q in (0.025, 0.975)]


def summary(outcome: dict[Query, bool]) -> dict:
    groups: dict[tuple[str, str], list[bool]] = defaultdict(list)
    families = defaultdict(list)
    operations: dict[str, dict] = {o: defaultdict(list) for o in OPERATIONS}
    for query, ok in outcome.items():
        groups[query.family, query.select].append(ok)
        families[query.family].append(ok)
        operations[query.operation][query.family, query.select].append(ok)
    by_operation = {o: [sum(map(sum, g.values())), sum(map(len, g.values()))]
                    for o, g in operations.items()}
    return {"queries": len(outcome), "kept": sum(outcome.values()), "groups": len(groups),
            "interval": interval(list(groups.values())),
            "by_family": {f: [sum(v), len(v)] for f, v in families.items()},
            "by_operation": by_operation,
            "interval_by_operation": {o: interval(list(g.values()))
                                      for o, g in operations.items() if g}}
