"""Expected share of identities that an adversary with outside counts puts back on replacements."""
from __future__ import annotations

from collections import Counter, defaultdict

import prepared  # noqa: F401
from telemetry import Corpus, all_identities, is_ipv4, text
from treatments import MARK, TREATMENTS, apply

Counts = dict[str, Counter]


def occurrences(corpus: Corpus) -> Counts:
    """In how many records of each source the replacement of an identity can be seen."""
    treated = apply(next(t for t in TREATMENTS if t.name == "token_family"), corpus)
    counts: Counts = {}
    for family, records in treated.corpus.items():
        original = {mark: next(iter(values)) for mark, values in treated.origins[family].items()}
        counts[family] = Counter(
            original[mark] for record in records
            for mark in {m for field in record for m in MARK.findall(text(record, field))})
    return counts


def _expected(signature: dict[tuple[str, str], object], counts: Counts) -> dict[str, float]:
    """In a group of n identities that look alike, a random guess is right once on average."""
    groups: dict[object, list[int]] = defaultdict(list)
    for (family, value), seen in signature.items():
        groups[family, seen].append(counts[family][value])
    total = sum(sum(c.values()) for c in counts.values())
    return {"identities": round(len(groups) / len(signature), 4),
            "occurrences": round(sum(sum(g) / len(g) for g in groups.values()) / total, 4)}


def readable(treated: Corpus, counts: Counts) -> set[tuple[str, str]]:
    """Source identities still written as they were."""
    return {(f, v) for f, records in treated.items() for record in records
            for v in all_identities(record) if v in counts[f]}


def exact_knowledge(counts: Counts, exposed: set[tuple[str, str]] = frozenset()) -> dict[str, dict]:
    """`exposed` holds what the removal of five fields leaves readable."""
    pairs = [(f, v) for f, c in counts.items() for v in c]
    signatures = {
        "token_family": {(f, v): counts[f][v] for f, v in pairs},
        "token_global": {(f, v): tuple(counts[g][v] for g in counts) for f, v in pairs},
        "ip_24": {(f, v): v.rsplit(".", 1)[0] if is_ipv4(v) else v for f, v in pairs},
        "token_record": {(f, v): None for f, v in pairs},
        "all_removed": {(f, v): None for f, v in pairs},
        "core_removed": {(f, v): v if (f, v) in exposed else None for f, v in pairs},
        "candidate": {(f, v): v for f, v in pairs},
    }
    return {name: _expected(signature, counts) for name, signature in signatures.items()}


def _blocks(counter: Counter) -> dict[str, tuple[int, int]]:
    """Rank interval that each value may take when ties are broken at random."""
    blocks, start = {}, 0
    for count in sorted(set(counter.values()), reverse=True):
        tied = [v for v, n in counter.items() if n == count]
        blocks |= dict.fromkeys(tied, (start, start + len(tied)))
        start += len(tied)
    return blocks


def half_knowledge(corpus: Corpus) -> dict[str, float]:
    """Counts from one half of each source, attack on the other half by rank of frequency.

    The chance that two ranks coincide is computed exactly instead of drawn.
    """
    known = occurrences({f: r[::2] for f, r in corpus.items()})
    seen = occurrences({f: r[1::2] for f, r in corpus.items()})
    hits, covered = 0.0, 0.0
    for family in corpus:
        first, second = _blocks(known[family]), _blocks(seen[family])
        for value in first.keys() & second.keys():
            (a, b), (c, d) = first[value], second[value]
            chance = max(0, min(b, d) - max(a, c)) / ((b - a) * (d - c))
            hits += chance
            covered += chance * seen[family][value]
    return {"identities": round(hits / sum(map(len, seen.values())), 4),
            "occurrences": round(covered / sum(sum(c.values()) for c in seen.values()), 4)}
