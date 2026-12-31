"""Expected share of identities that an adversary with outside counts puts back on replacements."""
from __future__ import annotations

import ipaddress
import random
from collections import Counter, defaultdict

import prepared  # noqa: F401
from telemetry import Corpus, all_identities, is_ipv4, text
from treatments import MARK, TREATMENTS, apply

Counts = dict[str, Counter]
Part = tuple[float, float, float, float]  # identities right, identities, occurrences right, all
RESAMPLES, DRAWS, KNOWN = 2000, 200, (10, 25, 50, 75, 100)


def occurrences(corpus: Corpus) -> Counts:
    """In how many records of each source the replacement of an identity can be seen."""
    return {f: Counter(v for found in records for v in found)
            for f, records in _record_marks(corpus).items()}


def _record_marks(corpus: Corpus) -> dict[str, list[set[str]]]:
    """The identities whose replacement can be seen in each record."""
    treated = apply(next(t for t in TREATMENTS if t.name == "token_family"), corpus)
    marks = {}
    for family, records in treated.corpus.items():
        original = {mark: next(iter(values)) for mark, values in treated.origins[family].items()}
        marks[family] = [{original[m] for field in record for m in MARK.findall(text(record, field))}
                         for record in records]
    return marks


def expected(signature: dict[tuple[str, str], object], counts: Counts) -> dict:
    """No guess beats one identity per group that looks alike, nor the most frequent one in it."""
    parts = _by_source(signature, counts)
    return _share(list(parts.values())) | {
        "interval": _interval(list(parts.values())),
        "by_source": {family: _share([part]) for family, part in parts.items()}}


def _share(parts: list[Part]) -> dict[str, float]:
    hits, size, covered, total = map(sum, zip(*parts))
    return {"identities": round(hits / size, 4), "occurrences": round(covered / total, 4)}


def _interval(parts: list[Part]) -> dict[str, list[float]]:
    """95% interval, resampling whole sources."""
    rng = random.Random(0)
    drawn = [_share(rng.choices(parts, k=len(parts))) for _ in range(RESAMPLES)]
    return {name: [sorted(d[name] for d in drawn)[int(RESAMPLES * q)] for q in (0.025, 0.975)]
            for name in ("identities", "occurrences")}


def difference(first: dict, second: dict, counts: Counts) -> dict[str, object]:
    """Paired difference in occurrences relinked, with a 95% interval over whole sources."""
    pairs = list(zip(_by_source(first, counts).values(), _by_source(second, counts).values()))
    rng, drawn = random.Random(0), []
    for sample in [pairs] + [rng.choices(pairs, k=len(pairs)) for _ in range(RESAMPLES)]:
        one, other = (_share(list(side))["occurrences"] for side in zip(*sample))
        drawn.append(round(one - other, 4))
    ranked = sorted(drawn[1:])
    return {"occurrences": drawn[0], "interval": [ranked[int(RESAMPLES * q)] for q in (0.025, 0.975)]}


def _by_source(signature: dict[tuple[str, str], object], counts: Counts) -> dict[str, Part]:
    groups: dict[object, list[int]] = defaultdict(list)
    for (family, value), seen in signature.items():
        groups[family, seen].append(counts[family][value])
    return {f: (sum(g == f for g, _ in groups), len(c),
                sum(max(g) for (source, _), g in groups.items() if source == f),
                sum(c.values())) for f, c in counts.items()}


def readable(treated: Corpus, counts: Counts) -> set[tuple[str, str]]:
    """Source identities still written as they were."""
    return {(f, v) for f, records in treated.items() for record in records
            for v in all_identities(record) if v in counts[f]}


def prefix_views(addresses: Counter) -> dict[str, tuple]:
    """The prefix tree as seen from each address: the sibling subtree at every level, with counts.

    Two addresses get the same view exactly when some prefix-preserving map swaps them."""
    names: dict[object, int] = {}
    level = {int(ipaddress.ip_address(v)): names.setdefault((n,), len(names))
             for v, n in addresses.items()}
    views: dict[int, list] = {b: [n] for b, n in level.items()}
    for depth in range(32):
        siblings = {b >> depth: level.get((b >> depth) ^ 1) for b in views}
        for b, view in views.items():
            view.append(siblings[b >> depth])
        halves = defaultdict(list)
        for b, name in level.items():
            halves[b >> 1].append(name)
        level = {b: names.setdefault(("node", *sorted(h)), len(names)) for b, h in halves.items()}
    return {str(ipaddress.ip_address(b)): tuple(view) for b, view in views.items()}


def signatures(counts: Counts, exposed: set[tuple[str, str]] = frozenset()) -> dict[str, dict]:
    """What each treatment leaves in sight; the field already tells an address from a name."""
    pairs = [(f, v) for f, c in counts.items() for v in c]
    shapes = {f: prefix_views(Counter({v: n for v, n in c.items() if is_ipv4(v)}))
              for f, c in counts.items()}
    return {
        "token_family": {(f, v): (is_ipv4(v), counts[f][v]) for f, v in pairs},
        "token_global": {(f, v): (is_ipv4(v), *(counts[g][v] for g in counts)) for f, v in pairs},
        "prefix": {(f, v): shapes[f].get(v, counts[f][v]) for f, v in pairs},
        "ip_24": {(f, v): v.rsplit(".", 1)[0] if is_ipv4(v) else v for f, v in pairs},
        "ip_24_token": {(f, v): v.rsplit(".", 1)[0] if is_ipv4(v) else counts[f][v]
                        for f, v in pairs},
        "token_record": {(f, v): is_ipv4(v) for f, v in pairs},
        "all_removed": {(f, v): is_ipv4(v) for f, v in pairs},
        "core_removed": {(f, v): v if (f, v) in exposed else is_ipv4(v) for f, v in pairs},
        "candidate": {(f, v): v for f, v in pairs},
    }


def exact_knowledge(counts: Counts, exposed: set[tuple[str, str]] = frozenset()) -> dict[str, dict]:
    """`exposed` holds what the removal of five fields leaves readable."""
    return {name: expected(signature, counts) for name, signature in signatures(counts, exposed).items()}


def _blocks(counter: Counter) -> dict[str, tuple[int, int]]:
    """Rank interval that each value may take when ties are broken at random."""
    blocks, start = {}, 0
    for count in sorted(set(counter.values()), reverse=True):
        tied = [v for v, n in counter.items() if n == count]
        blocks |= dict.fromkeys(tied, (start, start + len(tied)))
        start += len(tied)
    return blocks


def _rank_attack(known: Counter, seen: Counter) -> Part:
    """Addresses and names are matched apart, because the field tells one from the other."""
    parts = [_match_ranks(*(Counter({v: n for v, n in counts.items() if is_ipv4(v) == address})
                            for counts in (known, seen))) for address in (True, False)]
    return tuple(map(sum, zip(*parts)))


def _match_ranks(known: Counter, seen: Counter) -> Part:
    """Match by rank of frequency; the chance that two ranks coincide is computed, not drawn."""
    first, second = _blocks(known), _blocks(seen)
    hits, covered = 0.0, 0.0
    for value in first.keys() & second.keys():
        (a, b), (c, d) = first[value], second[value]
        chance = max(0, min(b, d) - max(a, c)) / ((b - a) * (d - c))
        hits += chance
        covered += chance * seen[value]
    return hits, len(seen), covered, sum(seen.values())


def half_knowledge(corpus: Corpus) -> dict[str, float]:
    """Counts from one half of each source, attack on the other half."""
    known = occurrences({f: r[::2] for f, r in corpus.items()})
    seen = occurrences({f: r[1::2] for f, r in corpus.items()})
    return _share([_rank_attack(known[f], seen[f]) for f in corpus])


def partial_knowledge(corpus: Corpus) -> dict[str, dict]:
    """Counts from a random share of the records, attack on the whole release."""
    marks = _record_marks(corpus)
    whole = {f: Counter(v for found in r for v in found) for f, r in marks.items()}
    curve = {}
    for percent in KNOWN:
        rng, totals = random.Random(percent), defaultdict(list)
        for _ in range(1 if percent == 100 else DRAWS):
            for f, records in marks.items():
                drawn = rng.sample(records, round(len(records) * percent / 100))
                totals[f].append(_rank_attack(Counter(v for found in drawn for v in found), whole[f]))
        parts = {f: tuple(sum(x) / len(x) for x in zip(*found)) for f, found in totals.items()}
        curve[str(percent)] = _share(list(parts.values())) | {
            "interval": _interval(list(parts.values()))}
    return curve
