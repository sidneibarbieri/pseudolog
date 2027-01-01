"""The adversary who also knows in which fields each identity is written (PROTOCOL-8, amendment 1).

One unit for every release: an occurrence is drawn, the adversary sees what the release shows of it and
names one identity. Naming the likeliest identity of each view is the best that this knowledge allows."""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Callable, Hashable

import adversary
import families
from address_labels import is_internal
from prepared import HERE
import run
from telemetry import Corpus, is_ipv4, load_corpus, text
from treatments import MARK, TREATMENTS, apply

Key = tuple[str, str]                       # (source, identity)
Places = dict[Key, Counter]                 # identity -> set of fields -> records
Views = dict[str, dict[Key, Hashable]]


def places(corpus: Corpus) -> Places:
    """In how many records each identity is seen in each set of fields."""
    treated = apply(next(t for t in TREATMENTS if t.name == "token_family"), corpus)
    found: Places = defaultdict(Counter)
    for source, records in treated.corpus.items():
        original = {mark: next(iter(values)) for mark, values in treated.origins[source].items()}
        for record in records:
            fields: dict[str, set[str]] = defaultdict(set)
            for field in record:
                for mark in MARK.findall(text(record, field)):
                    fields[original[mark]].add(field)
            for value, where in fields.items():
                found[source, value][frozenset(where)] += 1
    return dict(found)


def frozen(counter: Counter) -> Hashable:
    return frozenset(counter.items())


def views(where: Places, readable: set[Key] = frozenset(), shared: set[str] = frozenset()) -> Views:
    """What each release shows of an identity; values in `shared` have one code in all sources."""
    own = {k: (is_ipv4(k[1]), frozen(c)) for k, c in where.items()}
    unmarked = {k: is_ipv4(k[1]) for k in where}
    sources = sorted({s for s, _ in where})
    everywhere = {v: tuple(own.get((s, v)) for s in sources) for _, v in where}
    network = {k: (k[0], families.network(k[1])) for k in where if is_ipv4(k[1])}
    members: dict[Key, list[Key]] = defaultdict(list)
    for k, n in network.items():
        members[n].append(k)
    near = {n: frozenset(Counter(own[k] for k in ks).items()) for n, ks in members.items()}
    summed = {n: frozen(sum((where[k] for k in ks), Counter())) for n, ks in members.items()}
    tree = {(s, v): view for s in sources for v, view in adversary.prefix_views(
        {v: own[s, v] for source, v in network if source == s}).items()}
    def release(on_address: Callable[[Key], Hashable], on_name: Callable[[Key], Hashable]) -> dict:
        return {k: on_address(k) if k in network else on_name(k) for k in where}
    return {
        "candidate": {k: k[1] for k in where},
        "token_global": {k: everywhere[k[1]] for k in where},
        "token_field": {k: everywhere[k[1]] if k[1] in shared else own[k] for k in where},
        "token_family": own,
        "labels": release(lambda k: (own[k], is_internal(k[1]), near[network[k]]), own.get),
        "prefix": release(tree.get, own.get),
        "coded": release(lambda k: (summed[network[k]], is_internal(k[1])), own.get),
        "ip_24_token": release(network.get, own.get),
        "ip_24": release(network.get, lambda k: k[1]),
        "token_record": unmarked,
        "core_removed": {k: k[1] if k in readable else is_ipv4(k[1]) for k in where},
        "all_removed": unmarked}


def named(view: dict[Key, Hashable], where: Places, by_identity: bool = False,
          answer: Callable[[str], object] = str) -> float:
    """Chance of a right name for an occurrence drawn at random, or for an identity drawn at random."""
    groups: dict[Hashable, Counter] = defaultdict(Counter)
    for (source, value), found in where.items():
        whole = sum(found.values()) if by_identity else 1
        for fields, n in found.items():
            groups[source, view[source, value], fields][answer(value)] += n / whole
    total = sum(sum(g.values()) for g in groups.values())
    return sum(max(g.values()) for g in groups.values()) / total if total else 0.0


def exposure(corpus: Corpus, shared: set[str] = frozenset()) -> dict[str, dict[str, float]]:
    where = places(corpus)
    counts = {s: Counter({v: sum(c.values()) for (f, v), c in where.items() if f == s}) for s in corpus}
    core = apply(next(t for t in TREATMENTS if t.name == "core_removed"), corpus)
    shown = views(where, adversary.readable(core.corpus, counts), shared)
    addresses = {k: c for k, c in where.items() if is_ipv4(k[1])}
    return {name: {"identities": round(named(view, where, by_identity=True), 4),
                   "occurrences": round(named(view, where), 4),
                   "network": round(named(view, addresses, answer=families.network), 4)}
            for name, view in shown.items()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--telemetry", type=Path, default=run.TELEMETRY)
    parser.add_argument("--output", type=Path, default=HERE / "by_field.json")
    args = parser.parse_args()
    args.output.write_text(json.dumps(exposure(load_corpus(args.telemetry)), indent=1) + "\n", "utf-8")
    print(f"exposure by field in {args.output}")


if __name__ == "__main__":
    main()
