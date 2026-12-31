"""Who is relinked, by kind of identity, and what a keyed network code gives without any address code."""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

import adversary
import families
import labels
import queries
from prepared import HERE
import run
from address_labels import add_labels, is_internal
from replay import load_challenges, score
from telemetry import IDENTITY_FIELDS, Corpus, is_ipv4, load_corpus
from treatments import TREATMENTS, Treated, Treatment, apply, token

SHOWN = ("token_family", "prefix", "all_removed")
View = dict[tuple[str, str], object]


def kind(value: str) -> str:
    if not is_ipv4(value):
        return "name"
    return "internal" if is_internal(value) else "external"


def by_kind(view: View, counts: adversary.Counts) -> dict[str, dict[str, float]]:
    """The attack guesses the most frequent identity of each group; the hit goes to its kind."""
    groups: dict[object, list[tuple[str, str]]] = defaultdict(list)
    for (source, value), seen in view.items():
        groups[source, seen].append((source, value))
    hits, covered = Counter(), Counter()
    for members in groups.values():
        source, best = max(members, key=lambda m: (counts[m[0]][m[1]], m))
        covered[kind(best)] += counts[source][best]
        for _, value in members:
            hits[kind(value)] += 1 / len(members)
    held, total = Counter(), Counter()
    for source, counter in counts.items():
        for value, seen in counter.items():
            held[kind(value)] += 1
            total[kind(value)] += seen
    return {k: {"identities": round(hits[k] / held[k], 4), "occurrences": round(covered[k] / total[k], 4),
                "size": held[k], "records": total[k]} for k in held}


def coded_networks(counts: adversary.Counts, flag: bool = False) -> View:
    """Each address becomes a code of its /24; what is seen is how often each code occurs.
    With the flag, the release also says whether the network is internal."""
    view: View = {}
    for source, counter in counts.items():
        sizes = Counter()
        for value, seen in counter.items():
            sizes[families.network(value)] += seen
        for value, seen in counter.items():
            view[source, value] = (
                (True, sizes[families.network(value)], flag and is_internal(value)) if is_ipv4(value)
                else (False, seen))
    return view


def coded_release(corpus: Corpus) -> Treated:
    """Addresses written as the keyed code of their network, with the internal flag beside them."""
    treated = apply(Treatment("coded", IDENTITY_FIELDS, True, lambda v, f, i: token(
        "net " + families.network(v) if is_ipv4(v) else v, f)), corpus)
    return Treated(add_labels(corpus, treated.corpus), treated.origins)


def flagged_prefixes(counts: adversary.Counts) -> View:
    """The prefix tree with the internal flag of every address written on its leaf."""
    view: View = {}
    for source, counter in counts.items():
        tree = adversary.prefix_views({v: (n, is_internal(v)) for v, n in counter.items() if is_ipv4(v)})
        view |= {(source, v): tree.get(v, n) for v, n in counter.items()}
    return view


def flagged_prefix_release(corpus: Corpus) -> Treated:
    treated = apply(next(t for t in TREATMENTS if t.name == "prefix"), corpus)
    return Treated(add_labels(corpus, treated.corpus), treated.origins)


def answered(corpus: Corpus, treated: Treated, challenges: list) -> dict:
    return {"outcomes": {c.id: [(o := score(treated, c)).verdict, o.candidates] for c in challenges},
            "queries": queries.summary(queries.kept(treated, queries.generate(corpus))),
            "families": families.summary(labels.kept(treated, corpus, families.generate(corpus)))}


def sizes(counts: adversary.Counts) -> dict[str, dict[str, int]]:
    return {source: dict(Counter(map(kind, counter))) for source, counter in counts.items()}


def study(corpus: Corpus, challenges: list) -> dict:
    counts = adversary.occurrences(corpus)
    views = {n: v for n, v in adversary.signatures(counts).items() if n in SHOWN}
    views["labels"] = labels.signatures(counts)["both"]
    return {"by_kind": {name: by_kind(view, counts) for name, view in views.items()},
            "by_source": sizes(counts),
            "coded_release": answered(corpus, coded_release(corpus), challenges),
            "prefix_and_flag_release": answered(corpus, flagged_prefix_release(corpus), challenges),
            "prefix_and_flag": adversary.expected(flagged_prefixes(counts), counts),
            "coded_network": adversary.expected(coded_networks(counts), counts),
            "coded_network_and_flag": adversary.expected(coded_networks(counts, flag=True), counts)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--telemetry", type=Path, default=run.TELEMETRY)
    parser.add_argument("--challenges", type=Path, default=run.HERE / "challenges.private.json")
    parser.add_argument("--output", type=Path, default=HERE / "kinds.json")
    args = parser.parse_args()
    report = study(load_corpus(args.telemetry), load_challenges(args.challenges))
    args.output.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
    print(f"kinds in {args.output}")


if __name__ == "__main__":
    main()
