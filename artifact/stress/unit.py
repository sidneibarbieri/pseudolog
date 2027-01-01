"""One unit for every exposure figure: the adversary sees one occurrence and names what it stands for."""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

import adversary
import families
import kinds
import labels
from prepared import HERE
import run
from telemetry import Corpus, is_ipv4, load_corpus
from treatments import TREATMENTS, apply

FLOOR = "all_removed"
PAIRS = (("token_family", FLOOR), ("labels", "token_family"), ("prefix", "token_family"),
         ("prefix", "labels"), ("coded", "token_family"), ("token_global", "token_family"))


def views_of(corpus: Corpus, counts: adversary.Counts) -> dict[str, kinds.View]:
    core = apply(next(t for t in TREATMENTS if t.name == "core_removed"), corpus)
    return (adversary.signatures(counts, adversary.readable(core.corpus, counts))
            | {"labels": labels.signatures(counts)["both"],
               "coded": kinds.coded_networks(counts, flag=True),
               "prefix_flag": kinds.flagged_prefixes(counts)})


def network_named(view: kinds.View, counts: adversary.Counts) -> float:
    """Share of the address occurrences whose /24 network the best guess names."""
    groups: dict[object, Counter] = defaultdict(Counter)
    for (source, value), seen in view.items():
        if is_ipv4(value):
            groups[source, seen][families.network(value)] += counts[source][value]
    total = sum(sum(found.values()) for found in groups.values())
    return round(sum(max(found.values()) for found in groups.values()) / total, 4)


def readable_share(view: kinds.View, counts: adversary.Counts) -> float:
    """Occurrences that stand as written in the release, which need no guess."""
    total = sum(sum(c.values()) for c in counts.values())
    return round(sum(counts[f][v] for (f, v), seen in view.items() if seen == v) / total, 4)


def paired(views: dict[str, kinds.View], counts: adversary.Counts) -> dict[str, dict]:
    """Each difference by source, and its range when one source at a time is left out."""
    found = {}
    for a, b in PAIRS:
        by_source = {f: adversary.difference({k: v for k, v in views[a].items() if k[0] == f},
                                             {k: v for k, v in views[b].items() if k[0] == f},
                                             {f: counts[f]})["occurrences"] for f in counts}
        without = {f: total_difference(views[a], views[b], {g: c for g, c in counts.items() if g != f})
                   for f in counts}
        found[f"{a} - {b}"] = {"all": total_difference(views[a], views[b], counts),
                               "by_source": by_source, "leaving_out": without}
    return found


def total_difference(first: kinds.View, second: kinds.View, counts: adversary.Counts) -> float:
    one, other = ({k: v for k, v in view.items() if k[0] in counts} for view in (first, second))
    return round(adversary.expected(one, counts)["occurrences"]
                 - adversary.expected(other, counts)["occurrences"], 4)


def measures(corpus: Corpus, counts: adversary.Counts) -> dict[str, object]:
    views = views_of(corpus, counts)
    floor = adversary.expected(views[FLOOR], counts)["occurrences"]
    table = {}
    for name, view in views.items():
        total = adversary.expected(view, counts)
        table[name] = {"identities": total["identities"], "occurrences": total["occurrences"],
                       "added": round(total["occurrences"] - floor, 4),
                       "readable": readable_share(view, counts), "network": network_named(view, counts)}
    return {"floor": floor, "releases": table, "paired": paired(views, counts)}


def unresolved(outcomes: dict[str, dict]) -> dict[str, object]:
    """The challenges that the input does not resolve, and what each treatment changes in all of them."""
    base = outcomes["candidate"]
    return {"verdicts": dict(Counter(verdict for verdict, _ in base.values())),
            "changed_of_all": {name: sum(found[c] != base[c] for c in base)
                               for name, found in outcomes.items()}}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--telemetry", type=Path, default=run.TELEMETRY)
    parser.add_argument("--output", type=Path, default=HERE / "unit.json")
    args = parser.parse_args()
    corpus = load_corpus(args.telemetry)
    replayed = json.loads((HERE.parent / "challenge_replay/results.json").read_text("utf-8"))["treatments"]
    report = measures(corpus, adversary.occurrences(corpus)) | {
        "challenges": unresolved({n: t["outcomes"] for n, t in replayed.items()})}
    args.output.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
    print(f"unit in {args.output}")


if __name__ == "__main__":
    main()
