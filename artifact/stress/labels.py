"""What two labels beside each replacement give the analyst and the adversary, instead of a prefix."""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

import adversary
import families
import queries
from prepared import HERE
import exposure
import run
from address_labels import INTERNAL, NETWORK, add_labels, is_internal
from replay import load_challenges, score
from telemetry import IDENTITY_FIELDS, Corpus, is_ipv4, load_corpus, text
from treatments import TREATMENTS, Treated, apply

PAIRS = (("prefix", "token_family"), ("labels", "token_family"), ("prefix", "labels"),
         ("token_family", "ip_24_token"), ("labels", "ip_24_token"), ("token_family", "all_removed"))
LABEL_OF = {"network": NETWORK, "internal": INTERNAL}


def labelled(corpus: Corpus) -> Treated:
    treated = apply(next(t for t in TREATMENTS if t.name == "token_family"), corpus)
    return Treated(add_labels(corpus, treated.corpus), treated.origins)


def answer(treated: Treated, question: families.Question) -> tuple[int, ...]:
    """Records whose label is the one of the starting address, or that are internal."""
    records = treated.corpus[question.source]
    field = question.field + LABEL_OF[question.family]
    wanted = "yes" if question.family == "internal" else text(records[question.start], field)
    return tuple(i for i, r in enumerate(records) if text(r, field) == wanted
                 and (question.where is None or text(r, question.where[0]) == question.where[1]))


def kept(treated: Treated, corpus: Corpus, asked: dict) -> dict:
    outcome = families.kept(treated, corpus, asked)
    return outcome | {q: answer(treated, q) == expected for q, expected in asked.items()
                      if q.family in LABEL_OF}


def measures(corpus: Corpus, challenges: list) -> dict:
    """The measurements that every other treatment receives."""
    treated = labelled(corpus)
    known = exposure.original_identities(corpus)
    return {
        "outcomes": {c.id: [(o := score(treated, c)).verdict, o.candidates] for c in challenges},
        "queries": queries.summary(queries.kept(treated, queries.generate(corpus))),
        "families": families.summary(kept(treated, corpus, families.generate(corpus))),
        "readable": exposure.readable_identities(treated, known),
        "directories": exposure.personal_directories(treated.corpus),
        "links": exposure.entity_links(treated)}


def neighbours(counts: Counter) -> dict[str, tuple[int, ...]]:
    """The counts seen under the network code of each address; the code itself says nothing."""
    groups: dict[str, list[int]] = defaultdict(list)
    for value in filter(is_ipv4, counts):
        groups[families.network(value)].append(counts[value])
    return {v: tuple(sorted(groups[families.network(v)])) for v in filter(is_ipv4, counts)}


def signatures(counts: adversary.Counts) -> dict[str, dict]:
    """What the adversary sees of each identity under each label; names carry no label."""
    views: dict[str, dict] = {"none": {}, "internal": {}, "network": {}, "both": {}}
    for source, counter in counts.items():
        near = neighbours(counter)
        for value, seen in counter.items():
            inside = is_internal(value) if value in near else None
            key = source, value
            views["none"][key] = seen, value in near
            views["internal"][key] = seen, inside
            views["network"][key] = seen, near.get(value)
            views["both"][key] = seen, inside, near.get(value)
    return views


def fields_known(corpus: Corpus, counts: adversary.Counts) -> dict[tuple[str, str], object]:
    """An adversary who also knows in which identity fields each identity is written."""
    places: dict[tuple[str, str], set[str]] = defaultdict(set)
    for source, records in corpus.items():
        for record in records:
            for field in IDENTITY_FIELDS:
                places[source, text(record, field)].add(field)
    return {(source, value): (is_ipv4(value), seen, frozenset(places[source, value]))
            for source, counter in counts.items() for value, seen in counter.items()}


def differences(counts: adversary.Counts, labelled_view: dict) -> dict[str, dict]:
    """Occurrences relinked, treatment against treatment, on the same resampled sources."""
    views = adversary.signatures(counts) | {"labels": labelled_view}
    return {f"{a} - {b}": adversary.difference(views[a], views[b], counts) for a, b in PAIRS}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--telemetry", type=Path, default=run.TELEMETRY)
    parser.add_argument("--challenges", type=Path, default=run.HERE / "challenges.private.json")
    parser.add_argument("--output", type=Path, default=HERE / "labels.json")
    args = parser.parse_args()
    corpus = load_corpus(args.telemetry)
    counts = adversary.occurrences(corpus)
    views = signatures(counts) | {"fields": fields_known(corpus, counts)}
    report = {"adversary": {n: adversary.expected(view, counts) for n, view in views.items()},
              "differences": differences(counts, views["both"]),
              "release": measures(corpus, load_challenges(args.challenges))}
    args.output.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
    print(f"labels in {args.output}")


if __name__ == "__main__":
    main()
