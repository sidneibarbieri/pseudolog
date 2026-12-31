"""Plant one known defect at a time in a correct release and see which measurements notice it."""
from __future__ import annotations

import argparse
import json
import random
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import families
import queries
from prepared import HERE
import exposure
import run
from replay import load_challenges, score
from telemetry import IDENTITY_FIELDS, Corpus, Record, is_present, load_corpus, text
from treatments import TREATMENTS, Treated, apply

TRIALS = 200
SPARE = "id_ffffffffffffffff"  # a second replacement for one identity
MEASURES = ("challenges", "queries", "pivots", "exposure")


@dataclass
class Release:
    """One source of a correct release, with the records where each replacement is seen."""
    source: str
    records: list[Record]
    owner: dict[str, str]
    seen: dict[str, list[int]]
    free: dict[str, list[int]]


Planted = tuple[list[Record], dict[str, set[str]]]


def release(source: str, treated: Treated) -> Release:
    owner = {mark: next(iter(values)) for mark, values in treated.origins[source].items()}
    records = treated.corpus[source]
    seen, free = defaultdict(list), defaultdict(list)
    for i, record in enumerate(records):
        found = {field: set(re.findall(r"id_[0-9a-f]{16}", text(record, field))) for field in record}
        for mark in set().union(*found.values()):
            seen[mark].append(i)
        for mark in set().union(*(m for f, m in found.items() if f not in IDENTITY_FIELDS)):
            free[mark].append(i)
    return Release(source, records, owner, dict(seen), dict(free))


def _rewrite(target: Release, old: str, new: str, positions: list[int],
             everywhere: bool = True) -> list[Record]:
    records = list(target.records)
    for i in positions:
        records[i] = {f: text(records[i], f).replace(old, new)
                      if everywhere or f not in IDENTITY_FIELDS else records[i][f] for f in records[i]}
    return records


def _table(target: Release, **changes: str) -> dict[str, set[str]]:
    return {mark: {value} for mark, value in (target.owner | changes).items()}


def merge(target: Release, mark: str, rng: random.Random) -> Planted:
    first = rng.choice([m for m in target.seen if m != mark])
    return _rewrite(target, mark, first, target.seen[mark]), _table(target)


def split(target: Release, mark: str, rng: random.Random) -> Planted:
    positions = target.seen[mark]
    changed = _rewrite(target, mark, SPARE, positions[len(positions) // 2:])
    return changed, _table(target, **{SPARE: target.owner[mark]})


def forget(target: Release, mark: str, rng: random.Random) -> Planted:
    return _rewrite(target, mark, target.owner[mark], target.seen[mark]), _table(target)


def forget_free_text(target: Release, mark: str, rng: random.Random) -> Planted:
    return _rewrite(target, mark, target.owner[mark], target.free[mark], False), _table(target)


def restore_wrong(target: Release, mark: str, rng: random.Random) -> Planted:
    other = rng.choice([m for m in target.seen if m != mark])
    owner = target.owner
    return target.records, _table(target, **{mark: owner[other], other: owner[mark]})


def alter_technical(target: Release, position: int, rng: random.Random) -> Planted:
    record = target.records[position]
    options = {f: sorted({text(r, f) for r in target.records} - {text(record, f), ""})
               for f in record if f not in IDENTITY_FIELDS and is_present(text(record, f))}
    field = rng.choice([f for f, values in options.items() if values])
    records = list(target.records)
    records[position] = record | {field: rng.choice(options[field])}
    return records, _table(target)


DEFECTS: dict[str, tuple[Callable, Callable]] = {
    "merge": (merge, lambda t: [m for m in t.seen if len(t.seen) > 1]),
    "split": (split, lambda t: [m for m, at in t.seen.items() if len(at) > 1]),
    "forget": (forget, lambda t: list(t.seen)),
    "forget_free_text": (forget_free_text, lambda t: list(t.free)),
    "restore_wrong": (restore_wrong, lambda t: [m for m in t.seen if len(t.seen) > 1]),
    "alter_technical": (alter_technical, lambda t: list(range(len(t.records)))),
}


class Measures:
    """Every measurement of the study, restricted to one source at a time."""

    def __init__(self, corpus: Corpus, challenges: list) -> None:
        self.corpus = corpus
        self.challenges = challenges
        self.known = exposure.original_identities(corpus)
        self.queries = _by_source(queries.generate(corpus), "family")
        pivots = {q: a for q, a in families.generate(corpus).items()
                  if q.family in ("pivot_values", "sequence")}
        self.pivots = _by_source(pivots, "source")
        same = Treated(corpus, {f: {} for f in corpus})
        self.base = {c.id: score(same, c) for c in challenges}

    def alarms(self, source: str, planted: Planted) -> dict[str, bool]:
        treated = Treated({source: planted[0]}, {source: planted[1]})
        return {
            "challenges": any(score(treated, c) != self.base[c.id]
                              for c in self.challenges if c.family == source),
            "queries": not all(queries.kept(treated, self.queries[source]).values()),
            "pivots": not all(families.kept(treated, self.corpus, self.pivots[source]).values()),
            "exposure": exposure.readable_identities(treated, self.known)["values"] > 0}


def _by_source(asked: dict, name: str) -> dict[str, dict]:
    groups: dict[str, dict] = defaultdict(dict)
    for question, expected in asked.items():
        groups[getattr(question, name)][question] = expected
    return groups


def study(corpus: Corpus, challenges: list, trials: int = TRIALS) -> dict:
    treated = apply(next(t for t in TREATMENTS if t.name == "token_family"), corpus)
    releases = {source: release(source, treated) for source in corpus}
    measures = Measures(corpus, challenges)
    control = [measures.alarms(s, (r.records, _table(r))) for s, r in releases.items()]
    report = {"trials": trials, "false_alarms": sum(any(c.values()) for c in control), "noticed": {}}
    for name, (plant, admitted) in DEFECTS.items():
        rng = random.Random(name)
        pool = [(source, item) for source, r in releases.items() for item in admitted(r)]
        noticed: Counter = Counter()
        for source, item in (rng.choice(pool) for _ in range(trials)):
            found = measures.alarms(source, plant(releases[source], item, rng))
            noticed.update([m for m, alarm in found.items() if alarm] + ["any"] * any(found.values()))
        report["noticed"][name] = {m: noticed[m] for m in (*MEASURES, "any")}
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--telemetry", type=Path, default=run.TELEMETRY)
    parser.add_argument("--challenges", type=Path, default=run.HERE / "challenges.private.json")
    parser.add_argument("--trials", type=int, default=TRIALS)
    parser.add_argument("--output", type=Path, default=HERE / "mutation.json")
    args = parser.parse_args()
    report = study(load_corpus(args.telemetry), load_challenges(args.challenges), args.trials)
    args.output.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
    print(f"planted defects in {args.output}")


if __name__ == "__main__":
    main()
