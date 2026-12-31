"""Inject links of known format between two sources and see which tests and treatments keep them."""
from __future__ import annotations

import random
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass

from prepared import apply_prepared, canonical, known_names
from exposure import _marks
from linkage import relaxed
from telemetry import (IDENTITY_FIELDS, Corpus, Record, all_identities, is_ipv4, is_present,
                       text)
from treatments import TREATMENTS, Treated, apply

ACCOUNT = ("Username", "Account Name (custom)")
HOST = ("Machine Identifier (custom)", "Log Source", "Source Asset Name")
ADDRESS = ("Source IP", "Destination IP")
TRIALS, PAIR_TRIALS, PAIR_SIZES = 500, 2000, (1, 2, 5, 10, 20)
TREATMENT = {t.name: t for t in TREATMENTS}
MIN_LENGTH = 5


@dataclass(frozen=True)
class Format:
    fields: tuple[str, ...]
    write: Callable[[str, random.Random], str]
    in_text: bool = False


def _swap_case(value: str, _: random.Random) -> str:
    return value.lower() if value != value.lower() else value.upper()


FORMATS = {
    "address_same": Format(ADDRESS, lambda v, _: v),
    "account_same": Format(ACCOUNT, lambda v, _: v),
    "account_case": Format(ACCOUNT, _swap_case),
    "domain_before": Format(ACCOUNT, lambda v, _: "EMPRESA\\" + canonical(v)),
    "domain_after": Format(ACCOUNT, lambda v, _: canonical(v) + "@empresa.example"),
    "host_suffix": Format(HOST, lambda v, _: canonical(v, False) + ".rede.empresa.example"),
    "address_text": Format(ADDRESS, lambda v, _: v, in_text=True),
    "account_text": Format(ACCOUNT, lambda v, _: v, in_text=True),
    "other_name": Format(ACCOUNT, lambda _, rng: f"usr{rng.getrandbits(48):012x}"),
}


@dataclass(frozen=True)
class Trial:
    """One identity of source `a` written into one record of source `b`."""
    corpus: Corpus
    before: Corpus
    pair: frozenset[str]


def _pool(corpus: Corpus, fields: tuple[str, ...]) -> dict[str, dict[str, list[Record]]]:
    """Values long enough to be searched in free text, with the records that hold them."""
    pool: dict[str, dict[str, list[Record]]] = {}
    for family, records in corpus.items():
        for record in records:
            for field in fields:
                value = text(record, field)
                usable = is_present(value) and (is_ipv4(value) or len(canonical(value)) >= MIN_LENGTH
                                                and any(c.isalpha() for c in canonical(value)))
                if usable and is_ipv4(value) == (fields is ADDRESS):
                    pool.setdefault(family, {}).setdefault(value, []).append(record)
    return pool


def draw(corpus: Corpus, pool: dict, form: Format, rng: random.Random) -> Trial:
    a = rng.choice(sorted(pool))
    value = rng.choice(sorted(pool[a]))
    b = rng.choice([f for f, r in corpus.items() if f != a and any(set(form.fields) & set(record) for record in r)])
    target = dict(rng.choice(corpus[b]))
    written = form.write(value, rng)
    if form.in_text:
        free = [f for f in target if f not in IDENTITY_FIELDS and "Time" not in f]
        field = max(free, key=lambda f: len(text(target, f)))
        changed = {**target, field: f"{text(target, field)} {written} "}
    else:
        field = next(f for f in form.fields if f in target)
        changed = {**target, field: written}
    source = pool[a][value][:1]
    return Trial({a: source, b: [changed]}, {a: source, b: [target]}, frozenset((a, b)))


def _meets(corpus: Corpus, view: Callable[[Record], set[str]]) -> set[str]:
    first, second = (set().union(*map(view, records)) for records in corpus.values())
    return first & second


def _relaxed_view(record: Record) -> set[str]:
    return set().union(*map(relaxed, all_identities(record)))


def detected(trial: Trial, names) -> dict[str, bool]:
    """A link counts only if it was not there before the injection."""
    def found(change: Callable[[Corpus], Corpus], view: Callable[[Record], set[str]]) -> bool:
        return bool(_meets(change(trial.corpus), view) - _meets(change(trial.before), view))

    def treated(name: str) -> Callable[[Corpus], Corpus]:
        return lambda corpus: apply(TREATMENT[name], corpus).corpus

    return {"exact": found(lambda c: c, all_identities),
            "relaxed": found(lambda c: c, _relaxed_view),
            "token_family": found(treated("token_family"), _marks),
            "token_global": found(treated("token_global"), _marks),
            "token_prepared": found(lambda c: apply_prepared(c, names).corpus, _marks)}


def study(corpus: Corpus) -> dict:
    names = known_names(corpus)
    pools = {fields: _pool(corpus, fields) for fields in (ACCOUNT, HOST, ADDRESS)}
    outcomes: dict[str, list[dict[str, bool]]] = {}
    by_pair: dict[frozenset[str], dict[str, list]] = defaultdict(lambda: defaultdict(list))
    for label, form in FORMATS.items():
        rng = random.Random(label)
        trials = [draw(corpus, pools[form.fields], form, rng) for _ in range(TRIALS)]
        outcomes[label] = [detected(trial, names) for trial in trials]
        for trial, outcome in zip(trials, outcomes[label]):
            by_pair[trial.pair][label].append(outcome)
    counts = {label: {test: sum(o[test] for o in found) for test in found[0]}
              for label, found in outcomes.items()}
    by_address = sum(all(FORMATS[label].fields is ADDRESS for label in formats)
                     for formats in by_pair.values())
    return {"trials": TRIALS, "detected": counts, "pairs": len(by_pair),
            "pairs_linked_only_by_address": by_address, "pair_noticed": _pairs(by_pair)}


def _pairs(by_pair: dict[frozenset[str], dict[str, list]]) -> dict[str, dict[int, float]]:
    """Chance that one pair of sources stops looking empty when it receives n links."""
    rng, pairs = random.Random(0), [by_pair[p] for p in sorted(by_pair, key=sorted)]
    noticed = {test: dict.fromkeys(PAIR_SIZES, 0) for test in ("exact", "relaxed")}
    for size in PAIR_SIZES:
        for _ in range(PAIR_TRIALS):
            formats = rng.choice(pairs)
            links = [rng.choice(formats[f]) for f in rng.choices(sorted(formats), k=size)]
            for test, found in noticed.items():
                found[size] += any(link[test] for link in links)
    return {test: {n: round(c / PAIR_TRIALS, 4) for n, c in found.items()}
            for test, found in noticed.items()}
