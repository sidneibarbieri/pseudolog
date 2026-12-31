"""The likeliest way to lay partial outside counts over a release with labels or kept prefixes."""
from __future__ import annotations

import argparse
import ipaddress
import json
import math
import random
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Callable

import adversary
from families import network
from prepared import HERE
import run
from address_labels import is_internal
from telemetry import is_ipv4, load_corpus

Chance = Callable[[int, int], float]  # log-likelihood of a known count, given a released one
Marks = list[set[str]]
PERCENTS, DRAWS = (10, 25, 50, 75, 100), 50
VIEWS = ("counts", "labels", "prefix")


def sampled(percent: int) -> Chance:
    """The known count comes from this share of the released records."""
    p = percent / 100

    def chance(known: int, released: int) -> float:
        if known > released or (p == 1 and known != released):
            return -math.inf
        rest = (released - known) * math.log(1 - p) if known < released else 0.0
        return math.log(math.comb(released, known)) + known * math.log(p) + rest
    return chance


def halves(known: int, released: int) -> float:
    """Known and released counts come from disjoint halves of the same records."""
    both = known + released
    return math.log(math.comb(both, known)) - both * math.log(2)


def _best(options: list, value: Callable, rng: random.Random):
    scores = [round(value(o), 9) for o in options]
    top = max(scores)
    return rng.choice([o for o, s in zip(options, scores) if s == top])


def by_labels(known: Counter, seen: Counter, chance: Chance, rng: random.Random) -> adversary.Part:
    """Known networks, largest first, take the likeliest free code on the same side."""
    sides = [_networks(counter) for counter in (known, seen)]
    free: dict[tuple, list[str]] = defaultdict(list)
    for net, (inside, counts) in sides[1].items():
        free[inside, tuple(sorted(counts.values(), reverse=True))].append(net)
    hits = covered = 0.0
    for net, (inside, counts) in sorted(sides[0].items(), key=lambda i: (-sum(i[1][1].values()), i[0])):
        held = tuple(sorted(counts.values(), reverse=True))
        shapes = [s for s, nets in free.items() if nets and s[0] == inside]
        if not shapes:
            continue
        gains = {s: _gain(held, s[1], chance) for s in shapes}
        best = max(round(g, 9) for g in gains.values())
        codes = [(s, code) for s in shapes if round(gains[s], 9) == best for code in free[s]]
        shape, code = rng.choice(codes)
        free[shape].remove(code)
        if code == net:
            found = adversary._match_ranks(counts, sides[1][net][1])
            hits, covered = hits + found[0], covered + found[2]
    return hits, len(seen), covered, seen.total()


def _networks(counter: Counter) -> dict[str, tuple[bool, Counter]]:
    nets: dict[str, tuple[bool, Counter]] = {}
    for value, count in counter.items():
        nets.setdefault(network(value), (is_internal(value), Counter()))[1][value] = count
    return nets


def _gain(held: tuple[int, ...], seen: tuple[int, ...], chance: Chance) -> float:
    """How much likelier this pair is than leaving the released network without an owner."""
    alone = _pairing((), seen, chance)
    return _pairing(held, seen, chance) - (alone if alone > -math.inf else 0.0)


def _pairing(known: tuple[int, ...], seen: tuple[int, ...], chance: Chance) -> float:
    size = max(len(known), len(seen))
    pad = [*known, *[0] * (size - len(known))], [*seen, *[0] * (size - len(seen))]
    return sum(chance(k, n) for k, n in zip(*pad))


class Tree:
    """A prefix tree whose equal subtrees share one number."""

    def __init__(self, counts: Counter, names: dict[tuple, int], kids: dict[int, tuple]) -> None:
        self.children: dict[tuple[int, int], list[int]] = {}
        self.names: dict[tuple[int, int], int] = {}
        level = {int(ipaddress.ip_address(v)): n for v, n in counts.items()}
        for b, n in level.items():
            self.names[0, b] = names.setdefault(("leaf", n), len(names))
            kids[self.names[0, b]] = n
        for depth in range(1, 33):
            below = defaultdict(list)
            for b in level:
                below[b >> 1].append(b)
            for b, found in below.items():
                parts = tuple(sorted(self.names[depth - 1, c] for c in found))
                self.names[depth, b] = names.setdefault((depth, parts), len(names))
                kids[self.names[depth, b]] = parts
                self.children[depth, b] = found
            level = dict.fromkeys(below)


def by_prefix(known: Counter, seen: Counter, chance: Chance, rng: random.Random) -> adversary.Part:
    """At every fork, the orientation with the higher likelihood, computed from the leaves up."""
    if not known or not seen:
        return 0.0, len(seen), 0.0, seen.total()
    names: dict[tuple, int] = {}
    kids: dict[int, tuple] = {}
    left, right = Tree(known, names, kids), Tree(seen, names, kids)
    memo: dict[tuple, float] = {}

    def score(k: int | None, s: int | None, depth: int) -> float:
        if k is None and s is None:
            return 0.0
        if (k, s) not in memo:
            memo[k, s] = (chance(kids[k] if k is not None else 0, kids[s] if s is not None else 0)
                          if depth == 0 else _orient(k, s, depth))
        return memo[k, s]

    def _orient(k: int | None, s: int | None, depth: int) -> float:
        a, b = (((*(kids[x] if x is not None else ()), None, None))[:2] for x in (k, s))
        return max(score(a[0], b[0], depth - 1) + score(a[1], b[1], depth - 1),
                   score(a[0], b[1], depth - 1) + score(a[1], b[0], depth - 1))

    hits = covered = 0.0
    waiting = [(32, 0, 0)]
    while waiting:
        depth, k, s = waiting.pop()
        if depth == 0:
            if k == s:
                hits, covered = hits + 1, covered + seen[str(ipaddress.ip_address(s))]
            continue
        a, b = ([*tree.children[depth, x], None][:2] for tree, x in ((left, k), (right, s)))
        def value(option: tuple) -> float:
            return sum(score(None if x is None else left.names[depth - 1, x],
                             None if y is None else right.names[depth - 1, y], depth - 1)
                       for x, y in option)
        chosen = _best([((a[0], b[0]), (a[1], b[1])), ((a[0], b[1]), (a[1], b[0]))], value, rng)
        waiting += [(depth - 1, x, y) for x, y in chosen if x is not None and y is not None]
    return hits, len(seen), covered, seen.total()


def attack(view: str, known: Counter, seen: Counter, chance: Chance,
           rng: random.Random) -> adversary.Part:
    """Names carry neither label nor prefix, so their counts are matched by rank."""
    kinds = [[Counter({v: n for v, n in c.items() if is_ipv4(v) == address}) for c in (known, seen)]
             for address in (True, False)]
    names = adversary._match_ranks(*kinds[1])
    addresses = {"counts": lambda: adversary._match_ranks(*kinds[0]),
                 "labels": lambda: by_labels(*kinds[0], chance, rng),
                 "prefix": lambda: by_prefix(*kinds[0], chance, rng)}[view]()
    return tuple(map(sum, zip(addresses, names)))


def source_study(marks: Marks) -> dict[str, dict[str, adversary.Part]]:
    whole = Counter(v for found in marks for v in found)
    report: dict[str, dict] = {view: {} for view in VIEWS}
    for view in VIEWS:
        for percent in PERCENTS:
            rng, parts = random.Random(percent), []
            for _ in range(DRAWS):
                drawn = rng.sample(marks, round(len(marks) * percent / 100))
                parts.append(attack(view, Counter(v for f in drawn for v in f), whole,
                                    sampled(percent), rng))
            report[view][str(percent)] = _mean(parts)
        first, second = (Counter(v for f in marks[start::2] for v in f) for start in (0, 1))
        rng = random.Random(0)
        report[view]["half"] = _mean([attack(view, first, second, halves, rng) for _ in range(DRAWS)])
    return report


def _mean(parts: list[adversary.Part]) -> adversary.Part:
    return tuple(sum(x) / len(x) for x in zip(*parts))


def study(marks: dict[str, Marks]) -> dict[str, dict]:
    with ProcessPoolExecutor(4) as pool:
        sources = list(pool.map(source_study, marks.values()))
    return {view: {key: adversary._share(parts := [s[view][key] for s in sources])
                   | {"interval": adversary._interval(parts)}
                   for key in (*map(str, PERCENTS), "half")} for view in VIEWS}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--telemetry", type=Path, default=run.TELEMETRY)
    parser.add_argument("--output", type=Path, default=HERE / "alignment.json")
    args = parser.parse_args()
    report = study(adversary._record_marks(load_corpus(args.telemetry)))
    args.output.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
    print(f"partial knowledge in {args.output}")


if __name__ == "__main__":
    main()
