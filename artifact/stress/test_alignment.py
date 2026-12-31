"""Invented addresses where the likeliest alignment is known."""
import itertools
import random
from collections import Counter

import pytest

import adversary
import alignment
import labels
import matched
import sizes

SEEN = Counter({"10.0.0.1": 9, "10.0.0.2": 4, "10.0.7.1": 9, "192.0.2.1": 4, "192.0.2.200": 1, "ana": 4})


def test_full_counts_reach_the_exact_adversary():
    exact = adversary.signatures({"a": SEEN}) | {"labels": labels.signatures({"a": SEEN})["both"]}
    for view, name in (("counts", "token_family"), ("labels", "labels"), ("prefix", "prefix")):
        rng = random.Random(0)
        parts = [alignment.attack(view, SEEN, SEEN, alignment.sampled(100), rng) for _ in range(400)]
        right = sum(p[0] for p in parts) / len(parts) / len(SEEN)
        assert right == pytest.approx(adversary.expected(exact[name], {"a": SEEN})["identities"], abs=0.03)


def test_the_fork_with_the_likelier_counts_wins():
    known = Counter({"10.0.0.1": 5, "192.0.2.1": 1})
    seen = Counter({"10.0.0.1": 9, "192.0.2.1": 3})
    hits = [alignment.by_prefix(known, seen, alignment.sampled(50), random.Random(i))[0] for i in range(5)]
    assert hits == [2] * 5


def test_the_tree_search_matches_brute_force():
    rng, chance = random.Random(3), alignment.sampled(50)
    names = [f"10.0.0.{i}" for i in range(4)]
    for _ in range(30):
        seen = Counter({v: rng.randint(1, 6) for v in names})
        known = Counter({v: k for v, n in seen.items() if (k := sum(rng.random() < .5 for _ in range(n)))})
        maps = [{names[i]: names[(i ^ top) ^ flips[i >> 1]] for i in range(4)}
                for top in (0, 2) for flips in itertools.product((0, 1), repeat=2)]
        scored = [(round(sum(chance(known[v], seen[m[v]]) for v in names), 9),
                   sum(v == m[v] for v in known)) for m in maps]
        best = max(s for s, _ in scored)
        if known:
            hits = alignment.by_prefix(known, seen, chance, rng)[0]
            assert hits in {h for s, h in scored if s == best}


def test_a_merged_replacement_is_guessed_as_its_most_frequent_identity():
    counts = {"a": Counter({"192.0.2.1": 7, "192.0.2.2": 3})}
    assert adversary.exact_knowledge(counts)["ip_24"]["occurrences"] == 0.7


def test_two_addresses_look_alike_only_when_a_map_swaps_them():
    same = adversary.prefix_views(Counter({"10.0.0.0": 2, "10.0.0.1": 2}))
    assert same["10.0.0.0"] == same["10.0.0.1"]
    apart = adversary.prefix_views(Counter({"10.0.0.0": 2, "10.0.0.1": 2, "10.0.0.2": 1, "10.0.0.8": 2}))
    assert len(set(apart.values())) == 3


def test_a_label_answers_only_its_own_size():
    corpus = {"edr": [{"Source IP": a, "Action": "deny"}
                      for a in ["10.0.0.1", "10.0.0.2", "10.0.9.1", "10.0.9.200", "192.0.2.1"] * 3]}
    report = sizes.study(corpus)
    assert report["24"]["kept"]["labels"] == report["24"]["questions"] > 0
    assert report["16"]["kept"]["labels"] == 0 < report["16"]["kept"]["prefix"] == report["16"]["questions"]


def test_chance_of_a_failing_query_among_those_drawn():
    assert matched.chance(1, 4, 2) == 0.5
    assert matched.chance(0, 4, 2) == matched.chance(0, 0, 6) == 0
