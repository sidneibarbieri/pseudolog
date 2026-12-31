"""The planted defects and the independent adversary on invented records."""
import random
import sys
from collections import Counter
from itertools import permutations

import adversary
import mutation
import observer
from prepared import HERE
from replay import Challenge
from treatments import TREATMENTS, apply

sys.path.insert(0, str(HERE.parent / "tool"))
import synthetic  # noqa: E402

STABLE = next(t for t in TREATMENTS if t.name == "token_family")
CORPUS = synthetic.corpus()
CHALLENGES = [Challenge(**c) for c in synthetic.challenges()]


def test_a_correct_release_raises_no_alarm_and_each_defect_is_noticed():
    report = mutation.study(CORPUS, CHALLENGES, trials=30)
    assert report["false_alarms"] == 0
    assert all(report["noticed"][name]["any"] > 20
               for name in ("merge", "split", "forget", "restore_wrong"))
    assert report["noticed"]["forget"]["exposure"] == 30


def test_a_defect_changes_only_what_it_names():
    target = mutation.release("edr", apply(STABLE, CORPUS))
    mark = next(iter(target.free))
    records, _ = mutation.forget_free_text(target, mark, random.Random(0))
    changed = [i for i, (a, b) in enumerate(zip(target.records, records)) if a != b]
    assert changed == target.free[mark]
    assert all(records[i]["Username"] == target.records[i]["Username"] for i in changed)


def test_formula_equals_the_mean_over_every_way_to_break_ties():
    for counts in ([3, 1, 1], [2, 2, 2, 1], [5, 4, 4, 1, 1, 1], [1] * 6):
        names = [f"pessoa{i}" for i in range(len(counts))]
        corpus = {"a": [{"Username": n} for n, c in zip(names, counts) for _ in range(c)]}
        found = adversary.exact_knowledge(adversary.occurrences(corpus))["token_family"]
        ways = [p for p in permutations(range(len(counts)))
                if all(counts[i] == counts[j] for i, j in enumerate(p))]
        right = sum(i == j for p in ways for i, j in enumerate(p)) / len(ways)
        covered = sum(counts[i] for p in ways for i, j in enumerate(p) if i == j) / len(ways)
        assert found["identities"] == round(right / len(counts), 4)
        assert found["occurrences"] == round(covered / sum(counts), 4)


def test_observer_agrees_with_the_formula():
    treated = apply(STABLE, CORPUS)
    seen = observer.attack(CORPUS, treated, guesses=2000)
    formula = adversary.exact_knowledge(adversary.occurrences(CORPUS))["token_family"]
    assert abs(seen["identities"] - formula["identities"]) < 0.02
    assert abs(seen["occurrences"] - formula["occurrences"]) < 0.02


def test_observer_guesses_each_identity_once():
    found = observer.guess(Counter({"x": 2, "y": 1}), Counter({"ana": 2, "bia": 1}), random.Random(0))
    assert found == {"x": "ana", "y": "bia"}
