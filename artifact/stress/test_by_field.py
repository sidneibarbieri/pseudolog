"""Small sources in which the best guess can be counted by hand."""
from collections import Counter

import by_field


def source(rows):
    return {"s": [{"User Domain (custom)": d, "Username": u, "Source IP": a} for d, u, a in rows]}


def test_the_field_breaks_a_tie_that_counts_leave():
    corpus = source([("DOMAIN", "ana.lima", "-")] * 4)
    counts = Counter({"DOMAIN": 4, "ana.lima": 4})
    assert by_field.exposure(corpus)["token_family"]["occurrences"] == 1
    signature = by_field.adversary.signatures({"s": counts})["token_family"]
    assert by_field.adversary.expected(signature, {"s": counts})["occurrences"] == 0.5


def test_without_any_code_the_guess_is_the_most_frequent_of_each_field():
    corpus = source([("DOMAIN", "ana.lima", "-")] * 3 + [("DOMAIN", "bia.reis", "-")])
    found = by_field.exposure(corpus)["all_removed"]
    assert found["occurrences"] == (4 + 3) / 8
    assert found["identities"] == round((1 + 1) / 3, 4)


def test_the_network_can_be_named_when_the_host_cannot():
    corpus = source([("-", "-", a) for a in ("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.9.9.9")])
    found = by_field.exposure(corpus)
    assert found["coded"]["network"] == 1 and found["coded"]["occurrences"] == 2 / 5
    assert found["token_family"]["network"] == 4 / 5


def test_more_structure_never_lowers_the_exposure():
    corpus = source([("-", f"name{i % 3}x", f"10.0.{i % 4}.{i % 7}") for i in range(40)])
    seen = [by_field.exposure(corpus)[n]["occurrences"] for n in
            ("all_removed", "token_family", "labels", "prefix", "candidate")]
    assert seen == sorted(seen)
