"""Invented addresses show what each label adds to a count."""
from collections import Counter

import families
import labels
import exposure

COUNTS = {"edr": Counter({"10.0.0.1": 3, "10.0.0.2": 1, "192.0.2.1": 3, "192.0.2.9": 5, "ana.lima": 3})}


def apart(view: dict, first: str, second: str) -> bool:
    return view["edr", first] != view["edr", second]


def test_each_label_separates_only_what_it_tells():
    views = labels.signatures(COUNTS)
    assert not apart(views["none"], "10.0.0.1", "192.0.2.1")
    assert all(apart(views[name], "10.0.0.1", "192.0.2.1") for name in ("internal", "network", "both"))


def test_a_network_code_shows_only_the_counts_it_groups():
    alone = {"edr": Counter({"10.0.0.1": 3, "192.0.2.1": 3})}
    assert not apart(labels.signatures(alone)["network"], "10.0.0.1", "192.0.2.1")


def test_labels_answer_what_the_replacement_erases():
    addresses = ["10.0.0.1", "10.0.0.2", "192.0.2.1", "192.0.2.9", "10.0.0.1"] * 3
    corpus = {"edr": [{"Source IP": a, "Username": "ana.lima", "Action": "deny"} for a in addresses]}
    asked = {q: a for q, a in families.generate(corpus).items() if q.family in labels.LABEL_OF}
    treated = labels.labelled(corpus)
    assert {q.family for q in asked} == {"network", "internal"}
    assert not any(families.kept(treated, corpus, asked).values())
    assert all(labels.kept(treated, corpus, asked).values())
    assert not exposure.readable_identities(treated, exposure.original_identities(corpus))["values"]
