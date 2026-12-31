"""Invented identities whose kind and network are plain."""
from collections import Counter

import adversary
import kinds

COUNTS = {"a": Counter({"10.0.0.1": 5, "10.0.0.2": 3, "192.0.2.1": 8, "192.0.2.9": 1, "ana": 4})}


def test_the_kinds_add_up_to_the_attack():
    view = adversary.signatures(COUNTS)["all_removed"]
    found = kinds.by_kind(view, COUNTS)
    whole = adversary.expected(view, COUNTS)
    covered = sum(k["occurrences"] * k["records"] for k in found.values())
    assert round(covered / sum(COUNTS["a"].values()), 4) == whole["occurrences"]
    assert found["external"]["occurrences"] == round(8 / 9, 4) and found["internal"]["occurrences"] == 0


def test_a_network_code_shows_only_how_often_the_network_occurs():
    view = kinds.coded_networks(COUNTS)
    assert view["a", "10.0.0.1"] == view["a", "10.0.0.2"] == (True, 8, False)
    assert view["a", "192.0.2.1"] == (True, 9, False) and view["a", "ana"] == (False, 4)
    flagged = kinds.coded_networks(COUNTS, flag=True)
    assert flagged["a", "10.0.0.1"] == (True, 8, True)


def test_a_network_code_answers_network_questions_and_publishes_no_network():
    corpus = {"a": [{"Source IP": a, "Action": "deny"} for a in ["10.0.0.1", "10.0.0.2", "192.0.2.1"] * 4]}
    found = kinds.answered(corpus, kinds.coded_release(corpus), [])["families"]["network"]
    assert found["kept"] == found["questions"] > 0
    assert "10.0.0" not in str(kinds.coded_release(corpus).corpus)


def test_the_flag_only_adds_to_what_prefixes_show():
    counts = {"a": Counter({"10.0.0.1": 5, "138.0.0.1": 5, "10.0.0.3": 2, "138.0.0.3": 2})}
    alone = adversary.expected(adversary.signatures(counts)["prefix"], counts)
    flagged = adversary.expected(kinds.flagged_prefixes(counts), counts)
    assert (alone["identities"], flagged["identities"]) == (0.5, 1.0)
