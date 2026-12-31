"""Invented records with a known fate under each treatment."""
import families
import prepared  # noqa: F401
from treatments import TREATMENTS, apply, prefix_preserving

TREATMENT = {t.name: t for t in TREATMENTS}
RECORDS = [{"Source IP": ip, "Username": user, "Event Name": "login", "Command": command,
            "Destination IP": "10.1.1.2" if i % 2 else "198.51.100.7", "Start Time": str(1000 + i)}
           for i, (ip, user, command) in enumerate([
               ("10.1.1.1", "srvalpha1", "ssh 10.1.1.2"), ("10.1.1.2", "srvalpha2", "run SRVALPHA1"),
               ("10.2.1.1", "srvalpha1", "ls"), ("203.0.113.9", "ana", "su ana")] * 5)]
CORPUS = {"a": RECORDS}
ASKED = families.generate(CORPUS)


def share(name):
    found = families.summary(families.kept(apply(TREATMENT[name], CORPUS), CORPUS, ASKED))
    return {family: r["kept"] / r["questions"] for family, r in found.items()}


def test_every_family_is_asked_and_the_input_answers_all():
    assert share("candidate") == dict.fromkeys(families.FAMILIES, 1)


def test_a_stable_token_keeps_equality_and_loses_content():
    found = share("token_family")
    assert (found["network"], found["internal"], found["convention"]) == (0, 0, 0)
    assert (found["pivot_values"], found["sequence"]) == (1, 1)


def test_a_stable_token_loses_the_pivot_to_text_it_did_not_reach():
    assert 0 < share("token_family")["pivot_text"] < 1  # "ana" is short, SRVALPHA1 has other letters


def test_prefixes_survive_but_not_the_kind_of_address():
    found = share("prefix")
    assert found["network"] == 1 and found["internal"] < 1


def test_the_network_treatment_answers_what_the_network_says():
    found = share("ip_24")
    assert (found["network"], found["internal"], found["convention"]) == (1, 1, 1)
    assert found["pivot_values"] < 1  # two addresses of one network become one


def test_a_new_token_per_record_follows_nobody_through_time():
    found = share("token_record")
    assert found["sequence"] == found["pivot_field"] == 0
    assert found["pivot_values"] < 1  # one record is enough when the second value never varies


def test_removal_keeps_nothing():
    assert set(share("all_removed").values()) == {0}


def test_prefix_preserving_keeps_the_exact_common_prefix():
    def common(a, b):
        x = int.from_bytes(map(int, a.split(".")), "big") ^ int.from_bytes(map(int, b.split(".")), "big")
        return 32 - x.bit_length()
    addresses = ["10.1.1.1", "10.1.1.2", "10.1.9.1", "10.200.0.1", "192.0.2.1", "10.1.1.129"]
    for a in addresses:
        for b in addresses:
            assert common(a, b) == common(prefix_preserving(a, "s"), prefix_preserving(b, "s"))


def test_visible_prefixes_never_help_less_than_frequency():
    import adversary
    counts = adversary.occurrences(CORPUS)
    exact = adversary.exact_knowledge(counts)
    assert exact["prefix"]["identities"] >= exact["token_family"]["identities"]
    curve = adversary.partial_knowledge(CORPUS)
    assert curve["100"]["identities"] == exact["token_family"]["identities"]
