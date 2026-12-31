"""Each rule on records small enough to be answered by hand."""

import adversary
import links
import queries
from prepared import apply_prepared, canonical
from treatments import TREATMENTS, apply

TREATMENT = {t.name: t for t in TREATMENTS}
CORPUS = {"a": [{"Start Time": str(i), "Event Name": "x", "Username": user, "Command": f"run {user}"}
                for i, user in enumerate(["ana.lima"] * 6 + ["bia.reis"] * 5)],
          "b": [{"Start Time": "9", "Event Name": "y", "Username": "", "Command": "ls"}]}


def test_generated_answers_and_what_each_treatment_keeps():
    found = queries.generate(CORPUS)
    whole = {q.operation: v for q, v in found.items() if q.where is None}
    assert whole == {"distinct": {"ana.lima", "bia.reis"}, "count": 2, "top": {"ana.lima"},
                     "first": {"ana.lima"}, "last": {"bia.reis"}}
    assert {q.where for q in found} == {None, ("Event Name", "x")}
    kept = {n: queries.kept(apply(TREATMENT[n], CORPUS), found)
            for n in ("candidate", "token_family", "token_record", "all_removed")}
    assert all(kept["candidate"].values()) and all(kept["token_family"].values())
    assert not any(kept["all_removed"].values())
    assert {q.operation for q, ok in kept["token_record"].items() if ok} == {"first", "last"}


def test_filter_that_reads_a_replaced_name_loses_the_query():
    corpus = {"a": [{"Start Time": str(i), "Username": f"user{i % 2}x", "Command": "su user0x"}
                    for i in range(12)]}
    kept = queries.kept(apply(TREATMENT["token_family"], corpus), queries.generate(corpus))
    assert {q.where is None for q, ok in kept.items() if ok} == {True}
    assert {q.where is None for q, ok in kept.items() if not ok} == {False}


def test_canonical_joins_spellings_and_keeps_surnames():
    assert {canonical(n) for n in ("CORP\\Ana.Lima", "ana.lima@corp.example", "ANA.LIMA")} == {"ana.lima"}
    assert canonical("SRV1.rede.corp.example", account=False) == "srv1"
    assert canonical("ana.a.lima") != canonical("ana.b.reis")
    assert canonical("https://A.example/x/index.php") == "https://a.example/x/index.php"
    assert canonical("192.0.2.1") == "192.0.2.1"


def test_injected_formats_reach_the_expected_tests():
    corpus = {"a": [{"Username": "mariana.lima", "Source IP": "192.0.2.1", "Log Source": "srv0001",
                     "Command": "ls"}],
              "b": [{"Username": "beatriz.reis", "Source IP": "198.51.100.1", "Log Source": "srv0002",
                     "Command": "ls"}]}
    found = links.study(corpus)["detected"]
    def seen(name): return {test for test, n in found[name].items() if n == links.TRIALS}
    assert seen("account_same") == {"exact", "relaxed", "token_global", "token_prepared"}
    assert seen("account_case") == {"relaxed", "token_prepared"}
    assert seen("address_text") == {"exact", "relaxed", "token_global", "token_prepared"}
    assert seen("account_text") == {"token_prepared"}
    assert seen("other_name") == set()


def test_prepared_treatment_reports_merged_names():
    treated = apply_prepared({"a": [{"Username": "ANA.LIMA"}, {"Username": "ana.lima"}]})
    assert list(map(len, treated.origins["a"].values())) == [2]


def test_adversary_guesses_one_identity_per_group():
    counts = adversary.occurrences({"a": [{"Username": u} for u in ["ana"] * 3 + ["bia", "caio"]]})
    found = {k: {m: v[m] for m in ("identities", "occurrences")}
             for k, v in adversary.exact_knowledge(counts).items()}
    assert found["token_family"] == {"identities": round(2 / 3, 4), "occurrences": 0.8}
    assert found["token_record"]["identities"] == round(1 / 3, 4)
    assert found["ip_24"]["identities"] == 1


def test_relaxed_test_misses_names_with_a_short_first_part():
    corpus = {"a": [{"Username": "ana.lima", "Command": ""}], "b": [{"Username": "", "Command": ""}]}
    pool = links._pool(corpus, links.ACCOUNT)
    trial = links.draw(corpus, pool, links.FORMATS["account_case"], links.random.Random(0))
    found = links.detected(trial, links.known_names(corpus))
    assert not found["relaxed"] and found["token_prepared"]


def test_rank_attack_splits_ties_evenly():
    halves = [u for u in ["ana"] * 3 + ["bia", "caio"] for _ in range(2)]
    found = adversary.half_knowledge({"a": [{"Username": u} for u in halves]})
    assert found == {"identities": round(2 / 3, 4), "occurrences": 0.8}


def test_adversary_only_counts_what_the_treated_records_show():
    corpus = {"a": [{"URL (custom)": f"https://192.0.2.1/{page}"} for page in "xy"]}
    found = adversary.exact_knowledge(adversary.occurrences(corpus))["token_family"]
    assert (found["identities"], found["occurrences"]) == (0.5, 0.5)


def test_a_link_that_replaces_another_is_still_a_link():
    before = {"a": [{"Username": "alice", "Source Asset Name": "bruno"}], "b": [{"Username": "bruno"}]}
    after = {**before, "b": [{"Username": "alice"}]}
    found = links.detected(links.Trial(after, before, frozenset("ab")), links.known_names(after))
    assert found["exact"] and found["token_global"] and not found["token_family"]


def test_links_of_one_draw_go_into_the_same_pair():
    always, never = {"exact": True, "relaxed": True}, {"exact": False, "relaxed": False}
    chance = links._pairs({frozenset("ab"): {"f": [always]}, frozenset("cd"): {"f": [never]}})
    assert all(abs(share - 0.5) < 0.05 for share in chance["exact"].values())


def test_two_spellings_in_different_sources_are_one_merge():
    treated = apply_prepared({"a": [{"Username": "alice"}], "b": [{"Username": "ALICE"}]})
    assert [len(o) for o in treated.origins["a"].values()] == [2]


def test_small_selections_generate_no_query():
    assert not queries.generate({"a": [{"Username": u, "Start Time": "1"} for u in ("ana", "bia")]})


def test_queries_do_not_depend_on_the_order_of_the_records():
    records = [{}] + [{"Username": name} for name in ("alice", "bruno") * 5]
    assert set(queries.generate({"a": records})) == set(queries.generate({"a": records[::-1]})) != set()


def test_a_file_name_is_not_counted_as_a_record():
    import run_stress
    treated = run_stress.Treated({"alice.json": [{"Command": "alice"}]}, {})
    assert run_stress.refused_records(treated, {"alice"}, set()) == 1
