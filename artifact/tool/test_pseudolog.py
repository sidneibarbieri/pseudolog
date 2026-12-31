"""The tool on fictional records whose identities, escapes and answers are planted."""
import json
import os
import stat
import subprocess
import sys

import pytest

import pseudolog
import synthetic
from replay import UNIQUE, Challenge, score
from telemetry import FAMILIES, IDENTITY_FIELDS, load_corpus
from treatments import TREATMENTS, apply

KEY, OTHER_KEY = b"k" * 32, b"o" * 32


def treat(records, scope="source", key=KEY):
    return pseudolog.treat({"a.json": records}, scope, key, IDENTITY_FIELDS)


def rules(records, private_map, **options):
    return {f.rule for f in pseudolog.check({"a.json": records}, private_map, **options)}


def test_answer_goes_back_to_the_original_identity():
    treated, private_map = treat([{"Username": "ana.lima", "Command": "scp x ana.lima@192.0.2.1:/"}])
    command = treated["a.json"][0]["Command"]
    assert "ana.lima" not in command and "192.0.2.1" not in command
    assert pseudolog.restore(command, private_map) == "scp x ana.lima@192.0.2.1:/"
    assert pseudolog.restore("id_0123456789abcdef", private_map) == "id_0123456789abcdef"


def test_replacement_depends_on_the_secret_key():
    records = [{"Source IP": "192.0.2.1"}]
    assert treat(records)[0] == treat(records)[0] != treat(records, key=OTHER_KEY)[0]


def test_scope_decides_where_the_replacement_repeats():
    corpus = {"a": [{"Source IP": "192.0.2.1"}] * 2, "b": [{"Source IP": "192.0.2.1"}]}
    distinct = {}
    for scope in ("release", "source", "record"):
        treated, _ = pseudolog.treat(corpus, scope, KEY, IDENTITY_FIELDS)
        distinct[scope] = len({r["Source IP"] for records in treated.values() for r in records})
    assert distinct == {"release": 1, "source": 2, "record": 3}


def test_untouched_values_keep_their_type():
    treated, _ = treat([{"Source IP": "192.0.2.1", "Bytes": 10, "Blocked": True, "Note": None}])
    assert {k: treated["a.json"][0][k] for k in ("Bytes", "Blocked", "Note")} == {
        "Bytes": 10, "Blocked": True, "Note": None}


@pytest.mark.parametrize("value, rule", [
    ("ANA.LIMA logged in", "known identity"), ("/home/fabio/x", "personal directory"),
    ("mail ana@exemplo.org", "e-mail address"), ("from 192.0.2.9", "network address"),
    ("from 2001:db8:0:0:0:0:0:1", "network address"), ("BancoFicticio01", "institution term")])
def test_check_finds_what_the_treatment_leaves(value, rule):
    assert rule in rules([{"Command": value}], {"id_1": ["ana.lima"]}, terms={"bancoficticio"})


def test_reviewed_value_is_accepted_and_versions_are_not_addresses():
    records = [{"Command": "sudo root", "Agent": "Chrome/109.0.0.0 x@1.128"}]
    assert rules(records, {"id_1": ["root"]}) == {"known identity"}
    assert rules(records, {"id_1": ["root"]}, reviewed={"root"}) == set()


@pytest.mark.parametrize("suffix", sorted(pseudolog.FORMATS))
def test_files_keep_their_format(tmp_path, suffix):
    records = [{"Username": "ana.lima", "Command": 'say "hi", twice'}]
    pseudolog.write_records(tmp_path / f"a{suffix}", records)
    assert pseudolog.read_records(tmp_path / f"a{suffix}") == records


def test_nested_records_and_wrong_field_lists_are_refused(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps([{"user": {"name": "ana"}}]), "utf-8")
    with pytest.raises(ValueError, match="flatten"):
        pseudolog.read_records(tmp_path / "a.json")
    assert pseudolog.missing_fields({"a": [{"user": "ana"}]}, IDENTITY_FIELDS) == ["a"]


def test_commands_keep_secrets_private_and_never_overwrite_them(tmp_path):
    synthetic.write(tmp_path)
    key, private_map, out = tmp_path / "k", tmp_path / "m", tmp_path / "out"
    logs = [str(p) for p in (tmp_path / "telemetry").iterdir()]
    command = ["treat", str(key), *logs, "--out", str(out), "--map", str(private_map)]
    assert pseudolog.main(["key", str(key)]) == pseudolog.main(command) == 0
    if os.name == "posix":                                    # Windows has no such mode bits
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in (key, private_map))
    with pytest.raises(FileExistsError):
        pseudolog.main(["key", str(key)])
    assert pseudolog.main(["check", str(out), str(private_map)]) == 1


def test_planted_challenges_have_one_answer_before_and_after_the_tool(tmp_path):
    synthetic.write(tmp_path)
    corpus = load_corpus(tmp_path / "telemetry")
    challenges = [Challenge(**c) for c in synthetic.challenges()]
    by_name = {t.name: t for t in TREATMENTS}
    treatments = [by_name["candidate"], by_name["token_family"],
                  pseudolog.treatment("source", KEY, IDENTITY_FIELDS)]
    assert set(corpus) == set(FAMILIES)
    for t in treatments:
        assert {score(apply(t, corpus), c).verdict for c in challenges} == {UNIQUE}


def test_demo_runs():
    done = subprocess.run([sys.executable, "-B", str(pseudolog.HERE / "demo.py")],
                          capture_output=True, text=True, check=True)
    assert "REFUSED: 1 of 480" in done.stdout and "6 de 6" in done.stdout


def test_a_short_name_does_not_hide_a_longer_one():
    found = pseudolog.check({"a": [{"Command": "root ana.lima"}]}, {"id_1": ["root", "ana.lima"]})
    assert {f.value for f in found} == {"root", "ana.lima"}


def test_normalized_scope_joins_the_spellings_of_one_account():
    records = {"a": [{"Username": "ana.lima", "Command": ""}],
               "b": [{"Username": "EMPRESA\\ANA.LIMA", "Command": "ssh Ana.Lima@host"}]}
    plain, _ = pseudolog.treat(records, "release", KEY, IDENTITY_FIELDS)
    joined, private_map = pseudolog.treat(records, pseudolog.NORMALIZED, KEY, IDENTITY_FIELDS)
    assert plain["a"][0]["Username"] != plain["b"][0]["Username"]
    mark = joined["a"][0]["Username"]
    assert mark == joined["b"][0]["Username"] and mark in joined["b"][0]["Command"]
    assert "ana.lima" in pseudolog.restore(mark, private_map)
    assert mark != pseudolog.treat(records, pseudolog.NORMALIZED, bytes(32), IDENTITY_FIELDS)[0]["a"][0]["Username"]


@pytest.mark.parametrize("value", [
    "https://x.example/path/192.0.2.1", "https://[2001:db8::1]/", "ALICE_backup",
    "Jos\u0065\u0301 entrou", "STRASSE", "aa:bb:cc:dd:ee:ff"])
def test_check_sees_other_spellings_of_what_it_knows(value):
    private_map = {"id_0000000000000000": ["alice", "José", "Straße"]}
    assert pseudolog.check({"a": [{"Command": value}]}, private_map)


def test_times_and_versions_are_not_addresses():
    records = {"a": [{"Command": "12:30:45 std::string Chrome/109.0.0.0"}]}
    assert not pseudolog.check(records, {})


def test_check_reads_file_and_field_names():
    found = pseudolog.check({"alice.json": [{"alice": "ok"}]}, {"id_0000000000000000": ["alice"]})
    assert {f.record for f in found} == {pseudolog.NAMES} and len(found) == 2


def test_broken_or_empty_files_are_refused(tmp_path):
    (tmp_path / "a.csv").write_text("Username,Username\nalice,bobby\n", "utf-8")
    with pytest.raises(ValueError):
        pseudolog.read_records(tmp_path / "a.csv")
    (tmp_path / "b.jsonl").write_text('{"Username": "a\u2028b"}\n', "utf-8")
    assert pseudolog.read_records(tmp_path / "b.jsonl") == [{"Username": "a\u2028b"}]
    treated = tmp_path / "treated"
    treated.mkdir()
    (treated / "c.jsonl").write_text("", "utf-8")
    (tmp_path / "map.json").write_text("{}", "utf-8")
    with pytest.raises(ValueError):
        pseudolog.main(["check", str(treated), str(tmp_path / "map.json")])


@pytest.mark.parametrize("value", [
    "peer 192.0.2.9.", "TCP/192.0.2.9", "peer_2001:db8::1", "nic_aa:bb:cc:dd:ee:ff",
    "ana@example.org_file", "/home/id_alice/secret"])
def test_check_sees_identities_next_to_log_punctuation(value):
    assert pseudolog.check({"a": [{"Command": value}]}, {})


@pytest.mark.parametrize("name", ["CORP\\ana", "ana@corp.example"])
def test_check_knows_the_short_form_of_an_account(name):
    records = {"a": [{"Username": name, "Command": "ana"}]}
    treated, private_map = pseudolog.treat(records, pseudolog.NORMALIZED, bytes(32), IDENTITY_FIELDS)
    assert [f.value for f in pseudolog.check(treated, private_map)] == ["ana"]


def test_labels_say_only_the_side_and_the_shared_network():
    records = [{"Source IP": a} for a in ("10.0.0.1", "10.0.0.2", "192.0.2.1")] + [{"Source IP": "-"}]
    treated, _ = pseudolog.treat({"a.json": records}, "source", KEY, IDENTITY_FIELDS, labels=True)
    first, second, third, empty = treated["a.json"]
    assert first["Source IP.network"] == second["Source IP.network"] != third["Source IP.network"]
    assert (first["Source IP.internal"], third["Source IP.internal"]) == ("yes", "no")
    assert empty == {"Source IP": "-"} and "10.0.0" not in json.dumps(treated)


def test_labels_never_overwrite_a_field():
    records = [{"Source IP": "192.0.2.1", "Source IP.network": "mine"}]
    with pytest.raises(ValueError):
        pseudolog.treat({"a.json": records}, "source", KEY, IDENTITY_FIELDS, labels=True)
