"""Two invented machines that open connections at the same time."""
import json

import joins

GUID = {"PC1": "{aaaa-1}", "PC2": "{bbbb-1}"}
ADDRESS = {"PC1": "10.0.0.1", "PC2": "10.0.0.2"}


def line(channel, code, machine, second, **fields):
    return json.dumps({"Channel": channel, "EventID": code, "Hostname": machine, "ProcessId": "7",
                       "EventTime": f"2020-05-01 10:00:{second:02d}"} | fields).encode()


def lines():
    found = []
    for i, machine in enumerate(("PC1", "PC2")):
        port = str(5000 + i)
        found += [
            line("Microsoft-Windows-Sysmon/Operational", 1, machine, 1, ProcessGuid=GUID[machine]),
            line("Microsoft-Windows-Sysmon/Operational", 3, machine, 10, ProcessGuid=GUID[machine],
                 SourceIp=ADDRESS[machine], SourcePort=port, DestinationIp="10.0.0.9",
                 DestinationPort="445", Protocol="tcp", Initiated="true"),
            line("Security", 5156, machine, 9, SourceAddress=ADDRESS[machine], SourcePort=port,
                 DestAddress="10.0.0.9", DestPort="445", Protocol="6"),
            line("Security", 4624, "DC", 11, LogonType="3", IpPort=port,
                 IpAddress="::ffff:" + ADDRESS[machine])]
    return found


def report(monkeypatch):
    monkeypatch.setattr(joins.apt29, "MINIMUM", 1)
    return joins.study(lines())


def test_the_scope_decides_which_joins_are_pointed_out(monkeypatch):
    found = report(monkeypatch)["joins"]["60"]
    for question in ("process", "logon"):
        seen = {s: (r["correct"], r["pointed"]) for s, r in found[question].items()}
        assert seen["input"] == seen["token_global"] == (2, 2)
        assert seen["token_family"] == (0, 0) and seen["window_only"] == (2, 4)
    assert found["process"]["token_field"]["correct"] == 2
    assert found["logon"]["token_field"]["correct"] == 0


def test_technical_fields_pair_the_codes_of_two_sources(monkeypatch):
    linked = report(monkeypatch)["technical_link"]
    assert linked["machine"] == {"paired": 2, "right": 2, "common": 2}
    assert linked["address"] == {"paired": 3, "right": 3, "common": 3}


def test_a_tie_pairs_nothing():
    assert joins.mutual(joins.Counter({("a", "x"): 1, ("a", "y"): 1})) == set()


def test_exposure_grows_with_the_scope(monkeypatch):
    seen = {k: v["occurrences"] for k, v in report(monkeypatch)["adversary"]["sample"].items()}
    assert seen["token_family"] <= seen["token_field"] <= seen["token_global"]
