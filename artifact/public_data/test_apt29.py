"""Invented events in the format of the public files."""
import json

import pytest

import apt29


@pytest.fixture(autouse=True)
def small_channels(monkeypatch):
    monkeypatch.setattr(apt29, "MINIMUM", 10)


def event(channel, number, **fields):
    return json.dumps({"Channel": channel, "EventID": 3, "Hostname": "PC1.LAB.LOCAL",
                       "EventTime": f"2020-05-01 10:{number:02d}:00"} | fields).encode()


def day():
    sysmon = [event("Microsoft-Windows-Sysmon/Operational", i, SourceIp=f"10.0.{i % 2}.{i % 6}",
                    AccountName="SYSTEM", User="LAB\\ana") for i in range(24)]
    security = [event(name, i, IpAddress=f"::ffff:10.0.0.{i % 4}", SubjectUserName="ana")
                for name in ("Security", "security") for i in range(12)]
    return apt29.Day().read(sysmon + security + [event("Application", 1)])


def test_events_reach_the_fields_and_channels_of_the_study():
    found = day()
    assert dict(found.records) == {"Sysmon": 24, "Security": 24}
    record = found.corpus()["Security"][1]
    assert record["Source IP"] == "10.0.0.1" and record["Username"] == "ana"


def test_what_two_channels_share_is_told_apart():
    (pair,) = apt29.shared_pairs(day())
    assert (pair["machines"], pair["addresses"], pair["other_names"]) == (1, 2, 0)
    assert pair["gap_days"] == 0


def test_the_sample_is_bounded_and_does_not_depend_on_the_order(monkeypatch):
    monkeypatch.setattr(apt29, "PER_EVENT", 5)
    lines = [event("Security", i, SubjectUserName=f"u{i}") for i in range(30)]
    picked = [sorted(r["Username"] for r in apt29.Day().read(order).corpus()["Security"])
              for order in (lines, lines[::-1])]
    assert picked[0] == picked[1] and len(picked[0]) == 5


def test_the_study_runs_and_orders_the_treatments():
    report = apt29.study(day())
    seen = {n: v["occurrences"] for n, v in report["adversary"].items()}
    assert report["treatments"]["token_family"]["queries"]["kept"] > 0
    assert seen["all_removed"] <= seen["token_family"] <= seen["labels"]
