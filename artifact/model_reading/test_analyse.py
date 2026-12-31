"""Invented answers with a known score go through the whole analysis."""
import json

import pytest

import analyse
from items import CONDITIONS, build_items, render
from render_model import macros, rows
from test_items import CORPUS

ITEMS = {item.id: item for item in build_items(CORPUS)}
PROMPTS = {(name, c): render(item, c) for name, item in ITEMS.items() for c in CONDITIONS}


def perfect_reader(item, prompt):
    return next((t for t, value in prompt.restore.items() if value == item.answer), item.answer)


def write_answers(path, skip=(), wrong=()):
    path.write_text("".join(
        json.dumps({"item": i, "condition": c, "tokens": 1, "reply": json.dumps(
            {"resposta": "errada" if (i, c) in wrong else perfect_reader(ITEMS[i], p)})}) + "\n"
        for (i, c), p in PROMPTS.items() if (i, c) not in skip), encoding="utf-8")


@pytest.fixture
def answers(tmp_path, monkeypatch):
    monkeypatch.setattr(analyse, "answers_file", lambda model: tmp_path / "answers")
    return tmp_path / "answers"


def test_a_perfect_reader_shows_no_difference(answers):
    write_answers(answers)
    result = analyse.summarize("m", ITEMS, PROMPTS)
    assert set(result["correct"].values()) == {len(ITEMS)}
    assert result["versus_original"]["marker"] == {
        "gained": 0, "lost": 0, "interval": [0, 0], "p": 1.0}


def test_losses_are_counted_against_the_same_item(answers):
    lost = [(i, "opaque") for i in list(ITEMS)[:4]]
    write_answers(answers, wrong=lost)
    result = analyse.summarize("m", ITEMS, PROMPTS)
    assert result["correct"]["opaque"] == len(ITEMS) - 4
    versus = result["versus_original"]["opaque"]
    assert (versus["gained"], versus["lost"]) == (0, 4) and versus["interval"][1] < 0
    reference = {f: dict.fromkeys(CONDITIONS, 4) for f in ("top", "distinct", "follow", "last")}
    report = {"items": len(ITEMS), "reference": reference, "models": dict.fromkeys(analyse.MODELS, result)}
    assert rows(report).count("$-$25 [") == 2 and r"\nCertasQwenOpaco}{12}" in macros(report)


def test_partial_answers_are_refused(answers):
    write_answers(answers, skip=[next(iter(PROMPTS))])
    with pytest.raises(AssertionError):
        analyse.summarize("m", ITEMS, PROMPTS)


def test_exposure_counts_short_names():
    prompt = next(iter(PROMPTS.values()))
    shown = analyse.exposure({("i", "marker"): prompt.__class__("login ana", {})}, {"ana"})
    assert shown["marker"] == {"prompts": 1, "values": 1}


def test_records_go_straight_to_the_local_model(monkeypatch):
    import importlib

    import ask
    monkeypatch.setattr("urllib.request.getproxies", lambda: {"http": "http://proxy.example:8888"})
    handlers = importlib.reload(ask).DIRECT.handlers
    assert not any(getattr(handler, "proxies", None) for handler in handlers)


def test_each_model_version_has_its_own_answers():
    from ask import answers_file
    assert answers_file("demo:1") != answers_file("demo:2")


def test_the_rule_answers_every_item_on_the_input_and_with_stable_replacements():
    for item in ITEMS.values():
        assert all(analyse.reference(item, c) for c in ("original", "marker", "opaque"))


def test_a_new_replacement_per_record_only_keeps_the_last_value():
    kept = {item.form for item in ITEMS.values() if analyse.reference(item, "per_record")}
    assert kept == {"last"}
