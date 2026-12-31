from items import build_items, render

CORPUS = {"a": [{"Source IP": f"10.0.0.{i % 6 + 1}", "Username": f"pessoa{i % 6}",
                 "Command": f"ping 10.0.0.{i % 6 + 1}", "Event Name": f"E{i % 2}"}
                for i in range(40)]}


def test_replacements_hide_originals_and_restore_the_answer():
    for item in build_items(CORPUS):
        for condition in ("marker", "opaque"):
            prompt = render(item, condition)
            assert "10.0.0." not in prompt.text and "pessoa" not in prompt.text
            assert set(prompt.restore.values()) >= {r[item.field] for r in item.records}
            assert len(set(prompt.restore.values())) == len(prompt.restore)


def test_every_form_is_drawn_and_items_are_reproducible():
    items = build_items(CORPUS)
    assert len(items) == 16 and items == build_items(CORPUS)


def test_marker_repeats_within_excerpt_only_when_stable():
    item = next(i for i in build_items(CORPUS) if i.form == "top" and i.field == "Source IP")
    assert render(item, "marker").text.count("$IP_1\n") > 2
    assert render(item, "per_record").text.count("Source IP: $IP_1\n") == 1


def test_scoring_restores_markers_and_flags_values_outside_the_excerpt():
    from analyse import is_correct, is_miscopied, sign_test
    item = next(i for i in build_items(CORPUS) if i.form == "top")
    prompt = render(item, "marker")
    right = next(marker for marker, value in prompt.restore.items() if value == item.answer)
    assert is_correct(item, prompt, right) and not is_miscopied(item, prompt, right)
    assert is_miscopied(item, prompt, "$IP_999")
    assert sign_test(0, 5) == 0.0625
