"""Score the answers against the query on each excerpt and write aggregate counts only."""
from __future__ import annotations

import json
import random
import re
from collections import Counter, defaultdict
from math import comb
from pathlib import Path

from ask import TELEMETRY, answers_file
from items import CONDITIONS, FORMS, HERE, Item, Prompt, build_items, render
from telemetry import all_identities, load_corpus, text
from treatments import TREATMENTS, apply

MODELS = ("mistral-small3.2:latest", "qwen3.6:latest")
RESAMPLES = 10_000
COUNT_FORMS = {"distinct", "follow"}
REFUSAL = re.compile(r"^$|^(?:null|none|n/a|desconhecid[oa]|indeterminad[oa]|n[aã]o\b.*)$|placeholder|"
                     r"n[aã]o (?:é|foi) poss[ií]vel", re.I)


def parse(reply: str) -> str:
    """The answer field, or the raw text when the model did not follow the format."""
    try:
        value = json.loads(reply)
    except json.JSONDecodeError:
        return reply.strip()
    return str(value.get("resposta", "")).strip() if isinstance(value, dict) else str(value)


def is_correct(item: Item, prompt: Prompt, answer: str) -> bool:
    return prompt.restore.get(answer, answer) == item.answer


def is_abstention(answer: str) -> bool:
    return bool(REFUSAL.search(answer.strip()))


def is_miscopied(item: Item, prompt: Prompt, answer: str) -> bool:
    """For questions that ask for a value: the answer is not a value of the excerpt."""
    if item.form in COUNT_FORMS or is_abstention(answer):
        return False
    present = {text(record, field) for record in item.records for field in record}
    return prompt.restore.get(answer, answer) not in present


def solve(item: Item, records: list) -> str | None:
    """Answer the question by rule, reading only the records given; None when there is a tie."""
    values = [text(record, item.field) for record in records]
    if item.form == "distinct":
        return str(len(set(values)))
    if item.form == "follow":
        return str(values.count(values[int(re.search(r"registro (\d+)\?", item.question)[1]) - 1]))
    if item.form == "last":
        event = re.search(r'cujo "Event Name" é "(.*)"\?$', item.question, re.S)[1]
        return values[max(i for i, r in enumerate(records) if text(r, "Event Name") == event)]
    ranked = Counter(values).most_common(2)
    return None if len(ranked) == 2 and ranked[0][1] == ranked[1][1] else ranked[0][0]


def reference(item: Item, condition: str) -> bool:
    """Whether the rule still finds the answer after the treatment: what no reader can recover."""
    if condition == "original":
        return solve(item, list(item.records)) == item.answer
    name = "token_record" if condition == "per_record" else "token_family"
    treated = apply(next(t for t in TREATMENTS if t.name == name), {item.family: list(item.records)})
    found = solve(item, treated.corpus[item.family])
    origins = treated.origins[item.family]
    return (next(iter(origins[found])) if found in origins else found) == item.answer


def by_form(items: dict[str, Item], right: dict[tuple[str, str], bool]) -> dict[str, dict]:
    return {f: {c: sum(right[i, c] for i, item in items.items() if item.form == f)
                for c in CONDITIONS} for f in FORMS}


def sign_test(wins: int, losses: int) -> float:
    n = wins + losses
    tail = sum(comb(n, k) for k in range(min(wins, losses) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def interval(pairs: dict[str, list[int]]) -> list[float]:
    """95% interval of the mean paired difference, resampling items within each source."""
    rng = random.Random(0)
    size = sum(map(len, pairs.values()))
    means = sorted(sum(sum(rng.choices(group, k=len(group))) for group in pairs.values()) / size
                   for _ in range(RESAMPLES))
    return [round(means[int(RESAMPLES * q)], 4) for q in (0.025, 0.975)]


def compare(items: dict[str, Item], correct: dict, condition: str) -> dict:
    pairs, wins, losses = defaultdict(list), 0, 0
    for name, item in items.items():
        difference = correct[name, condition] - correct[name, "original"]
        pairs[item.family].append(difference)
        wins += difference > 0
        losses += difference < 0
    return {"gained": wins, "lost": losses, "interval": interval(pairs),
            "p": round(sign_test(wins, losses), 4)}


def summarize(model: str, items: dict[str, Item], prompts: dict) -> dict:
    rows = [json.loads(line) for line in answers_file(model).read_text("utf-8").splitlines()]
    replies = {(row["item"], row["condition"]): parse(row["reply"]) for row in rows}
    assert set(replies) == set(prompts), "every item must be answered under every condition"
    correct = {key: is_correct(items[key[0]], prompts[key], answer)
               for key, answer in replies.items()}
    miscopied = {key: is_miscopied(items[key[0]], prompts[key], answer)
                 for key, answer in replies.items()}
    tokens = {(row["item"], row["condition"]): row["tokens"] for row in rows}
    return {
        "correct": {c: sum(correct[i, c] for i in items) for c in CONDITIONS},
        "by_form": by_form(items, correct),
        "miscopied": {c: sum(miscopied[i, c] for i in items) for c in CONDITIONS},
        "abstained": {c: sum(is_abstention(replies[i, c]) for i in items) for c in CONDITIONS},
        "tokens": {c: sum(tokens[i, c] for i in items) for c in CONDITIONS},
        "versus_original": {c: compare(items, correct, c) for c in CONDITIONS[1:]},
    }


def exposure(prompts: dict, originals: set[str]) -> dict[str, dict[str, int]]:
    """Identities of the whole corpus that remain readable in the texts sent to the model."""
    names = re.compile(r"(?<![\w.])(?:" + "|".join(
        map(re.escape, sorted(originals, key=len, reverse=True)))
        + r")(?![\w])")
    result = {c: {"prompts": 0, "values": set()} for c in CONDITIONS}
    for (_, condition), prompt in prompts.items():
        found = set(names.findall(prompt.text))
        result[condition]["prompts"] += bool(found)
        result[condition]["values"] |= found
    return {c: {"prompts": r["prompts"], "values": len(r["values"])} for c, r in result.items()}


def main() -> None:
    corpus = load_corpus(TELEMETRY)
    items = {item.id: item for item in build_items(corpus)}
    prompts = {(name, c): render(item, c) for name, item in items.items() for c in CONDITIONS}
    originals = set().union(*(all_identities(r) for records in corpus.values() for r in records))
    rule = {(i, c): reference(item, c) for i, item in items.items() for c in CONDITIONS}
    report = {"items": len(items), "form_sizes": dict(Counter(i.form for i in items.values())),
              "reference": by_form(items, rule), "exposure": exposure(prompts, originals),
              "models": {m: summarize(m, items, prompts) for m in MODELS
                         if answers_file(m).exists()}}
    (HERE / "results.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
