"""Score the answers against the query on each excerpt and write aggregate counts only."""
from __future__ import annotations

import json
import random
import re
from collections import defaultdict
from math import comb
from pathlib import Path

from ask import TELEMETRY, answers_file
from items import CONDITIONS, FORMS, HERE, Item, Prompt, build_items, render
from telemetry import all_identities, load_corpus, text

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
        "by_form": {f: {c: sum(correct[i, c] for i, item in items.items() if item.form == f)
                        for c in CONDITIONS} for f in FORMS},
        "miscopied": {c: sum(miscopied[i, c] for i in items) for c in CONDITIONS},
        "abstained": {c: sum(is_abstention(replies[i, c]) for i in items) for c in CONDITIONS},
        "tokens": {c: sum(tokens[i, c] for i in items) for c in CONDITIONS},
        "versus_original": {c: compare(items, correct, c) for c in CONDITIONS[1:]},
    }


def exposure(prompts: dict, originals: set[str]) -> dict[str, dict[str, int]]:
    """Identities of the whole corpus that remain readable in the texts sent to the model."""
    names = re.compile(r"(?<![\w.])(?:" + "|".join(
        map(re.escape, sorted((o for o in originals if len(o) >= 4), key=len, reverse=True)))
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
    report = {"items": len(items), "exposure": exposure(prompts, originals),
              "models": {m: summarize(m, items, prompts) for m in MODELS
                         if answers_file(m).exists()}}
    (HERE / "results.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
