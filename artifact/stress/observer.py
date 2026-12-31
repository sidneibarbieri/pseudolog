"""An adversary that sees only the released text and a list of counts, to check adversary.py."""
from __future__ import annotations

import argparse
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path

from prepared import HERE
import run
from telemetry import Corpus, load_corpus
from treatments import TREATMENTS, Treated, apply

GUESSES = 1000
REPLACEMENT = re.compile(r"id_[0-9a-f]{16}")


def released_counts(lines: list[str]) -> Counter:
    return Counter(mark for line in lines for mark in set(REPLACEMENT.findall(line)))


def is_address(name: str) -> bool:
    return name.count(".") == 3 and name.replace(".", "").isdigit()


def outside_counts(records: list[dict], identities: set[str]) -> Counter:
    """Plain text search on the input: in how many records each identity is written."""
    lines = ["\n".join(map(str, r.values())) for r in records]
    found: Counter = Counter()
    for identity in identities:
        pattern = re.compile(r"(?<![\w.])" + re.escape(identity) + r"(?!\w|\.\d)")
        found[identity] = sum(identity in line and bool(pattern.search(line)) for line in lines)
    return found


def guess(released: Counter, outside: Counter, rng: random.Random,
          addresses: frozenset[str] = frozenset()) -> dict[str, str]:
    """Pair replacements and identities of the same type and count, in random order."""
    waiting: dict[tuple[bool, int], list[str]] = defaultdict(list)
    for identity in sorted(outside):
        waiting[is_address(identity), outside[identity]].append(identity)
    for names in waiting.values():
        rng.shuffle(names)
    alike = {mark: waiting[mark in addresses, n] for mark, n in sorted(released.items())}
    return {mark: names.pop() for mark, names in alike.items() if names}


def attack(corpus: Corpus, treated: Treated, guesses: int = GUESSES,
           miscounts: bool = True) -> dict[str, float]:
    """Without `miscounts`, the outside list is corrected where a name also sits inside another."""
    right = covered = size = total = same_count = 0.0
    for source, records in corpus.items():
        owner = {mark: next(iter(v)) for mark, v in treated.origins[source].items()}
        released = released_counts([json.dumps(r, ensure_ascii=False) for r in treated.corpus[source]])
        outside = outside_counts(records, set(owner.values()))
        same_count += sum(outside[owner[m]] == n for m, n in released.items())
        if not miscounts:
            outside.update({owner[m]: n - outside[owner[m]] for m, n in released.items()})
        rng = random.Random(source)
        addresses = frozenset(mark for mark, name in owner.items() if is_address(name))
        for _ in range(guesses):
            hits = [m for m, name in guess(released, outside, rng, addresses).items() if owner[m] == name]
            right += len(hits) / guesses
            covered += sum(released[m] for m in hits) / guesses
        size += len(released)
        total += released.total()
    return {"identities": round(right / size, 4), "occurrences": round(covered / total, 4),
            "miscounted": int(size - same_count)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--telemetry", type=Path, default=run.TELEMETRY)
    parser.add_argument("--output", type=Path, default=HERE / "observer.json")
    args = parser.parse_args()
    corpus = load_corpus(args.telemetry)
    treated = apply(next(t for t in TREATMENTS if t.name == "token_family"), corpus)
    args.output.write_text(json.dumps(
        {"plain_search": attack(corpus, treated),
         "corrected": attack(corpus, treated, miscounts=False)}, indent=1) + "\n", "utf-8")
    print(f"independent adversary in {args.output}")


if __name__ == "__main__":
    main()
