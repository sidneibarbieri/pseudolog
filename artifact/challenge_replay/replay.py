"""Run each documented challenge as a declarative query and score its candidate set."""
from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from telemetry import Record, is_present, start_time, text
from treatments import REDACTED, Treated

UNIQUE, AMBIGUOUS, CONTRADICTED = "unique", "ambiguous", "contradicted"


@dataclass(frozen=True)
class Challenge:
    id: str
    family: str
    kind: str                      # "identity" or "technical"
    select: str                    # field that holds the answer
    pick: str                      # distinct | top | rare | first | last | count
    answer: str
    where: dict[str, str] = field(default_factory=dict)
    exclude: dict[str, str] = field(default_factory=dict)
    capture: str | None = None     # regex whose first group is the answer


@dataclass(frozen=True)
class Outcome:
    challenge: str
    kind: str
    verdict: str
    candidates: int


def load_challenges(path: Path) -> list[Challenge]:
    return [Challenge(**item) for item in json.loads(path.read_text(encoding="utf-8"))]


def matches(record: Record, challenge: Challenge) -> bool:
    kept = all(re.search(p, text(record, f), re.I) for f, p in challenge.where.items())
    return kept and not any(re.search(p, text(record, f), re.I)
                            for f, p in challenge.exclude.items())


def _values(record: Record, challenge: Challenge) -> list[str]:
    value = text(record, challenge.select)
    if not is_present(value):
        return []
    return [value] if challenge.capture is None else re.findall(challenge.capture, value)


def candidates(records: list[Record], challenge: Challenge) -> set[str]:
    selected = [record for record in records if matches(record, challenge)]
    if challenge.pick in {"first", "last"}:
        edge = (min if challenge.pick == "first" else max)(
            time for record in selected if (time := start_time(record)) is not None)
        selected = [record for record in selected if start_time(record) == edge]
    counts = Counter(value for record in selected for value in _values(record, challenge))
    if challenge.pick == "count":
        return {str(len(counts))}
    if challenge.pick == "top":
        peak = max(counts.values(), default=0)
        return {value for value, count in counts.items() if count == peak}
    if challenge.pick == "rare":
        return {value for value, count in counts.items() if count == 1}
    return set(counts)


def score(treated: Treated, challenge: Challenge) -> Outcome:
    """A value answers a challenge only if it stands for one entity, the expected one."""
    found = candidates(treated.corpus[challenge.family], challenge)
    origins = treated.origins[challenge.family]
    resolved = {value: _original(value, challenge, origins) for value in found}
    hits = [value for value, original in resolved.items() if original == {challenge.answer}]
    verdict = (CONTRADICTED if not hits else UNIQUE if len(found) == 1 else AMBIGUOUS)
    return Outcome(challenge.id, challenge.kind, verdict, len(found))


def _original(value: str, challenge: Challenge, origins: dict[str, set[str]]) -> set[str]:
    if value == REDACTED:  # a removal mark names nobody, even where it hides a single value
        return set()
    if value not in origins:
        return {value}
    if challenge.capture is None:
        return origins[value]
    return {match for original in origins[value]
            for match in (re.findall(challenge.capture, original) or [original])}
