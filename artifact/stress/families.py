"""Seven families of questions that depend on what a value says or on how far a replacement reached."""
from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import dataclass

import prepared  # noqa: F401  (adds the study modules to the path)
from queries import MIN_RECORDS, TOP_VALUES, fields_of, filters, interval, select
from telemetry import IDENTITY_FIELDS, Corpus, Record, is_ipv4, is_present, start_time, text
from treatments import MARK, REDACTED, Treated

EARLIER_MARK = re.compile(r"_[0-9a-f]{4,}")  # left on names by the treatment before this study
INTERNAL = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
ROOT = re.compile(r"[a-z]{2,}", re.I)
FAMILIES = ("network", "internal", "convention", "pivot_field", "pivot_text", "pivot_values",
            "sequence")
SELECTED = FAMILIES[:3]
Answer = tuple | None


@dataclass(frozen=True)
class Question:
    source: str
    family: str
    field: str
    start: int                      # position of the record the analyst starts from
    where: tuple[str, str] | None = None
    other: str = ""


def network(value: str) -> str | None:
    if is_ipv4(value):
        return value.rsplit(".", 1)[0]
    return value.removeprefix("rede_") if value.startswith("rede_") else None


def internal(value: str) -> bool | None:
    prefix = network(value)
    return None if prefix is None else any(ipaddress.ip_address(prefix + ".1") in n for n in INTERNAL)


def root(value: str) -> str | None:
    """The letters a name starts with; a replacement says nothing about the name."""
    if MARK.fullmatch(value) or value == REDACTED or is_ipv4(value) or EARLIER_MARK.search(value):
        return None
    found = ROOT.match(value.strip('"'))
    return found.group().lower() if found else None


READ = {"network": network, "internal": internal, "convention": root}


def ask(records: list[Record], positions: list[int], question: Question) -> Answer:
    """Record positions, or identities for the last two families; None when nothing can be read."""
    value = text(records[question.start], question.field)
    if value == REDACTED:
        return None
    if question.family in SELECTED:
        return _same_reading(records, positions, question, value)
    if question.family.startswith("pivot_") and question.family != "pivot_values":
        return _mentions(records, question, value)
    held = [r for r in records if text(r, question.field) == value]
    if question.family == "pivot_values":
        return tuple(sorted({v for r in held if is_present(v := text(r, question.other))}))
    timed = [(t, i, v) for i, r in enumerate(held)
             if (t := start_time(r)) is not None and is_present(v := text(r, question.other))]
    return tuple(v for _, _, v in sorted(timed)) if len({t for t, _, _ in timed}) > 1 else ()


def _same_reading(records: list[Record], positions: list[int], question: Question,
                  value: str) -> Answer:
    read = READ[question.family]
    wanted = True if question.family == "internal" else read(value)
    if read(value) is None:
        return None
    return tuple(i for i in positions
                 if is_present(v := text(records[i], question.field)) and read(v) == wanted)


def _mentions(records: list[Record], question: Question, value: str) -> Answer:
    pattern = re.compile(r"(?<![\w.])" + re.escape(value) + r"(?!\w)", re.I)
    inside = question.family == "pivot_field"
    return tuple(i for i, r in enumerate(records) if any(
        f != question.field and (f in IDENTITY_FIELDS) == inside and pattern.search(text(r, f))
        for f in r))


def _first(records: list[Record], positions: list[int], field: str, value: str) -> int:
    return next(i for i in positions if text(records[i], field) == value)


def _ranked(records: list[Record], positions: list[int], field: str) -> list[str]:
    counts = Counter(v for i in positions if is_present(v := text(records[i], field)))
    return sorted(counts, key=lambda v: (-counts[v], v))


def generate(corpus: Corpus) -> dict[Question, tuple]:
    """Every question the protocol allows, with its answer on the input."""
    found: dict[Question, tuple] = {}
    for source, records in corpus.items():
        everywhere = list(range(len(records)))
        fields = [f for f in fields_of(records) if f in IDENTITY_FIELDS]
        for where in filters(records):
            positions = [i for i in everywhere if where is None or text(records[i], where[0]) == where[1]]
            if len(positions) >= MIN_RECORDS:
                for field in fields:
                    found |= _selected(source, records, positions, field, where)
        for field in fields:
            for value in _ranked(records, everywhere, field)[:TOP_VALUES]:
                if sum(c.isalnum() for c in value) >= 2:
                    start = _first(records, everywhere, field, value)
                    found |= _followed(source, records, field, start, fields)
    return found


def _selected(source: str, records: list[Record], positions: list[int], field: str,
              where: tuple[str, str] | None) -> dict[Question, tuple]:
    found, ranked = {}, _ranked(records, positions, field)
    for family in SELECTED:
        readable = [v for v in ranked if READ[family](v) is not None]
        if not readable:
            continue
        read = READ[family]
        peers = {v for v in readable if read(v) == read(readable[0])}
        varied = len(set(map(read, readable))) == 2 if family == "internal" else len(peers) > 1
        if varied:
            question = Question(source, family, field,
                                _first(records, positions, field, readable[0]), where)
            found[question] = ask(records, positions, question)
    return found


def _followed(source: str, records: list[Record], field: str, start: int,
              fields: list[str]) -> dict[Question, tuple]:
    questions = [Question(source, family, field, start) for family in ("pivot_field", "pivot_text")]
    questions += [Question(source, family, field, start, other=other)
                  for family in ("pivot_values", "sequence") for other in fields if other != field]
    answers = {q: ask(records, [], q) for q in questions}
    return {q: a for q, a in answers.items() if a and (q.family != "sequence" or len(a) >= 3)}


def kept(treated: Treated, corpus: Corpus, questions: dict[Question, tuple]) -> dict[Question, bool]:
    """The filter is the analyst's, on the treated records; positions are those of the source."""
    chosen: dict[tuple, list[int]] = {}
    outcome = {}
    for question, expected in questions.items():
        records = treated.corpus[question.source]
        key = question.source, question.where
        if question.where and key not in chosen:
            field, value = question.where
            chosen[key] = [i for i, r in enumerate(records) if text(r, field) == value]
        positions = chosen.get(key, range(len(records)))
        answer = ask(records, positions, question)
        if answer and question.family in ("pivot_values", "sequence"):
            answer = _restored(answer, treated.origins[question.source], question.family)
        outcome[question] = answer == expected
    return outcome


def _restored(answer: tuple, origins: dict[str, set[str]], family: str) -> Answer:
    originals = [origins.get(value, {value}) for value in answer]
    if REDACTED in answer or any(len(o) != 1 for o in originals):
        return None
    values = [next(iter(o)) for o in originals]
    return tuple(sorted(values)) if family == "pivot_values" else tuple(values)


def summary(outcome: dict[Question, bool]) -> dict[str, dict]:
    report = {}
    for family in FAMILIES:
        groups: dict[tuple[str, str], list[bool]] = defaultdict(list)
        for question, ok in outcome.items():
            if question.family == family:
                groups[question.source, question.field].append(ok)
        if groups:
            report[family] = {"questions": sum(map(len, groups.values())),
                              "kept": sum(map(sum, groups.values())), "groups": len(groups),
                              "sources": len({s for s, _ in groups}),
                              "interval": interval(list(groups.values()))}
    return report
