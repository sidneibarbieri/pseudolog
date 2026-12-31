"""Network questions of other sizes, and what a label of the size of the question exposes."""
from __future__ import annotations

import argparse
import ipaddress
import json
from collections import defaultdict
from pathlib import Path
from typing import Callable

import adversary
import labels
from families import _first, _ranked
from prepared import HERE
import run
from address_labels import NETWORK, is_internal
from queries import MIN_RECORDS, fields_of, filters
from telemetry import IDENTITY_FIELDS, Corpus, Record, is_ipv4, is_present, load_corpus, text
from treatments import TREATMENTS, apply

LENGTHS = (16, 20, 24, 28)
READABLE = ("token_family", "prefix", "ip_24")  # treatments that keep the address field itself
Read = Callable[[Record, str], object]


def prefix(value: str, length: int) -> int | None:
    """The first bits, when the released value still shows that many."""
    shown = value.removeprefix("rede_") if value.startswith("rede_") else None
    if shown is not None:
        return int(ipaddress.ip_address(shown + ".0")) >> (32 - length) if length <= 24 else None
    return int(ipaddress.ip_address(value)) >> (32 - length) if is_ipv4(value) else None


def same(records: list[Record], positions: list[int], field: str, start: int, read: Read) -> tuple | None:
    wanted = read(records[start], field)
    return None if wanted is None else tuple(i for i in positions if read(records[i], field) == wanted)


def questions(corpus: Corpus, length: int) -> dict[tuple, tuple]:
    """The generation of the /24 questions, with another size of network."""
    read: Read = lambda record, field: prefix(text(record, field), length)
    found = {}
    for source, records in corpus.items():
        for where in filters(records):
            positions = [i for i, r in enumerate(records) if where is None or text(r, where[0]) == where[1]]
            if len(positions) < MIN_RECORDS:
                continue
            for field in (f for f in fields_of(records) if f in IDENTITY_FIELDS):
                addresses = [v for v in _ranked(records, positions, field) if is_ipv4(v)]
                if addresses and sum(prefix(v, length) == prefix(addresses[0], length)
                                     for v in addresses) > 1:
                    start = _first(records, positions, field, addresses[0])
                    found[source, field, start, where] = same(records, positions, field, start, read)
    return found


def answered(released: Corpus, asked: dict[tuple, tuple], read: Read) -> int:
    kept = 0
    for (source, field, start, where), expected in asked.items():
        records = released[source]
        positions = [i for i, r in enumerate(records) if where is None or text(r, where[0]) == where[1]]
        kept += same(records, positions, field, start, read) == expected
    return kept


def coded(counts: adversary.Counts, length: int) -> dict[tuple[str, str], object]:
    """What a code of this size and the internal flag leave in sight of each identity."""
    view: dict[tuple[str, str], object] = {}
    for source, counter in counts.items():
        groups = defaultdict(list)
        for v in filter(is_ipv4, counter):
            groups[prefix(v, length)].append(counter[v])
        for v, n in counter.items():
            view[source, v] = (n, is_internal(v), tuple(sorted(groups[prefix(v, length)]))) \
                if is_ipv4(v) else (n,)
    return view


def study(corpus: Corpus) -> dict[str, dict]:
    counts = adversary.occurrences(corpus)
    released = {name: apply(next(t for t in TREATMENTS if t.name == name), corpus).corpus
                for name in READABLE}
    with_labels = labels.labelled(corpus).corpus
    report = {}
    for length in LENGTHS:
        asked = questions(corpus, length)
        shown: Read = lambda record, field: prefix(text(record, field), length)
        code: Read = lambda record, field: text(record, field + NETWORK) or None
        report[str(length)] = {
            "questions": len(asked),
            "kept": {n: answered(c, asked, shown) for n, c in released.items()}
            | {"labels": answered(with_labels, asked, code)},
            "label_of_this_size": adversary.expected(coded(counts, length), counts)}
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--telemetry", type=Path, default=run.TELEMETRY)
    parser.add_argument("--output", type=Path, default=HERE / "sizes.json")
    args = parser.parse_args()
    report = study(load_corpus(args.telemetry))
    args.output.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
    print(f"other network sizes in {args.output}")


if __name__ == "__main__":
    main()
