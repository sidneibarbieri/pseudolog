"""Build questions about short log excerpts whose answers a query computes."""
from __future__ import annotations

import random
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "challenge_replay"))

from telemetry import IDENTITY_FIELDS, Corpus, Record, is_ipv4, is_present, text  # noqa: E402
from treatments import MARK, TREATMENTS, apply  # noqa: E402

RECORDS, REPLICAS, SEED = 15, 4, 20261230
MAX_VALUE = 200
FORMS = ("top", "distinct", "follow", "last")
CONDITIONS = ("original", "marker", "opaque", "per_record")
TREATMENT = {t.name: t for t in TREATMENTS}
MAC = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
NOTICE = ("Registros de segurança. Identidades podem aparecer como substitutos, por exemplo $IP_1 ou "
          "id_0f3a. Trate um substituto como um valor comum e responda com ele, se for o caso.")
KIND = {"Username": "CONTA", "Account Name (custom)": "CONTA", "User Domain (custom)": "DOMINIO"}


@dataclass(frozen=True)
class Item:
    id: str
    family: str
    form: str
    field: str
    records: tuple[Record, ...]
    question: str
    answer: str


@dataclass(frozen=True)
class Prompt:
    text: str
    restore: dict[str, str]  # replacement -> original value


def shorten(record: Record) -> Record:
    """Keep present fields and cut long values at a space, so no address is split."""
    kept = {field: text(record, field) for field in record if is_present(text(record, field))}
    return {field: value if len(value) <= MAX_VALUE else value[:MAX_VALUE].rsplit(" ", 1)[0]
            for field, value in kept.items()}


def varied_fields(records: list[Record]) -> list[str]:
    return [field for field in IDENTITY_FIELDS
            if len({text(r, field) for r in records if is_present(text(r, field))}) >= 3]


def _question(form: str, field: str, records: list[Record],
              rng: random.Random) -> tuple[str, str] | None:
    """Question and answer, or None when this excerpt has no single answer."""
    values = [text(record, field) for record in records]
    if not all(map(is_present, values)):
        return None
    counts = Counter(values)
    if form == "distinct":
        return (f'Quantos valores distintos o campo "{field}" tem nos registros?', str(len(counts)))
    if form == "top":
        (value, first), *rest = counts.most_common()
        if first < 2 or (rest and rest[0][1] == first):
            return None
        return f'Qual é o valor mais frequente do campo "{field}"?', value
    if form == "follow":
        repeated = [i for i, value in enumerate(values) if 1 < counts[value] < len(values)]
        if not repeated:
            return None
        index = rng.choice(repeated)
        return (f'Quantos registros, contando o próprio, têm no campo "{field}" o mesmo valor que '
                f'o registro {index + 1}?', str(counts[values[index]]))
    events = [text(record, "Event Name") for record in records]
    event = rng.choice(sorted(set(events)))
    last = max(i for i, name in enumerate(events) if name == event)
    return (f'Qual é o valor do campo "{field}" no último registro da lista cujo "Event Name" é '
            f'"{event}"?', values[last])


def build_items(corpus: Corpus) -> list[Item]:
    items = []
    for family, records in corpus.items():
        fields = varied_fields(records)
        if not fields:
            continue
        for form in FORMS:
            for replica in range(REPLICAS):
                rng = random.Random(f"{SEED}/{family}/{form}/{replica}")
                if item := _draw(family, form, replica, fields, records, rng):
                    items.append(item)
    return items


def _draw(family: str, form: str, replica: int, fields: list[str], records: list[Record],
          rng: random.Random, attempts: int = 3000) -> Item | None:
    for _ in range(attempts):
        field = rng.choice(fields)
        excerpt = [shorten(record) for record in rng.sample(records, RECORDS)]
        if found := _question(form, field, excerpt, rng):
            return Item(f"{family}-{form}-{replica}", family, form, field, tuple(excerpt), *found)
    return None


def _kind(value: str, records: list[Record]) -> str:
    if is_ipv4(value):
        return "IP"
    if MAC.fullmatch(value):
        return "MAC"
    fields = {field for record in records for field in record if text(record, field) == value}
    return next((KIND[field] for field in KIND if field in fields), "HOST")


def render(item: Item, condition: str) -> Prompt:
    records, restore = list(item.records), {}
    if condition != "original":
        name = "token_record" if condition == "per_record" else "token_family"
        treated = apply(TREATMENT[name], {item.family: records})
        restore = {token: next(iter(o)) for token, o in treated.origins[item.family].items()}
        records = treated.corpus[item.family]
    lines = [f"Registro {i}\n" + "\n".join(f"{field}: {value}" for field, value in record.items())
             for i, record in enumerate(records, 1)]
    body = "\n\n".join(lines)
    if condition in ("marker", "per_record"):
        names = _marker_names(body, restore, list(item.records))
        body = MARK.sub(lambda match: names.get(match.group(), match.group()), body)
        restore = {names[token]: value for token, value in restore.items() if token in names}
    return Prompt(f"{NOTICE}\n\n{body}\n\nPergunta: {item.question}\n"
                  'Responda somente com JSON: {"resposta": "<valor>"}', restore)


def _marker_names(body: str, restore: dict[str, str], records: list[Record]) -> dict[str, str]:
    """Number markers by kind in the order they appear: $IP_1, $IP_2, $CONTA_1."""
    totals, names = Counter(), {}
    for token in MARK.findall(body):
        if token in restore and token not in names:
            kind = _kind(restore[token], records)
            totals[kind] += 1
            names[token] = f"${kind}_{totals[kind]}"
    return names
