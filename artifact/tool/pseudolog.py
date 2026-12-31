"""Pseudonymize log exports, check the result with independent rules, and restore answers locally.

    pseudolog.py key    secret.key
    pseudolog.py treat  secret.key logs/*.json --out treated --map map.json [--scope source]
    pseudolog.py check  treated map.json [--terms terms.txt] [--reviewed harmless.txt] [--show]
    pseudolog.py restore map.json < answer.txt

The key and the map stay with the institution. Only the treated directory may leave it.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import secrets
import sys
import unicodedata
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "challenge_replay"), str(HERE.parent / "stress")]
from address_labels import add_labels  # noqa: E402
from exposure import USER_DIRECTORY, names_a_person  # noqa: E402
from prepared import apply_prepared, canonical, prepared  # noqa: E402
from telemetry import IDENTITY_FIELDS, Corpus, Record, address_matches, text  # noqa: E402
from treatments import MARK, REDACTED, Treatment, apply, token  # noqa: E402

KEY_BYTES = 32
FORMATS = {".json", ".jsonl", ".csv"}
EMAIL = re.compile(r"[\w.+-]+@(?:[\w-]+\.)+[a-z]{2,}(?![^\W_])", re.I)
COLONS = re.compile(r"(?<![^\W_])(?<!:)[0-9a-f]*:[0-9a-f:]*:[0-9a-f:.]*(?<!\.)(?![^\W_])(?!:)", re.I)
MAC = re.compile(r"(?<![^\W_])(?<![:-])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![^\W_])(?![:-])", re.I)
NAMES = -1                              # record number of a finding in a file or field name
SCOPES = ("source", "release", "record", "removed")
NORMALIZED = "release-normalized"      # one replacement for every spelling, in all sources


@dataclass(frozen=True)
class Finding:
    source: str
    record: int
    field: str
    rule: str
    value: str


# ---------------------------------------------------------------- files

def read_records(path: Path) -> list[Record]:
    if path.suffix == ".csv":
        with path.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            records = list(reader)
        header = reader.fieldnames or []
        if len(set(header)) != len(header) or any(None in r or None in r.values() for r in records):
            raise ValueError(f"{path.name}: repeated column names or rows of another length")
    elif path.suffix == ".jsonl":
        records = [json.loads(line) for line in path.read_text("utf-8").split("\n") if line.strip()]
    else:
        records = json.loads(path.read_text("utf-8"))
    for index, record in enumerate(records):
        nested = [f for f, v in record.items() if isinstance(v, (dict, list))]
        if nested:
            raise ValueError(f"{path.name}, record {index}: flatten nested fields first: {nested}")
    return records


def write_records(path: Path, records: list[Record]) -> None:
    if path.suffix == ".csv":
        with path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, records[0].keys() if records else [],
                                    lineterminator="\n")
            writer.writeheader()
            writer.writerows(records)
    elif path.suffix == ".jsonl":
        path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records), "utf-8")
    else:
        path.write_text(json.dumps(records, ensure_ascii=False, indent=1) + "\n", "utf-8")


def load(paths: list[Path]) -> Corpus:
    unknown = [p.name for p in paths if p.suffix not in FORMATS]
    if unknown:
        raise ValueError(f"expected {sorted(FORMATS)}, got {unknown}")
    if len({p.name for p in paths}) != len(paths):
        raise ValueError("two input files have the same name")
    return {path.name: read_records(path) for path in paths}


def write_private(path: Path, content: str) -> None:
    """Create a file only its owner can read; never overwrite a key or a map."""
    path.touch(mode=0o600, exist_ok=False)
    path.write_text(content, "utf-8")


def read_key(path: Path) -> bytes:
    key = bytes.fromhex(path.read_text("utf-8").strip())
    if len(key) != KEY_BYTES:
        raise ValueError(f"the key must have {KEY_BYTES} bytes")
    return key


# ---------------------------------------------------------------- treat and restore

def treatment(scope: str, key: bytes, fields: tuple[str, ...]) -> Treatment:
    rewrite = {
        "source": lambda value, source, index: token(value, f"source/{source}", key),
        "release": lambda value, source, index: token(value, "release", key),
        "record": lambda value, source, index: token(value, f"record/{source}/{index}", key),
        "removed": lambda value, source, index: REDACTED,
    }[scope]
    return Treatment(scope, fields, True, rewrite)


def missing_fields(corpus: Corpus, fields: tuple[str, ...]) -> list[str]:
    """Sources in which no identity field exists, usually a wrong field list."""
    return [source for source, records in corpus.items()
            if records and not any(field in record for record in records for field in fields)]


def treat(corpus: Corpus, scope: str, key: bytes,
          fields: tuple[str, ...], labels: bool = False) -> tuple[Corpus, dict[str, list[str]]]:
    """Treated records and the private map from each replacement to what it stands for."""
    result = (apply_prepared(corpus, treatment=prepared(key, fields)) if scope == NORMALIZED
              else apply(treatment(scope, key, fields), corpus))
    treated = {source: [_keep_types(old, new) for old, new in zip(corpus[source], records)]
               for source, records in result.corpus.items()}
    if labels:
        treated = add_labels(corpus, treated, key, fields)
    originals: dict[str, set[str]] = {}
    for by_token in result.origins.values():
        for replacement, values in by_token.items():
            originals.setdefault(replacement, set()).update(values)
    collisions = [r for r, values in originals.items() if r != REDACTED and len(values) > 1]
    if collisions and scope != NORMALIZED:
        raise ValueError(f"{len(collisions)} replacements stand for two identities; use a new key")
    return treated, {replacement: sorted(values) for replacement, values in originals.items()}


def _keep_types(old: Record, new: Record) -> Record:
    """Numbers, booleans and nulls that the treatment did not change keep their JSON type."""
    return {field: value if text(old, field) == new[field] else new[field]
            for field, value in old.items()}


def restore(answer: str, private_map: dict[str, list[str]]) -> str:
    """Put the original identities back; an unknown replacement stays visible as it came.

    When a normalized replacement stands for several spellings, all of them are shown.
    """
    return MARK.sub(lambda m: " | ".join(private_map.get(m.group(), [m.group()])), answer)


# ---------------------------------------------------------------- check

def check(treated: Corpus, private_map: dict[str, list[str]], terms: set[str] = frozenset(),
          reviewed: set[str] = frozenset()) -> list[Finding]:
    """Look for identities with rules the treatment does not use to find them.

    `reviewed` holds known values that a person read and judged harmless, such as "root".
    """
    harmless = set(map(_plain, reviewed))
    known = set(map(_plain, spellings({v for values in private_map.values() for v in values})))
    known -= harmless
    patterns = {"known identity": _whole_words(known),
                "institution term": _any_of(set(map(_plain, terms)))}
    names = [Finding(source, NAMES, "(name)", rule, value)
             for source, records in treated.items()
             for name in {source, *(field for record in records for field in record)}
             for rule, value in sorted(_broken_rules(name, patterns))]
    return names + [Finding(source, index, field, rule, value)
            for source, records in treated.items()
            for index, record in enumerate(records)
            for field in record
            for rule, value in sorted(_broken_rules(text(record, field), patterns))]


def spellings(names: set[str]) -> set[str]:
    """The names and their short forms, without the domain of the account or of the machine."""
    return names | {canonical(name, account) for name in names for account in (True, False)}


def _plain(value: str) -> str:
    """One form for every way of writing the same letters."""
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", value).casefold())


def _is_ipv6(value: str) -> bool:
    try:
        return any(value.strip(":")) and ipaddress.ip_address(value).version == 6
    except ValueError:
        return False


def _any_of(names: set[str]) -> str:
    return "|".join(map(re.escape, sorted(filter(None, names), key=len, reverse=True))) or "(?!)"


def _whole_words(names: set[str]) -> str:
    return rf"(?<![^\W_])(?:{_any_of(names)})(?![^\W_])"


def _broken_rules(value: str, patterns: dict[str, str]) -> set[tuple[str, str]]:
    found = {(rule, match) for rule, pattern in patterns.items()
             for match in re.findall(pattern, _plain(value))}
    addresses = [m.group() for m in address_matches(value)] + [
        candidate for candidate in COLONS.findall(value) if _is_ipv6(candidate)]
    found |= {("network address", address) for address in addresses}
    found |= {("hardware address", address) for address in MAC.findall(value)}
    found |= {("e-mail address", address) for address in EMAIL.findall(value)}
    return found | {("personal directory", name) for name in USER_DIRECTORY.findall(value)
                    if names_a_person(name)}


# ---------------------------------------------------------------- commands

def command_key(args: argparse.Namespace) -> int:
    write_private(args.key, secrets.token_hex(KEY_BYTES) + "\n")
    print(f"key written to {args.key}; keep it private")
    return 0


def command_treat(args: argparse.Namespace) -> int:
    fields = tuple(json.loads(args.fields.read_text("utf-8"))) if args.fields else IDENTITY_FIELDS
    corpus = load(args.logs)
    if without := missing_fields(corpus, fields):
        raise ValueError(f"no identity field in {without}; pass the right list with --fields")
    treated, private_map = treat(corpus, args.scope, read_key(args.key), fields, args.labels)
    args.out.mkdir(parents=True)
    write_private(args.map, json.dumps(private_map, ensure_ascii=False, indent=1) + "\n")
    for source, records in treated.items():
        write_records(args.out / source, records)
    print(f"{sum(map(len, treated.values()))} records from {len(treated)} sources, "
          f"{len(private_map)} replacements, scope {args.scope}")
    merged = sum(len(values) > 1 for values in private_map.values())
    if merged and args.scope == NORMALIZED:
        print(f"{merged} replacements join two or more spellings; read them in the map")
    print("run check before anything leaves the institution")
    return 0


def lines(path: Path | None) -> set[str]:
    return set() if path is None else {
        line.strip() for line in path.read_text("utf-8").splitlines() if line.strip()}


def _place(record: int) -> str:
    return "file or field name" if record == NAMES else f"first: record {record}"


def command_check(args: argparse.Namespace) -> int:
    treated = load(sorted(p for p in args.treated.iterdir() if p.is_file()))
    if not all(treated.values()) or not treated:
        raise ValueError(f"no records in {args.treated}, or in one of its files")
    found = check(treated, json.loads(args.map.read_text("utf-8")), lines(args.terms),
                  lines(args.reviewed))
    groups: dict[tuple[str, ...], set[int]] = defaultdict(set)
    for f in found:
        shown = (f.value,) if args.show else ()
        groups[(f.source, f.field, f.rule, *shown)].add(f.record)
    for group, records in sorted(groups.items(), key=lambda pair: -len(pair[1])):
        print(f"{len(records):>6}  {' | '.join(group)}  ({_place(min(records))})")
    refused = len({(f.source, f.record) for f in found if f.record != NAMES})
    in_names = " and file or field names" if any(f.record == NAMES for f in found) else ""
    total = sum(map(len, treated.values()))
    print(f"REFUSED: {refused} of {total} records{in_names} need review" if found
          else f"clean: {total} records")
    return int(bool(found))


def command_restore(args: argparse.Namespace) -> int:
    sys.stdout.write(restore(sys.stdin.read(), json.loads(args.map.read_text("utf-8"))))
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__,
                                   formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = root.add_subparsers(required=True)
    key = commands.add_parser("key", help="create the secret key")
    key.add_argument("key", type=Path)
    key.set_defaults(run=command_key)
    treating = commands.add_parser("treat", help="replace the identities of one or more exports")
    treating.add_argument("key", type=Path)
    treating.add_argument("logs", type=Path, nargs="+", help="JSON, JSONL or CSV, one per source")
    treating.add_argument("--out", type=Path, required=True, help="new directory")
    treating.add_argument("--map", type=Path, required=True, help="new private file")
    treating.add_argument("--scope", choices=(*SCOPES, NORMALIZED), default="source")
    treating.add_argument("--fields", type=Path, help="JSON list of the fields that name someone")
    treating.add_argument("--labels", action="store_true",
                          help="add a network code and yes/no for internal beside each address")
    treating.set_defaults(run=command_treat)
    checking = commands.add_parser("check", help="refuse treated records that still show identities")
    checking.add_argument("treated", type=Path)
    checking.add_argument("map", type=Path)
    checking.add_argument("--terms", type=Path, help="institution terms, one per line")
    checking.add_argument("--reviewed", type=Path, help="known values judged harmless, one per line")
    checking.add_argument("--show", action="store_true", help="print the values; keep the output private")
    checking.set_defaults(run=command_check)
    restoring = commands.add_parser("restore", help="put identities back into an answer")
    restoring.add_argument("map", type=Path)
    restoring.set_defaults(run=command_restore)
    return root


def main(arguments: list[str] | None = None) -> int:
    args = parser().parse_args(arguments)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
