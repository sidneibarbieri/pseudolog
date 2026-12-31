"""How often a short value left in free text names an account, by a public rule for each field."""
from __future__ import annotations

import re

from prepared import HERE  # noqa: F401  (adds the study modules to the path)
from telemetry import IDENTITY_FIELDS, Corpus, text
from treatments import MIN_NAME_LENGTH, is_present, is_ipv4

# The field where the word is an account: the program that ran, or a command that names it.
ACCOUNT_FIELDS = re.compile(r"application|command", re.I)
SYSTEM_WORDS = {"root", "user", "nt", "/"}  # default account, common word, Windows NT, web root


def study(corpus: Corpus) -> dict[str, object]:
    names = {v.lower() for records in corpus.values() for r in records for f in IDENTITY_FIELDS
             if is_present(v := text(r, f)) and len(v) < MIN_NAME_LENGTH and not is_ipv4(v)}
    found = {name: {"records": 0, "account": 0} for name in names}
    for records in corpus.values():
        for record in records:
            for name in names:
                pattern = re.compile(r"(?<![\w.])" + re.escape(name) + r"(?!\w)", re.I)
                fields = [f for f in record if f not in IDENTITY_FIELDS and pattern.search(text(record, f))]
                found[name]["records"] += bool(fields)
                found[name]["account"] += name not in {"/", "nt"} and any(
                    map(ACCOUNT_FIELDS.search, fields))
    seen = {n: c for n, c in found.items() if c["records"]}
    return {"short_names": len(names), "seen": len(seen),
            "not_system_words": len(seen.keys() - SYSTEM_WORDS),
            "records_naming_an_account": sum(c["account"] for c in seen.values()),
            "by_word": {n if n in SYSTEM_WORDS else "other": c for n, c in seen.items()}}
