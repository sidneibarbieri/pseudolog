"""One replacement for all sources, prepared so that two spellings of a name still meet."""
from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "challenge_replay"))
from telemetry import IDENTITY_FIELDS, Corpus, is_ipv4, is_present, text  # noqa: E402
from treatments import MIN_NAME_LENGTH, Treated, Treatment, _FamilyRewriter, token  # noqa: E402


def canonical(name: str, account: bool = True) -> str:
    """CORP\\Ana, ana@corp.example and ANA become ana; the machine srv1.corp.example becomes srv1.

    Accounts keep their dots, so that ana.a.lima and ana.b.reis stay apart, and a URL is only
    lowered.
    """
    if is_ipv4(name) or "/" in name:
        return name.lower()
    short = name.lower().split("\\")[-1].split("@")[0] or name.lower()
    return short.split(".")[0] if not account and short.count(".") >= 2 else short


def is_account(field: str) -> bool:
    return any(word in field.lower() for word in ("user", "account"))


class _PreparedRewriter(_FamilyRewriter):
    """Knows, for each name in free text, the canonical form it has in its own field."""

    def __init__(self, treatment: Treatment, family: str, forms: dict[str, str],
                 names: re.Pattern[str] | None) -> None:
        super().__init__(treatment, family, [])
        self.forms, self.names = forms, names

    def _field(self, field: str, value: str, index: int) -> str:
        if is_present(value) and field in self.treatment.fields:
            return self._mark(value, canonical(value, is_account(field)), index)
        return super()._field(field, value, index)

    def _replace(self, value: str, index: int) -> str:
        return self._mark(value, self.forms.get(value.lower(), canonical(value)), index)

    def _mark(self, value: str, form: str, index: int) -> str:
        replacement = self.treatment.rewrite(form, self.family, index)
        self.origins[replacement].add(value)
        return replacement


def prepared(key: bytes = b"", fields: tuple[str, ...] = IDENTITY_FIELDS) -> Treatment:
    return Treatment("token_prepared", fields, True,
                     lambda value, family, index: token(value, "release", key))


def known_names(corpus: Corpus, fields: tuple[str, ...] = IDENTITY_FIELDS
                ) -> tuple[dict[str, str], re.Pattern[str] | None]:
    """Every name of every source, with or without its domain, and the form each one takes."""
    forms: dict[str, str] = {}
    for records in corpus.values():
        for record in records:
            for field in fields:
                if is_present(name := text(record, field)) and not is_ipv4(name):
                    form = canonical(name, is_account(field))
                    forms |= {name.lower(): form, form: form}
    names = sorted((n for n in forms if len(n) >= MIN_NAME_LENGTH), key=len, reverse=True)
    pattern = r"(?<![\w.])(?:" + "|".join(map(re.escape, names)) + r")(?!\w)"
    return forms, re.compile(pattern, re.I) if names else None


def apply_prepared(corpus: Corpus, known: tuple[dict, re.Pattern[str] | None] | None = None,
                   treatment: Treatment = prepared()) -> Treated:
    """The origins are those of the whole release: a replacement means the same everywhere."""
    forms, names = known or known_names(corpus, treatment.fields)
    treated, everywhere = {}, defaultdict(set)
    for family, records in corpus.items():
        rewriter = _PreparedRewriter(treatment, family, forms, names)
        treated[family] = [rewriter.record(record, i) for i, record in enumerate(records)]
        for replacement, values in rewriter.origins.items():
            everywhere[replacement] |= values
    return Treated(treated, {family: everywhere for family in corpus})
