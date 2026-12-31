"""Check on the data the hypotheses under which a replacement provably keeps every answer."""
from __future__ import annotations

from itertools import combinations

from replay import Challenge, matches
from telemetry import Corpus
from treatments import Treated


def merged_replacements(treated: Treated) -> int:
    """Replacements that stand for more than one identity inside a source."""
    return sum(len(originals) > 1
               for by_token in treated.origins.values() for originals in by_token.values())


def common_replacements(treated: Treated) -> int:
    """Replacements that appear in more than one source."""
    return len({token for a, b in combinations(treated.origins.values(), 2)
                for token in a.keys() & b.keys()})


def same_selection(corpus: Corpus, treated: Treated, challenges: list[Challenge]) -> int:
    """Challenges whose filter keeps exactly the same records after the treatment."""
    return sum(
        [matches(r, c) for r in corpus[c.family]]
        == [matches(r, c) for r in treated.corpus[c.family]] for c in challenges)


def premises(corpus: Corpus, treated: Treated, challenges: list[Challenge]) -> dict[str, int]:
    return {"merged": merged_replacements(treated), "common": common_replacements(treated),
            "same_selection": same_selection(corpus, treated, challenges)}
