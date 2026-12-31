"""Run the stress tests on the study data and write aggregate counts only."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import adversary
import families
import links
import queries
import short_values
from prepared import HERE, apply_prepared

sys.path.insert(0, str(HERE.parent / "tool"))
import exposure  # noqa: E402
import pseudolog  # noqa: E402
import run  # noqa: E402
from replay import load_challenges, matches, score  # noqa: E402
from telemetry import Corpus, is_present, load_corpus, text  # noqa: E402
from treatments import MIN_NAME_LENGTH, TREATMENTS, Treated, apply  # noqa: E402


def refused_records(treated: Treated, known: set[str], terms: set[str]) -> int:
    """Records the broad check refuses, leaving out names too short to search in free text."""
    found = pseudolog.check(treated.corpus, {"": sorted(known)}, terms,
                            {name for name in pseudolog.spellings(known) if len(name) < MIN_NAME_LENGTH})
    return len({(f.source, f.record) for f in found if f.record != pseudolog.NAMES})


def prepared_cost(corpus: Corpus, treated: Treated, challenges: list, base: dict, terms: set) -> dict:
    outcome = {c.id: score(treated, c) for c in challenges}
    known = exposure.original_identities(corpus)
    marks = {f: set().union(*map(exposure._marks, r)) for f, r in treated.corpus.items()}
    seen = Counter(mark for found in marks.values() for mark in found)
    return {"merged": sum(len(o) > 1 for o in next(iter(treated.origins.values())).values()),
            "challenges_changed": sum(outcome[c.id] != base[c.id] for c in challenges),
            "links_between_sources": sum(n > 1 for n in seen.values()),
            "refused_records": refused_records(treated, known, terms)}


def trivial_challenges(corpus: Corpus, challenges: list) -> dict[str, int]:
    """Identity challenges whose filter leaves a single value to choose from."""
    sizes = [len({text(r, c.select) for r in corpus[c.family]
                  if matches(r, c) and is_present(text(r, c.select))})
             for c in challenges if c.kind == "identity"]
    whole = [len({text(r, c.select) for r in corpus[c.family] if is_present(text(r, c.select))})
             for c in challenges if c.kind == "identity"]
    return {"identity": len(sizes), "one_value_selected": sum(n == 1 for n in sizes),
            "one_value_in_source": sum(n == 1 for n in whole)}


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--telemetry", type=Path, default=run.TELEMETRY)
    parser.add_argument("--challenges", type=Path, default=run.HERE / "challenges.private.json")
    parser.add_argument("--terms", type=Path, help="institution terms, one per line")
    parser.add_argument("--output", type=Path, default=HERE / "results.json")
    return parser.parse_args()


def main() -> None:
    args = arguments()
    corpus = load_corpus(args.telemetry)
    challenges = load_challenges(args.challenges)
    terms = pseudolog.lines(args.terms)
    generated = queries.generate(corpus)
    treated = {t.name: apply(t, corpus) for t in TREATMENTS}
    treated["token_prepared"] = apply_prepared(corpus)
    base = {c.id: score(treated["candidate"], c) for c in challenges}
    counts = adversary.occurrences(corpus)
    asked = families.generate(corpus)
    report = {
        "families": {name: families.summary(families.kept(t, corpus, asked))
                     for name, t in treated.items()},
        "queries": {name: queries.summary(queries.kept(t, generated)) for name, t in treated.items()},
        "links": links.study(corpus),
        "prepared": prepared_cost(corpus, treated["token_prepared"], challenges, base, terms),
        "refused_per_source_token": refused_records(
            treated["token_family"], exposure.original_identities(corpus), terms),
        "adversary": {"source_identities": sum(map(len, counts.values())),
                      "exact": adversary.exact_knowledge(
                          counts, adversary.readable(treated["core_removed"].corpus, counts)),
                      "half": adversary.half_knowledge(corpus),
                      "curve": adversary.partial_knowledge(corpus)},
        "short_values": short_values.study(corpus),
        "trivial": trivial_challenges(corpus, challenges),
    }
    args.output.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
    print(f"stress results in {args.output}")


if __name__ == "__main__":
    main()
