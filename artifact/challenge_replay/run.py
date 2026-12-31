"""Reproduce every measurement of the paper as aggregate counts. No identity is written."""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

import exposure
import linkage
from lineage import lineage
from premises import premises
from replay import Outcome, load_challenges, score
from telemetry import Corpus, load_corpus
from treatments import TREATMENTS, Treated, apply

HERE = Path(__file__).resolve().parent
TELEMETRY = HERE.parents[1] / "datasets/hikari/telemetry"


def tally(outcomes: list[Outcome]) -> dict[str, dict[str, int]]:
    return {kind: dict(Counter(o.verdict for o in outcomes if o.kind == kind))
            for kind in ("identity", "technical")}


def measure_treatment(corpus: Corpus, treated: Treated, originals: set[str],
                      challenges: list) -> dict:
    outcomes = [score(treated, challenge) for challenge in challenges]
    return {"replay": tally(outcomes),
            "premises": premises(corpus, treated, challenges),
            "outcomes": {o.challenge: [o.verdict, o.candidates] for o in outcomes},
            "readable": exposure.readable_identities(treated, originals),
            "links": exposure.entity_links(treated),
            "directories": exposure.personal_directories(treated.corpus)}


def build_report(corpus: Corpus, challenges: list) -> dict:
    originals = exposure.original_identities(corpus)
    return {
        "families": {f: {"records": len(r), "fields": len(r[0])} for f, r in corpus.items()},
        "challenges_per_family": dict(Counter(c.family for c in challenges)),
        "identities": linkage.identity_summary(corpus),
        "pairs": linkage.pair_matrix(corpus),
        "relaxed_pairs": linkage.relaxed_pairs(corpus),
        "split_control": linkage.split_control(corpus),
        "time": linkage.time_order(corpus),
        "windows": linkage.relative_windows(corpus),
        "lineage": lineage(corpus["edr"]),
        "unique_frequency": exposure.unique_frequency(corpus),
        "networks": exposure.networks(corpus),
        "treatments": {t.name: measure_treatment(corpus, apply(t, corpus), originals, challenges)
                       for t in TREATMENTS},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--telemetry", type=Path, default=TELEMETRY)
    parser.add_argument("--challenges", type=Path, default=HERE / "challenges.private.json")
    parser.add_argument("--output", type=Path, default=HERE / "results.json")
    args = parser.parse_args()
    report = build_report(load_corpus(args.telemetry), load_challenges(args.challenges))
    args.output.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
