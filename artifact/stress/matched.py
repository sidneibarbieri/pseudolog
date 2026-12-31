"""As many generated queries as challenges: which notices more of the same planted defects?"""
from __future__ import annotations

import argparse
import json
import math
import random
from collections import Counter
from pathlib import Path

import mutation
import queries
from prepared import HERE
import run
from replay import load_challenges
from telemetry import Corpus, load_corpus
from treatments import TREATMENTS, Treated, apply


def chance(failing: int, total: int, drawn: int) -> float:
    """At least one failing query among those drawn without replacement."""
    if total == 0:
        return 0.0
    drawn = min(drawn, total)
    return 1 - math.comb(total - failing, drawn) / math.comb(total, drawn)


def study(corpus: Corpus, challenges: list, trials: int = mutation.TRIALS) -> dict[str, float]:
    """The defects are those of mutation.py, drawn again from the same seeds."""
    treated = apply(next(t for t in TREATMENTS if t.name == "token_family"), corpus)
    releases = {source: mutation.release(source, treated) for source in corpus}
    asked = mutation._by_source(queries.generate(corpus), "family")
    drawn = Counter(c.family for c in challenges)
    report = {}
    for name, (plant, admitted) in mutation.DEFECTS.items():
        rng, noticed = random.Random(name), 0.0
        pool = [(source, item) for source, r in releases.items() for item in admitted(r)]
        for source, item in (rng.choice(pool) for _ in range(trials)):
            records, table = plant(releases[source], item, rng)
            kept = queries.kept(Treated({source: records}, {source: table}), asked[source])
            noticed += chance(len(kept) - sum(kept.values()), len(kept), drawn[source])
        report[name] = round(noticed, 2)
    return {"trials": trials, "noticed": report}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--telemetry", type=Path, default=run.TELEMETRY)
    parser.add_argument("--challenges", type=Path, default=run.HERE / "challenges.private.json")
    parser.add_argument("--output", type=Path, default=HERE / "matched.json")
    args = parser.parse_args()
    report = study(load_corpus(args.telemetry), load_challenges(args.challenges))
    args.output.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
    print(f"matched comparison in {args.output}")


if __name__ == "__main__":
    main()
