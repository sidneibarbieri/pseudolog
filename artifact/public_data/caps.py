"""Does the cap of records per event type decide the result? The public days under six caps (PROTOCOL-8)."""
from __future__ import annotations

import argparse
import json
import sys
import zipfile
from concurrent.futures import ProcessPoolExecutor
from itertools import product
from pathlib import Path

import apt29
from apt29 import HERE, adversary, families, kinds, labels, queries
from treatments import TREATMENTS, apply

sys.path.insert(0, str(HERE.parent / "stress"))
import by_field  # noqa: E402
import unit  # noqa: E402

CAPS, WORKERS = (100, 250, 500, 1000, 2000), 3


def read(path: Path, cap: int) -> apt29.Day:
    apt29.PER_EVENT = cap
    with zipfile.ZipFile(path) as archive, archive.open(archive.namelist()[0]) as events:
        return apt29.Day().read(events)


def exposure(counts: adversary.Counts) -> dict[str, dict]:
    views = adversary.signatures(counts) | {
        "labels": labels.signatures(counts)["both"], "coded": kinds.coded_networks(counts, flag=True)}
    wanted = ("all_removed", "token_family", "labels", "prefix", "coded", "token_global")
    return {n: {k: v for k, v in adversary.expected(views[n], counts).items()
                if k in ("identities", "occurrences")} | {"network": unit.network_named(views[n], counts)}
            for n in wanted}


def under(task: tuple[Path, int]) -> dict:
    path, cap = task
    day = read(path, cap)
    corpus = day.corpus()
    treated = apply(next(t for t in TREATMENTS if t.name == "token_family"), corpus)
    compared, asked = queries.generate(corpus), families.generate(corpus)
    kept = families.summary(labels.kept(labels.labelled(corpus), corpus, asked))
    answered = queries.kept(treated, compared)
    report = {"records": sum(map(len, corpus.values())), "queries": len(answered),
              "kept": sum(answered.values()),
              "labels": {f: [kept[f]["kept"], kept[f]["questions"]] for f in families.SELECTED if f in kept},
              "adversary": exposure(adversary.occurrences(corpus)),
              "by_field": by_field.exposure(corpus, day.machines)}
    if cap == max(CAPS):
        whole = {s: n for s, n in day.identities.items() if s in corpus}
        report["adversary_all_records"] = exposure(whole)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path, nargs="+", help="apt29_evals_day*_manual.zip")
    parser.add_argument("--output", type=Path, default=HERE / "caps.json")
    args = parser.parse_args()
    tasks = list(product(args.archives, CAPS))
    report: dict[str, dict] = {path.stem: {} for path in args.archives}
    with ProcessPoolExecutor(WORKERS) as pool:
        for (path, cap), found in zip(tasks, pool.map(under, tasks)):
            report[path.stem][str(cap)] = found
    args.output.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
    print(f"caps in {args.output}")


if __name__ == "__main__":
    main()
