"""Repeat the measurements on the public APT29 emulation, a Windows laboratory (PROTOCOL-6)."""
from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import sys
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from itertools import combinations
from pathlib import Path
from typing import Iterable

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "stress"), str(HERE.parent / "challenge_replay")]

import adversary  # noqa: E402
import families  # noqa: E402
import kinds  # noqa: E402
import labels  # noqa: E402
import linkage  # noqa: E402
import queries  # noqa: E402
from telemetry import Corpus, Record, all_identities, is_ipv4, is_present, start_time, text  # noqa: E402
from treatments import TREATMENTS, apply  # noqa: E402

CHANNELS = {"microsoft-windows-sysmon/operational": "Sysmon", "security": "Security",
            "microsoft-windows-powershell/operational": "PowerShell",
            "windows powershell": "Windows PowerShell"}
MACHINE = "Machine Identifier (custom)"
IDENTITY = {"Source IP": ("SourceIp", "SourceAddress", "IpAddress"),
            "Destination IP": ("DestinationIp", "DestAddress"),
            "Username": ("SubjectUserName", "AccountName"),
            "Account Name (custom)": ("TargetUserName", "User"),
            MACHINE: ("Hostname",), "User Domain (custom)": ("SubjectDomainName", "Domain"),
            "Source Asset Name": ("WorkstationName",), "Start Time": ("EventTime",)}
TECHNICAL = ("EventID", "Category", "Image", "ParentImage", "CommandLine", "TargetObject", "ShareName",
             "LogonType", "DestinationPort", "ProcessName", "ObjectType", "ObjectName",
             "ScriptBlockText")
PER_EVENT, MINIMUM = 500, 1000  # records per event code in the sample; records for a channel to count


def record_of(event: dict) -> Record:
    """The event under the field names that the study reads."""
    found = {field: next((v for name in names if is_present(v := text(event, name))), "")
             for field, names in IDENTITY.items()}
    return ({k: v.removeprefix("::ffff:") for k, v in found.items()}
            | {name: text(event, name) for name in TECHNICAL})


class Day:
    """One pass over the events: every identity seen, and a sample of the records."""

    def __init__(self) -> None:
        self.records: Counter = Counter()
        self.identities: adversary.Counts = defaultdict(Counter)  # records that show each identity
        self.machines: set[str] = set()
        self.window: dict[str, list[float]] = {}
        self.sample: dict[tuple[str, str], list] = defaultdict(list)

    def read(self, lines: Iterable[bytes]) -> Day:
        for line in lines:
            event = json.loads(line)
            if source := CHANNELS.get(str(event.get("Channel")).lower()):
                self._add(source, record_of(event), hashlib.sha256(line).hexdigest())
        return self

    def _add(self, source: str, record: Record, digest: str) -> None:
        self.records[source] += 1
        self.identities[source].update(all_identities(record))
        self.machines.add(record[MACHINE])
        if (time := start_time(record)) is not None:
            low, high = self.window.get(source, (time, time))
            self.window[source] = [min(low, time), max(high, time)]
        heap = self.sample[source, record["EventID"]]
        entry = (-int(digest, 16), self.records[source], record)
        (heapq.heappush if len(heap) < PER_EVENT else heapq.heappushpop)(heap, entry)

    def corpus(self) -> Corpus:
        """The sampled records of each source, in the order of the file."""
        chosen: dict[str, list] = {s: [] for s in CHANNELS.values() if self.records[s] >= MINIMUM}
        for (source, _), heap in self.sample.items():
            if source in chosen:
                chosen[source] += [(position, record) for _, position, record in heap]
        return {s: [r for _, r in sorted(rows, key=lambda row: row[0])] for s, rows in chosen.items()}


def shared_pairs(day: Day) -> list[dict]:
    result = []
    for a, b in combinations(day.identities, 2):
        seen = [set(day.identities[s]) for s in (a, b)]
        common = seen[0] & seen[1]
        loose = [set().union(*map(linkage.relaxed, values)) for values in seen]
        result.append({
            "a": a, "b": b, "machines": len(common & day.machines),
            "addresses": sum(map(is_ipv4, common)),
            "other_names": sum(not is_ipv4(v) for v in common - day.machines),
            "smaller": min(map(len, seen)),
            "relaxed": len(loose[0] & loose[1]),
            "gap_days": linkage.gap_days(day.window[a], day.window[b])})
    return result


def released(corpus: Corpus) -> dict[str, dict]:
    """Questions kept by each treatment, on the sampled records."""
    asked, compared = families.generate(corpus), queries.generate(corpus)
    result = {}
    for treatment in TREATMENTS:
        treated = apply(treatment, corpus)
        result[treatment.name] = {
            "queries": queries.summary(queries.kept(treated, compared)),
            "families": families.summary(families.kept(treated, corpus, asked))}
    for name, treated in {"labels": labels.labelled(corpus), "coded": kinds.coded_release(corpus),
                          "prefix_flag": kinds.flagged_prefix_release(corpus)}.items():
        result[name] = {"queries": queries.summary(queries.kept(treated, compared)),
                        "families": families.summary(labels.kept(treated, corpus, asked))}
    return result


def relinked(corpus: Corpus) -> dict[str, dict]:
    counts = adversary.occurrences(corpus)
    core = apply(next(t for t in TREATMENTS if t.name == "core_removed"), corpus)
    return (adversary.exact_knowledge(counts, adversary.readable(core.corpus, counts))
            | {"labels": adversary.expected(labels.signatures(counts)["both"], counts),
               "coded": adversary.expected(kinds.coded_networks(counts, flag=True), counts),
               "prefix_flag": adversary.expected(kinds.flagged_prefixes(counts), counts)})


def study(day: Day) -> dict:
    corpus = day.corpus()
    every = Counter(v for found in day.identities.values() for v in found)
    return {"records": dict(day.records), "sampled": {s: len(r) for s, r in corpus.items()},
            "identities": len(every), "addresses": sum(map(is_ipv4, every)),
            "crossing": sum(n > 1 for n in every.values()), "machines": len(day.machines),
            "networks": len({families.network(v) for v in every if is_ipv4(v)}),
            "pairs": shared_pairs(day), "sample": linkage.identity_summary(corpus),
            "treatments": released(corpus), "adversary": relinked(corpus),
            "adversary_all_records": adversary.exact_knowledge(
                {s: n for s, n in day.identities.items() if s in corpus})}


def study_archive(path: Path) -> dict:
    with zipfile.ZipFile(path) as archive, archive.open(archive.namelist()[0]) as events:
        return study(Day().read(events))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path, nargs="+", help="apt29_evals_day*_manual.zip")
    parser.add_argument("--output", type=Path, default=HERE / "apt29.json")
    args = parser.parse_args()
    with ProcessPoolExecutor() as pool:
        found = pool.map(study_archive, args.archives)
        report = {path.stem: result for path, result in zip(args.archives, found)}
    args.output.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
    print(f"public data in {args.output}")


if __name__ == "__main__":
    main()
