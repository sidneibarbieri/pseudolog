"""Joins between two event channels with a known answer, under each scope of the pseudonym (PROTOCOL-8)."""
from __future__ import annotations

import argparse
import ipaddress
import json
import zipfile
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

import apt29
from apt29 import HERE, adversary
from telemetry import is_ipv4, is_present, start_time, text
from treatments import token

TOLERANCE, WINDOWS = 5, (10, 60, 300)  # seconds
OUTBOUND = "%%14593"  # how Security writes the direction of a connection that leaves
PROTOCOL = {"tcp": "6", "udp": "17"}
SYSMON, SECURITY = "Sysmon", "Security"
KINDS = {(SYSMON, "1"): "process", (SYSMON, "3"): "connection", (SECURITY, "5156"): "connection",
         (SECURITY, "4624"): "logon"}
Code = Callable[[str, str], str]  # (source, value) -> what the release shows


@dataclass(frozen=True, eq=False)
class Event:
    """One record; two records with the same content stay two."""
    source: str
    kind: str
    time: float
    machine: str
    process: str
    protocol: str
    ends: tuple[tuple[str, str], ...]  # (port, address): origin first
    guid: str
    initiated: bool  # opened by this side, not received

    @property
    def flow(self) -> tuple:
        return self.process, frozenset(port for port, _ in self.ends), self.protocol, self.initiated


def address(event: dict, *names: str) -> str:
    return next((v for n in names if is_present(v := text(event, n))), "").removeprefix("::ffff:")


def parse(event: dict) -> Event | None:
    source = apt29.CHANNELS.get(str(event.get("Channel")).lower())
    kind = KINDS.get((source, text(event, "EventID")))
    if kind is None or (kind == "logon" and text(event, "LogonType") != "3"):
        return None
    ends = ((text(event, "IpPort") if kind == "logon" else text(event, "SourcePort"),
             address(event, "SourceIp", "SourceAddress", "IpAddress")),
            (address(event, "DestinationPort", "DestPort"), address(event, "DestinationIp", "DestAddress")))
    protocol = text(event, "Protocol").lower()
    return Event(source, kind, start_time({"Start Time": event["EventTime"]}), text(event, "Hostname"),
                 text(event, "ProcessId"), PROTOCOL.get(protocol, protocol), ends,
                 text(event, "ProcessGuid").strip("{}"), text(event, "Initiated") == "true" or text(event, "Direction") == OUTBOUND)


def remote(logon: Event) -> bool:
    port, origin = logon.ends[0]
    return port.isdigit() and int(port) > 0 and is_present(origin) and not origin.startswith(("127.", "::1"))


class Timeline:
    """Events of one kind in order of time."""

    def __init__(self, events: Iterable[Event]) -> None:
        self.events = sorted(events, key=lambda e: e.time)
        self.times = [e.time for e in self.events]

    def between(self, low: float, high: float) -> list[Event]:
        return self.events[bisect_left(self.times, low):bisect_right(self.times, high)]


def same_connections(events: list[Event]) -> list[tuple[Event, Event]]:
    """Sysmon and Security records of one connection, matched without reading any identity."""
    flows: dict[tuple, list[Event]] = defaultdict(list)
    for e in events:
        if e.source == SYSMON and e.kind == "connection":
            flows[e.flow].append(e)
    return [(n, c) for c in events if c.source == SECURITY and c.kind == "connection"
            for n in flows[c.flow] if abs(n.time - c.time) <= TOLERANCE]


def machine_of(guid: str) -> str:
    return guid.split("-")[0]


def single(pairs: list[tuple[Event, Event]], read: Callable[[str], str]) -> dict[Event, str]:
    """What `read` takes from the Sysmon process identifier, for connections where it is not in doubt."""
    seen: dict[Event, set[str]] = defaultdict(set)
    for n, c in pairs:
        seen[c].add(read(n.guid))
    return {c: next(iter(found)) for c, found in seen.items() if len(found) == 1}


Cases = list[tuple[Event, list[Event], list[Event]]]  # start, candidates in the window, right ones


def process_cases(events: list[Event], truth: dict[Event, str], read: Callable[[str], str], window: int) -> Cases:
    known, cases = Timeline(truth), []
    for p in (e for e in events if e.kind == "process" and e.guid):
        near = known.between(p.time, p.time + window)
        cases.append((p, near, [c for c in near if truth[c] == read(p.guid)]))
    return [case for case in cases if case[2]]


def logon_cases(events: list[Event], window: int) -> Cases:
    opened = Timeline(e for e in events if e.source == SYSMON and e.kind == "connection" and e.initiated)
    cases = []
    for l in (e for e in events if e.kind == "logon" and remote(e)):
        near = opened.between(l.time - window, l.time + TOLERANCE)
        cases.append((l, near, [n for n in near if n.ends[0][0] == l.ends[0][0]
                                and abs(n.time - l.time) <= TOLERANCE]))
    return [case for case in cases if case[2]]


def one_spelling(value: str) -> str:
    """The same IPv6 address is written in full by one channel and shortened by the other."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value


def joined(cases: Cases, key: Callable[[Event], str], code: Code | None) -> dict[str, int]:
    """Joins that the key points to; without a code the analyst has only the window."""
    pointed = correct = existing = 0
    for start, near, right in cases:
        chosen = near if code is None else [
            e for e in near if code(e.source, key(e)) == code(start.source, key(start))]
        pointed += len(set(chosen))
        correct += len(set(chosen) & set(right))
        existing += len(set(right))
    return {"starts": len(cases), "existing": existing, "pointed": pointed, "correct": correct}


def own_joins(cases: Cases, codes: dict[str, Code | None]) -> dict[str, dict[str, int]]:
    """Connections of the process itself: by the code of its computer, by the process number, by both."""
    narrowed = [(p, [c for c in near if c.process == p.process], right) for p, near, right in cases]
    return {f"{scope}{suffix}": joined(found, lambda e: e.machine, code)
            for suffix, found in (("", cases), ("_number", narrowed)) for scope, code in codes.items()}


def scopes(machines: set[str]) -> dict[str, Code | None]:
    return {"input": lambda s, v: v, "token_global": lambda s, v: token(v, "release"),
            "token_family": lambda s, v: token(v, s),
            "token_field": lambda s, v: token(v, "release" if v in machines else s),
            "window_only": None}


def recovered_links(pairs: list[tuple[Event, Event]]) -> dict[str, object]:
    """Pair the codes of two sources that stand in the same place of the same connection."""
    votes: dict[str, Counter] = {"machine": Counter(), "address": Counter()}
    for n, c in pairs:
        votes["machine"][n.machine, c.machine] += 1
        if len(ports := {port for port, _ in n.ends}) == 2:
            first, second = dict(n.ends), dict(c.ends)
            votes["address"].update((first[p], second[p]) for p in ports)
    links = {name: mutual(found) for name, found in votes.items()}
    return {"links": links, "common": {
        name: {a for a, _ in found} & {b for _, b in found} for name, found in votes.items()}}


def mutual(votes: Counter) -> set[tuple[str, str]]:
    """Pairs in which each code is the single most voted partner of the other."""
    def favourite(side: int) -> dict[str, str]:
        seen: dict[str, Counter] = defaultdict(Counter)
        for pair, n in votes.items():
            seen[pair[side]][pair[1 - side]] += n
        return {code: top[0][0] for code, found in seen.items()
                if len(top := found.most_common(2)) == 1 or top[0][1] > top[1][1]}
    left, right = favourite(0), favourite(1)
    return {(a, b) for a, b in left.items() if right.get(b) == a}


def joint_view(counts: adversary.Counts, shared: set[str], sources: tuple[str, ...] = ()) -> dict:
    """Values in `shared` show their counts in all the sources (or in those given), the others only one."""
    among = sources or tuple(counts)
    return {(f, v): (is_ipv4(v), *(counts[g][v] for g in among)) if v in shared and f in among
            else (is_ipv4(v), f, n) for f, c in counts.items() for v, n in c.items()}


def misnamed(events: list[Event], machines: dict[Event, str]) -> int:
    """Diagnostic only: truths that disagree with the name written in the Security record."""
    names: dict[str, Counter] = defaultdict(Counter)
    for e in events:
        if e.source == SYSMON and e.guid:
            names[machine_of(e.guid)][e.machine] += 1
    return sum(names[m].most_common(1)[0][0] != c.machine for c, m in machines.items())


def study(lines: Iterable[bytes]) -> dict:
    day, events = apt29.Day(), []

    def tee() -> Iterable[bytes]:
        for line in lines:
            if (found := parse(json.loads(line))) is not None:
                events.append(found)
            yield line

    day.read(tee())
    pairs = same_connections(events)
    machines, processes = single(pairs, machine_of), single(pairs, str)
    of_machine, of_origin = (lambda e: e.machine), (lambda e: e.ends[0][1])
    codes = scopes(day.machines)
    recovered = recovered_links(pairs)
    linked = {a for found in recovered["links"].values() for a, b in found if a == b}
    sample = adversary.occurrences(corpus := day.corpus())
    whole = {s: n for s, n in day.identities.items() if s in corpus}
    return {
        "events": dict(Counter(f"{e.source} {e.kind}" for e in events)),
        "connections_with_truth": len(machines),
        "connections_ambiguous": len({c for _, c in pairs}) - len(machines),
        "machine_differs_from_name": misnamed(events, machines),
        "own_process": {str(w): own_joins(process_cases(events, processes, str, w), codes) for w in WINDOWS},
        "joins": {str(w): {name: {scope: joined(cases, key, code) for scope, code in codes.items()}
                           for name, cases, key in (
                               ("process", process_cases(events, machines, machine_of, w), of_machine),
                               ("logon", logon_cases(events, w), of_origin),
                               ("logon_one_spelling", logon_cases(events, w),
                                lambda e: one_spelling(of_origin(e))))} for w in WINDOWS},
        "technical_link": {name: {"paired": len(found), "right": sum(a == b for a, b in found),
                                  "common": len(recovered["common"][name])}
                           for name, found in recovered["links"].items()},
        "adversary": {name: {
            "token_family": adversary.expected(joint_view(counts, set()), counts),
            "token_field": adversary.expected(joint_view(counts, day.machines), counts),
            "token_family_linked": adversary.expected(
                joint_view(counts, linked, (SYSMON, SECURITY)), counts),
            "token_global": adversary.expected(adversary.signatures(counts)["token_global"], counts),
        } for name, counts in {"sample": sample, "all_records": whole}.items()}}


def study_archive(path: Path) -> dict:
    with zipfile.ZipFile(path) as archive, archive.open(archive.namelist()[0]) as events:
        return study(events)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path, nargs="+", help="apt29_evals_day*_manual.zip")
    parser.add_argument("--output", type=Path, default=HERE / "joins.json")
    args = parser.parse_args()
    with ProcessPoolExecutor() as pool:
        report = {p.stem: r for p, r in zip(args.archives, pool.map(study_archive, args.archives))}
    args.output.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
    print(f"joins in {args.output}")


if __name__ == "__main__":
    main()
