"""Turn results.json into the macros, figure bodies and table rows used by the paper."""
from __future__ import annotations

import json
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parents[1] / "paper-sbrc/gerado"
LABEL = {"firewall": "Firewall", "directory": "Directory", "waf": "WAF", "edr": "EDR", "ips": "IPS",
         "files": "Files", "utm": "UTM", "linux": "Linux"}
CONTENT = {
    "firewall": "Firewall flows, mostly denied",
    "directory": "Active Directory audit",
    "waf": "Blocked web requests",
    "edr": "Workstation and server detections",
    "ips": "Scans, exploitation, and botnets",
    "files": "Mass access to Windows files",
    "utm": "Certificates, tunnels, and blocks",
    "linux": "Commands, logins, and sessions",
}
TREATMENT = {
    "candidate": "Input data", "token_global": "Pseudonym, single",
    "token_family": "Pseudonym per source", "ip_24": "/24 network",
    "core_removed": "Removal in 5 fields", "token_record": "Pseudonym per record",
    "all_removed": "Full removal",
}
IDENTITY_CHALLENGES = {
    "ad-2": "Account that listed directory groups", "ad-3": "Domain of that account",
    "ad-4": "Domain controller queried", "ad-5": "Host that logged the last event",
    "waf-1": "Source of the forged requests", "waf-3": "Number of targeted servers",
    "intro-2": "Most frequent source in the WAF", "intro-1": "Most blocked source in the firewall",
    "intro-4": "Source of the ransomware alert", "ips-4": "Source of a scan",
    "ips-5": "Botnet control address", "intro-3": "Host with most critical events",
    "linux-2": "Reverse shell destination",
}
SHOWN = ("token_family", "token_record", "ip_24", "core_removed", "all_removed")
VERDICTS = ("unique", "ambiguous", "contradicted")
ONE_DAY = 1.0


def integer(value: int) -> str:
    return f"{value:,}"


def percent(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}" + r"\%"


def verdict_counts(treatment: dict) -> list[int]:
    return [sum(kind.get(v, 0) for kind in treatment["replay"].values()) for v in VERDICTS]


def macros(r: dict) -> str:
    ids, pairs, t = r["identities"], r["pairs"], r["treatments"]
    records = sum(f["records"] for f in r["families"].values())
    timed = [p for p in pairs if p["gap_days"] is not None]
    close = [p for p in timed if p["gap_days"] <= ONE_DAY]
    halves = [100 * c["shared"] / c["smaller"] for c in r["split_control"].values()]
    sizes = [n for v, n in t["candidate"]["outcomes"].values() if v == "ambiguous"]
    untimed = sum(f["records"] - f["with_time"] for f in r["time"].values())
    core = t["core_removed"]["readable"]
    values = {
        "Registros": integer(records), "Desafios": str(len(t["candidate"]["outcomes"])),
        "Identidades": integer(ids["identities"]), "Enderecos": integer(ids["addresses"]),
        "Nomes": integer(ids["identities"] - ids["addresses"]),
        "Cruzam": str(ids["crossing"]), "CruzamPct": percent(ids["crossing"], ids["identities"]),
        "RegistrosCruzam": integer(ids["records_touching_crossing"]),
        "RegistrosCruzamPct": percent(ids["records_touching_crossing"], records),
        "UmRegistro": integer(ids["in_one_record"]),
        "UmRegistroPct": percent(ids["in_one_record"], ids["identities"]),
        "FreqUnica": str(r["unique_frequency"]), "Pares": str(len(pairs)),
        "ParesComuns": str(sum(p["shared"] > 0 for p in pairs)),
        "ParesTempo": str(len(timed)), "ParesSemTempo": str(len(pairs) - len(timed)),
        "ParesProximos": str(len(close)),
        "ParesProximosComuns": str(sum(p["shared"] > 0 for p in close)),
        "MetadeMin": f"{min(halves):.0f}" + r"\%", "MetadeMax": f"{max(halves):.0f}" + r"\%",
        "CandMin": str(min(sizes)), "CandMax": str(max(sizes)),
        "CandMediana": f"{median(sizes):g}",
        "SemHora": integer(untimed), "SemHoraPct": percent(untimed, records),
        "ExpostasCinco": str(core["values"]),
        "ExpostasCincoPct": percent(core["values"], ids["identities"]),
        "ExpostosReg": integer(core["records"]), "ExpostosRegPct": percent(core["records"], records),
        "Redes": integer(r["networks"]["networks_24"]),
        "Recorrentes": integer(t["token_family"]["links"]["recurring_within"]),
        "PastasAntes": str(t["candidate"]["directories"]),
        "PastasDepois": str(t["token_family"]["directories"]),
        "PaiPct": percent(r["lineage"]["parent"], r["families"]["edr"]["records"]),
        "AvoPct": percent(r["lineage"]["grandparent"], r["families"]["edr"]["records"]),
    }
    near = {(p["a"], p["b"]) for p in close}
    loose = [p for p in r["relaxed_pairs"] if p["networks"] or p["names"]]
    values |= {
        "ParesRelaxados": str(len(loose)),
        "NomesRelaxados": str(sum(p["names"] for p in loose)),
        "ProximosRelaxados": str(sum((p["a"], p["b"]) in near for p in loose)),
        "PerdaCinco": str(verdict_counts(t["candidate"])[0] - verdict_counts(t["core_removed"])[0]),
        "Fundidas": str(t["ip_24"]["premises"]["merged"]),
    }
    for name, suffix in (("candidate", "Base"), ("token_family", "Fonte"), ("ip_24", "Rede"),
                         ("core_removed", "Cinco"), ("token_record", "Registro"),
                         ("all_removed", "Total")):
        unique, among, none = verdict_counts(t[name])
        values |= {f"Unica{suffix}": str(unique), f"Entre{suffix}": str(among),
                   f"Sem{suffix}": str(none)}
    return "".join(f"\\newcommand{{\\n{k}}}{{{v}}}\n" for k, v in values.items())


def source_rows(r: dict) -> str:
    return "".join(
        f"{LABEL[f]} & {CONTENT[f]} & {integer(d['records'])} & {d['fields']} & "
        f"{integer(r['time'][f]['distinct_times']) if r['time'][f]['with_time'] else '---'} & "
        f"{r['challenges_per_family'][f]} \\\\\n" for f, d in r["families"].items())


def matrix(r: dict) -> str:
    names = list(LABEL)
    cells = [f"\\node[rot] at ({i},0.75) {{{LABEL[f]}}};\n\\node[lin] at (-0.6,{-i}) {{{LABEL[f]}}};\n"
             for i, f in enumerate(names)]
    for i, family in enumerate(names):
        control = r["split_control"][family]
        share = round(100 * control["shared"] / control["smaller"])
        cells.append(f"\\node[ctl] at ({i},{-i}) {{{share}\\%}};\n")
    for pair in r["pairs"]:
        low, high = sorted((names.index(pair["a"]), names.index(pair["b"])))
        shared = "com" if pair["shared"] else "zero"
        cells.append(f"\\node[{shared}] at ({low},{-high}) {{{pair['shared']}}};\n")
        gap = pair["gap_days"]
        style, label = (("sem", "n/t") if gap is None else ("perto", "<1") if gap <= ONE_DAY
                        else ("longe", f"{gap:.0f}"))
        cells.append(f"\\node[{style}] at ({high},{-low}) {{{label}}};\n")
    return "".join(cells)


def bars(r: dict) -> str:
    lines = []
    for row, (name, label) in enumerate(TREATMENT.items()):
        left = 0
        lines.append(f"\\node[rotulo] at (-0.6,{-row}) {{{label}}};\n")
        for verdict, count in zip(VERDICTS, verdict_counts(r["treatments"][name])):
            lines.append(f"\\filldraw[{verdict}] ({left},{-row - 0.32}) rectangle "
                         f"({left + count},{-row + 0.32});\n"
                         f"\\node[valor {verdict}] at ({left + count / 2},{-row}) {{{count}}};\n")
            left += count
    return "".join(lines)


def challenge_rows(r: dict) -> str:
    def cell(treatment: str, challenge: str) -> str:
        verdict, size = r["treatments"][treatment]["outcomes"][challenge]
        return {"unique": r"\textbf{unique}", "ambiguous": f"among {integer(size)}",
                "contradicted": "none"}[verdict]
    return "".join(f"{label} & " + " & ".join(cell(t, c) for t in SHOWN) + " \\\\\n"
                   for c, label in IDENTITY_CHALLENGES.items())


def main() -> None:
    report = json.loads((HERE / "results.json").read_text(encoding="utf-8"))
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for name, body in {"numeros": macros, "tabela-fontes": source_rows, "matriz": matrix,
                       "barras": bars, "tabela-desafios": challenge_rows}.items():
        (OUTPUT / f"{name}.tex").write_text(body(report), encoding="utf-8")


if __name__ == "__main__":
    main()
