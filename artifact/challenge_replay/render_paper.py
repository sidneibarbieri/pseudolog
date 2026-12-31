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


def captured(window: list[float] | None) -> str:
    if window is None:
        return "---"
    first, last = (f"{day:.0f}" for day in window)
    return first if first == last else f"{first}--{last}"


def source_rows(r: dict) -> str:
    return "".join(
        f"{LABEL[f]} & {CONTENT[f]} & {integer(d['records'])} & "
        + "".join(f"{integer(r['kinds'][f].get(k, 0))} & " for k in ("internal", "external", "name"))
        + f"{captured(r['windows'][f])} & "
        f"{r['challenges_per_family'][f]} \\\\\n" for f, d in r["families"].items())


def main() -> None:
    report = json.loads((HERE / "results.json").read_text(encoding="utf-8"))
    report["kinds"] = json.loads((HERE.parent / "stress/kinds.json").read_text("utf-8"))["by_source"]
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for name, body in {"numeros": macros, "tabela-fontes": source_rows}.items():
        (OUTPUT / f"{name}.tex").write_text(body(report), encoding="utf-8")


if __name__ == "__main__":
    main()
