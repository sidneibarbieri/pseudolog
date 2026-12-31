"""Turn results.json into the macros, figure bodies and table rows used by the paper."""
from __future__ import annotations

import json
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parents[1] / "paper-sbrc/gerado"
LABEL = {"firewall": "Firewall", "directory": "Diretório", "waf": "WAF", "edr": "EDR", "ips": "IPS",
         "files": "Arquivos", "utm": "UTM", "linux": "Linux"}
CONTENT = {
    "firewall": "Fluxos de firewall, a maioria negada",
    "directory": "Auditoria do Active Directory",
    "waf": "Requisições web bloqueadas",
    "edr": "Detecções em estações e servidores",
    "ips": "Varredura, exploração e botnet",
    "files": "Acesso em massa a arquivos do Windows",
    "utm": "Certificados, túneis e bloqueios",
    "linux": "Comandos, acessos e sessões",
}
TREATMENT = {
    "candidate": "Dados como estão", "token_global": "Pseudônimo único",
    "token_family": "Pseudônimo por fonte", "ip_24": "Rede /24",
    "core_removed": "Remoção em 5 campos", "token_record": "Pseudônimo por registro",
    "all_removed": "Remoção total",
}
IDENTITY_CHALLENGES = {
    "ad-2": "Conta que enumerou grupos do diretório", "ad-3": "Domínio dessa conta",
    "ad-4": "Controlador de domínio consultado", "ad-5": "Equipamento que registrou o último evento",
    "waf-1": "Origem das requisições forjadas", "waf-3": "Número de servidores visados",
    "intro-2": "Origem mais frequente no WAF", "intro-1": "Origem mais bloqueada no firewall",
    "intro-4": "Origem do alerta de ransomware", "ips-4": "Origem de uma varredura",
    "ips-5": "Endereço de controle da botnet", "intro-3": "Equipamento com mais eventos críticos",
    "linux-2": "Destino do shell reverso",
}
SHOWN = ("token_family", "token_record", "ip_24", "core_removed", "all_removed")
VERDICTS = ("unique", "ambiguous", "contradicted")
ONE_DAY = 1.0


def integer(value: int) -> str:
    return f"{value:,}".replace(",", ".")


def percent(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}".replace(".", ",") + r"\%"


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
        "CandMediana": f"{median(sizes):g}".replace(".", ","),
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
        "RegistrosIngles": f"{records:,}", "IdentidadesIngles": f"{ids['identities']:,}",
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
        style, label = (("sem", "s/h") if gap is None else ("perto", "<1") if gap <= ONE_DAY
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


def exposure_rows(r: dict) -> str:
    return "".join(
        f"{label} & {integer(t['readable']['values'])} & {integer(t['readable']['records'])} & "
        f"{integer(t['links']['recurring_within'])} & {t['links']['recurring_across']} & "
        f"{t['directories']} \\\\\n"
        for label, t in ((TREATMENT[n], r["treatments"][n]) for n in TREATMENT))


def challenge_rows(r: dict) -> str:
    def cell(treatment: str, challenge: str) -> str:
        verdict, size = r["treatments"][treatment]["outcomes"][challenge]
        return {"unique": r"\textbf{única}", "ambiguous": f"entre {integer(size)}",
                "contradicted": "sem"}[verdict]
    return "".join(f"{label} & " + " & ".join(cell(t, c) for t in SHOWN) + " \\\\\n"
                   for c, label in IDENTITY_CHALLENGES.items())


def main() -> None:
    report = json.loads((HERE / "results.json").read_text(encoding="utf-8"))
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for name, body in {"numeros": macros, "tabela-fontes": source_rows, "matriz": matrix,
                       "barras": bars, "tabela-exposicao": exposure_rows,
                       "tabela-desafios": challenge_rows}.items():
        (OUTPUT / f"{name}.tex").write_text(body(report), encoding="utf-8")


if __name__ == "__main__":
    main()
