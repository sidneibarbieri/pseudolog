"""Turn results.json into the macros, table rows and figure points used by the paper."""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parents[1] / "paper-sbrc/gerado"
NAME = {"token_family": "Fonte", "token_global": "Unico", "ip_24": "Rede", "token_record": "Registro",
        "core_removed": "Cinco", "all_removed": "Total", "token_prepared": "Preparado",
        "prefix": "Prefixo", "labels": "Rotulos", "ip_24_token": "RedeNomes",
        "coded": "Codificada"}
LABEL = {"candidate": "Input data", "token_family": "Pseudonym per source",
         "token_global": "Single pseudonym", "labels": "Per source, with labels",
         "prefix": "Preserved prefix",
         "coded": "Keyed network, with flag",
         "ip_24_token": "/24 network, names replaced", "ip_24": "/24 network",
         "token_record": "Pseudonym per record", "core_removed": "Removal in 5 fields",
         "all_removed": "Full removal"}
CONTENT, RELATED = ("network", "internal", "convention"), ("pivot_values", "sequence")
ELSEWHERE = ("pivot_field", "pivot_text")
DEFECT = {"merge": "Merge two identities", "split": "Split one identity in two",
          "restore_wrong": "Swap two owners in the table", "forget": "Forget one identity",
          "forget_free_text": "Forget only the free text",
          "alter_technical": "Alter a technical field"}
VIEWS = {"prefix": "curvaprefixo", "labels": "curvarotulos", "counts": "curvafonte"}
SEEN_BY = ("challenges", "queries", "pivots", "exposure", "any")

def share(part: float, whole: float = 1) -> str:
    """A whole percentage; a value that only rounds to 0 or 100 is not written as exact."""
    value = 100 * part / whole
    return ("<1" if 0 < value < 0.5 else ">99" if 99.5 <= value < 100 else f"{value:.0f}")


def integer(value: int) -> str:
    return f"{value:,}"


def kept_of(r: dict, name: str, group: tuple[str, ...]) -> tuple[int, int]:
    found = [r["families"][name][family] for family in group]
    return sum(f["kept"] for f in found), sum(f["questions"] for f in found)


def macros(r: dict) -> str:
    values = {"Consultas": integer(r["queries"]["candidate"]["queries"]),
              "Grupos": r["queries"]["candidate"]["groups"], "Ensaios": r["links"]["trials"],
              "ParesSoEndereco": r["links"]["pairs_linked_only_by_address"],
              "Triviais": r["trivial"]["one_value_in_source"],
              "Preparadas": r["prepared"]["merged"],
              "PreparadoDesafios": r["prepared"]["challenges_changed"],
              "PreparadoVinculos": r["prepared"]["links_between_sources"]}
    for name, label in NAME.items():
        found = r["queries"][name]
        values[f"Cons{label}"] = share(found["kept"], found["queries"])
        if name in r["adversary"]["exact"]:
            relinked = r["adversary"]["exact"][name]
            values[f"RelId{label}"] = share(relinked["identities"])
            values[f"RelOc{label}"] = share(relinked["occurrences"])
    for label, group in (("Conteudo", CONTENT), ("Relacao", RELATED), ("Lugar", ELSEWHERE)):
        values[label] = integer(kept_of(r, "candidate", group)[1])
        for name in ("token_family", "labels", "prefix", "ip_24", "ip_24_token", "token_prepared", "coded"):
            values[label + NAME[name]] = kept_of(r, name, group)[0]
    for family, label in zip(CONTENT, ("Vizinhas", "Faixas", "Convencoes")):
        values[label] = r["families"]["candidate"][family]["questions"]
    exact = r["adversary"]["exact"]["token_family"]
    values["FonteOcMin"], values["FonteOcMax"] = (
        share(pick(p["occurrences"] for p in exact["by_source"].values())) for pick in (min, max))
    values["FonteOcBaixo"], values["FonteOcAlto"] = map(share, exact["interval"]["occurrences"])
    for operation, label in {"distinct": "PorOperacao", "once": "UmaVez", "first": "Primeiro",
                             "last": "Ultimo"}.items():
        values[label] = r["queries"]["candidate"]["by_operation"][operation][1]
    short = r["short_values"]["by_word"]
    values["CurtosConta"] = sum(c["account"] for c in short.values())
    values["Observador"] = share(r["observer"]["plain_search"]["occurrences"])
    values["ObservadorCorrigido"] = f"{100 * r['observer']['corrected']['occurrences']:.1f}"
    values["RelOcFonteDecimal"] = f"{100 * exact['occurrences']:.1f}"
    values["ObservadorErradas"] = r["observer"]["corrected"]["miscounted"]
    values["DefeitosPorClasse"] = r["mutation"]["trials"]
    values["Defeitos"] = integer(r["mutation"]["trials"] * len(r["mutation"]["noticed"]))
    for measure, label in zip(SEEN_BY, ("Desafios", "Consultas", "Pivos", "Exposicao", "Alguma")):
        noticed = sum(n[measure] for n in r["mutation"]["noticed"].values())
        values[f"Acusam{label}"] = integer(noticed)
        values[f"Acusam{label}Pct"] = share(noticed, r["mutation"]["trials"] * len(DEFECT))
    labels = r["labels"]
    for view, label in {"internal": "Interno", "network": "Codigo", "fields": "Campos"}.items():
        values[f"RelOc{label}"] = share(labels["adversary"][view]["occurrences"])
    for pair, label in {"prefix - token_family": "PrefixoFonte", "labels - token_family": "RotulosFonte",
                        "prefix - labels": "PrefixoRotulos",
                        "labels - ip_24_token": "RotulosRede", "token_family - all_removed": "FontePiso"}.items():
        found = labels["differences"][pair]
        values[f"Dif{label}"] = share(found["occurrences"])
        values[f"Dif{label}Baixo"], values[f"Dif{label}Alto"] = map(share, found["interval"])
    for view, label in {"counts": "Fonte", "labels": "Rotulos", "prefix": "Prefixo"}.items():
        found = r["alignment"][view]
        for key, when in {"10": "Dez", "50": "Cinquenta", "75": "SetentaCinco", "half": "Metade"}.items():
            values[f"Parcial{label}{when}"] = share(found[key]["occurrences"])
    for length, label in {"16": "Dezesseis", "20": "Vinte", "28": "VinteOito"}.items():
        found = r["sizes"][length]
        values[f"Perguntas{label}"] = found["questions"]
        values[f"Perguntas{label}Rotulo"] = found["kept"]["labels"]
        values[f"RelOcRotulo{label}"] = share(found["label_of_this_size"]["occurrences"])
    for name in ("token_family", "labels", "prefix", "ip_24_token", "all_removed"):
        by_source = r["adversary"]["exact"][name]["by_source"].values()
        values[f"Media{NAME[name]}"] = share(sum(p["occurrences"] for p in by_source), len(by_source))
    for name in ("token_family", "labels", "prefix"):
        for kind, label in {"internal": "Internos", "external": "Externos", "name": "Nomes"}.items():
            values[f"{label}{NAME[name]}"] = share(r["kinds"]["by_kind"][name][kind]["occurrences"])
    flagged = r["kinds"]["prefix_and_flag"]
    values["RelIdPrefixoMarca"], values["RelOcPrefixoMarca"] = map(
        share, (flagged["identities"], flagged["occurrences"]))
    values["ConteudoPrefixoMarca"] = sum(
        r["kinds"]["prefix_and_flag_release"]["families"][f]["kept"] for f in CONTENT)
    values["RelOcSoRede"] = share(r["kinds"]["coded_network"]["occurrences"])
    base = r["outcomes"]["candidate"].values()
    values["DesafiosResolvidos"] = sum(verdict == "unique" for verdict, _ in base)
    for name in ("token_family", "ip_24", "all_removed"):
        values[f"DesafiosMudam{NAME[name]}"] = sum(
            r["outcomes"][name][c] != found for c, found in r["outcomes"]["candidate"].items()
            if found[0] == "unique")
    by_operation = r["queries"]["token_record"]["by_operation"]
    values["RegistroLista"] = by_operation["distinct"][0]
    values["RegistroUmaVez"] = by_operation["once"][0]
    values["RegistroOrdem"] = by_operation["first"][0] + by_operation["last"][0]
    values["OrdemTotal"] = by_operation["first"][1] + by_operation["last"][1]
    for name in ("ip_24", "token_record"):
        low, high = r["queries"][name]["interval"]
        values[f"Cons{NAME[name]}Baixo"], values[f"Cons{NAME[name]}Alto"] = share(low), share(high)
    equal = r["matched"]["noticed"]
    values["IguaisConsultas"] = round(sum(equal.values()))
    values["IguaisIdentidade"] = round(sum(equal[d] for d in ("merge", "split", "restore_wrong")))
    noticed = r["mutation"]["noticed"]
    values["EscapaTexto"] = r["mutation"]["trials"] - noticed["forget_free_text"]["any"]
    values["AcusaTecnico"] = noticed["alter_technical"]["any"]
    values["ConsultasTecnico"] = noticed["alter_technical"]["queries"]
    values["ConsultasIdentidade"] = sum(noticed[d]["queries"] for d in ("merge", "split", "restore_wrong"))
    values["DesafiosIdentidade"] = sum(noticed[d]["challenges"] for d in ("merge", "split", "restore_wrong"))
    values["DefeitosIdentidade"] = 3 * r["mutation"]["trials"]
    network = r["queries"]["ip_24"]
    values["PerdeRede"] = share(network["queries"] - network["kept"], network["queries"])
    for name, label in (("token_family", ""), ("token_prepared", "Preparado")):
        held, asked = kept_of(r, name, ELSEWHERE)
        values[f"LugarPerdidas{label}"] = asked - held
    values["PreparadoMudam"] = (r["queries"]["token_prepared"]["queries"]
                                - r["queries"]["token_prepared"]["kept"])
    for test, by_size in r["links"]["pair_noticed"].items():
        values["Um" + test.title()] = share(by_size["1"])
        values["Cinco" + test.title()] = share(by_size["5"])
    return "".join(f"\\newcommand{{\\n{k}}}{{{v}}}\n" for k, v in values.items())


def shade(part: int, whole: int) -> str:
    """The number, on a blue that grows with it."""
    value = share(part, whole)
    return f"\\cellcolor{{azul!{round(40 * part / whole)}}}{value}"


def spread(name: str, relinked: dict) -> str:
    """Occurrences relinked, with the 95% interval where the sources vary."""
    if relinked["occurrences"] == 1:
        return "100"
    low, high = map(share, relinked["interval"]["occurrences"])
    return f"{share(relinked['occurrences'])} [{low}, {high}]"


def result_rows(r: dict) -> str:
    """What the analyst keeps (blue) and what the adversary relinks (orange), one row per treatment."""
    lines = []
    for name, label in LABEL.items():
        relinked, asked = r["adversary"]["exact"][name], r["queries"][name]
        same = [r["outcomes"][name][c] == found for c, found in r["outcomes"]["candidate"].items()
                if found[0] == "unique"]
        cells = [shade(sum(same), len(same)), shade(asked["kept"], asked["queries"]),
                 shade(*kept_of(r, name, RELATED)), shade(*kept_of(r, name, ELSEWHERE)),
                 *(shade(*kept_of(r, name, (family,))) for family in CONTENT),
                 share(relinked["identities"]),
                 f"\\cellcolor{{areia!{round(40 * relinked['occurrences'])}}}{spread(name, relinked)}"]
        lines.append(f"{label} & " + " & ".join(cells) + " \\\\\n")
    return "".join(lines)


def curves(r: dict) -> str:
    """Occurrences relinked against the share of the records that the adversary has counted."""
    lines = []
    for view, style in VIEWS.items():
        found = r["alignment"][view]
        places = [f"({k},{100 * found[k]['occurrences']:.1f})" for k in ("10", "25", "50", "75", "100")]
        lines.append(f"\\draw[{style}] " + " -- ".join(places) + ";\n"
                     + "".join(f"\\fill[{style}] {p} circle (1.5pt);\n" for p in places)
                     + f"\\coordinate (fim-{view}) at {places[-1]};\n")
    floor = 100 * r["adversary"]["exact"]["all_removed"]["occurrences"]
    return "".join(lines) + f"\\coordinate (piso) at (100,{floor:.1f});\n"


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    report = json.loads((HERE / "results.json").read_text("utf-8"))
    for part in ("mutation", "observer", "labels", "alignment", "sizes", "matched", "kinds", "unit"):
        report[part] = json.loads((HERE / f"{part}.json").read_text("utf-8"))
    release = report["labels"]["release"]
    report["queries"]["labels"], report["families"]["labels"] = release["queries"], release["families"]
    report["adversary"]["exact"]["labels"] = report["labels"]["adversary"]["both"]
    coded = report["kinds"]["coded_release"]
    report["queries"]["coded"], report["families"]["coded"] = coded["queries"], coded["families"]
    report["adversary"]["exact"]["coded"] = report["kinds"]["coded_network_and_flag"]
    replayed = json.loads((HERE.parent / "challenge_replay/results.json").read_text("utf-8"))["treatments"]
    report["outcomes"] = {name: found["outcomes"] for name, found in replayed.items()}
    report["outcomes"] |= {"labels": release["outcomes"], "coded": coded["outcomes"]}
    for name, body in {"esforco-numeros": macros, "tabela-resultados": result_rows,
                       "curvas": curves}.items():
        (OUTPUT / f"{name}.tex").write_text(body(report), "utf-8")


if __name__ == "__main__":
    main()
