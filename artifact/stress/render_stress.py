"""Turn results.json into the macros, table rows and figure points used by the paper."""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parents[1] / "paper-sbrc/gerado"
NAME = {"token_family": "Fonte", "token_global": "Unico", "ip_24": "Rede", "token_record": "Registro",
        "core_removed": "Cinco", "all_removed": "Total", "token_prepared": "Preparado",
        "prefix": "Prefixo", "labels": "Rotulos", "ip_24_token": "RedeNomes"}
LABEL = {"candidate": "Input data", "token_family": "Pseudonym per source",
         "token_global": "Single pseudonym", "labels": "Per source, with labels",
         "prefix": "Preserved prefix",
         "ip_24_token": "/24 network, names replaced", "ip_24": "/24 network",
         "token_record": "Pseudonym per record", "core_removed": "Removal in 5 fields",
         "all_removed": "Full removal"}
ASKED = {n: l for n, l in LABEL.items() if n != "token_global"} | {
    "token_family": "Pseudonym, source or single"}
CONTENT, RELATED = ("network", "internal", "convention"), ("pivot_values", "sequence")
ELSEWHERE = ("pivot_field", "pivot_text")
DEFECT = {"merge": "Merge two identities", "split": "Split one identity in two",
          "restore_wrong": "Swap two owners in the table", "forget": "Forget one identity",
          "forget_free_text": "Forget only the free text",
          "alter_technical": "Alter a technical field"}
SEEN_BY = ("challenges", "queries", "pivots", "exposure", "any")
# Formats with the same outcome share a row, which shows the worst of them.
FORMAT = {
    ("address_same", "account_same", "address_text"): "Same spelling (addresses also in free text)",
    ("account_case", "domain_before", "domain_after", "host_suffix"):
        r"Other case or domain (\texttt{COMPANY\textbackslash ana})",
    ("account_text",): "Account only in free text",
    ("other_name",): "Different replacement in each source"}
TESTS = ("exact", "relaxed", "token_family", "token_global", "token_prepared")


def share(part: float, whole: float = 1) -> str:
    """A whole percentage; a value that only rounds to 0 or 100 is not written as exact."""
    value = 100 * part / whole
    return ("<1" if 0 < value < 0.5 else ">99" if 99.5 <= value < 100 else f"{value:.0f}")


def integer(value: int) -> str:
    return f"{value:,}"


def kept_of(r: dict, name: str, group: tuple[str, ...]) -> tuple[int, int]:
    found = [r["families"][name][family] for family in group]
    return sum(f["kept"] for f in found), sum(f["questions"] for f in found)


def macros(r: dict, challenges: dict) -> str:
    values = {"Consultas": integer(r["queries"]["candidate"]["queries"]),
              "Grupos": r["queries"]["candidate"]["groups"], "Ensaios": r["links"]["trials"],
              "ParesSoEndereco": r["links"]["pairs_linked_only_by_address"],
              "Triviais": r["trivial"]["one_value_in_source"],
              "Preparadas": r["prepared"]["merged"],
              "PreparadoDesafios": r["prepared"]["challenges_changed"],
              "PreparadoVinculos": r["prepared"]["links_between_sources"],
              "RelMetadeId": share(r["adversary"]["half"]["identities"]),
              "RelMetadeOc": share(r["adversary"]["half"]["occurrences"])}
    for name, label in NAME.items():
        found = r["queries"][name]
        values[f"Cons{label}"] = share(found["kept"], found["queries"])
        if name in r["adversary"]["exact"]:
            relinked = r["adversary"]["exact"][name]
            values[f"RelId{label}"] = share(relinked["identities"])
            values[f"RelOc{label}"] = share(relinked["occurrences"])
    for label, group in (("Conteudo", CONTENT), ("Relacao", RELATED), ("Lugar", ELSEWHERE)):
        values[label] = integer(kept_of(r, "candidate", group)[1])
        for name in ("token_family", "labels", "prefix", "ip_24", "ip_24_token", "token_prepared"):
            values[label + NAME[name]] = kept_of(r, name, group)[0]
    for family, label in zip(CONTENT, ("Vizinhas", "Faixas", "Convencoes")):
        values[label] = r["families"]["candidate"][family]["questions"]
    exact = r["adversary"]["exact"]["token_family"]
    values["FonteOcMin"], values["FonteOcMax"] = (
        share(pick(p["occurrences"] for p in exact["by_source"].values())) for pick in (min, max))
    values["FonteOcBaixo"], values["FonteOcAlto"] = map(share, exact["interval"]["occurrences"])
    curve = r["adversary"]["curve"]
    values["RelDezOc"], values["RelVinteCincoOc"] = (share(curve[k]["occurrences"]) for k in ("10", "25"))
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
                        "prefix - labels": "PrefixoRotulos"}.items():
        found = labels["differences"][pair]
        values[f"Dif{label}"] = share(found["occurrences"])
        values[f"Dif{label}Baixo"], values[f"Dif{label}Alto"] = map(share, found["interval"])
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


def question_rows(r: dict, challenges: dict) -> str:
    lines = []
    for name, label in ASKED.items():
        verdicts = [v for v, _ in challenges["treatments"][name]["outcomes"].values()]
        found = r["queries"][name]
        low, high = (share(x) for x in found["interval"])
        interval = "" if low == high else f" [{low}, {high}]"
        cells = [str(verdicts.count(v)) for v in ("unique", "ambiguous", "contradicted")]
        cells.append(share(found["kept"], found["queries"]) + interval)
        cells.append(share(*kept_of(r, name, RELATED)))
        cells += [share(*kept_of(r, name, (family,))) for family in CONTENT]
        cells.append(share(*kept_of(r, name, ELSEWHERE)))
        lines.append(f"{label} & " + " & ".join(cells) + " \\\\\n")
    return "".join(lines)


def exposure_rows(r: dict, challenges: dict) -> str:
    lines = []
    for name, label in LABEL.items():
        t, relinked = challenges["treatments"][name], r["adversary"]["exact"][name]
        low, high = map(share, relinked["interval"]["occurrences"])
        interval = "" if low == high else f" [{low}, {high}]"
        cells = [integer(t["readable"]["values"]), integer(t["readable"]["records"]),
                 str(t["directories"]), integer(t["links"]["recurring_within"]),
                 str(t["links"]["recurring_across"]), share(relinked["identities"]),
                 share(relinked["occurrences"]) + interval]
        lines.append(f"{label} & " + " & ".join(cells) + " \\\\\n")
    return "".join(lines)


def defect_rows(r: dict, challenges: dict) -> str:
    trials = r["mutation"]["trials"]
    return "".join(f"{label} & " + " & ".join(
        share(r["mutation"]["noticed"][name][m], trials) for m in SEEN_BY) + " \\\\\n"
        for name, label in DEFECT.items())


def link_rows(r: dict, challenges: dict) -> str:
    trials = r["links"]["trials"]
    return "".join(f"{label} & " + " & ".join(
        share(min(r["links"]["detected"][name][test] for name in names), trials)
        for test in TESTS) + " \\\\\n" for names, label in FORMAT.items())


def points(r: dict, challenges: dict) -> str:
    """Occurrences relinked (x) against queries kept (p) and questions about content kept (c)."""
    lines = []
    for name in (n for n in NAME if n in r["adversary"]["exact"]):
        x = 100 * r["adversary"]["exact"][name]["occurrences"]
        equality = 100 * r["queries"][name]["kept"] / r["queries"][name]["queries"]
        kept, asked = kept_of(r, name, CONTENT)
        lines += [f"\\coordinate (p-{NAME[name]}) at ({x:.1f},{equality:.1f});\n",
                  f"\\coordinate (c-{NAME[name]}) at ({x + 130:.1f},{100 * kept / asked:.1f});\n"]
    return "".join(lines)


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    report = json.loads((HERE / "results.json").read_text("utf-8"))
    for part in ("mutation", "observer", "labels"):
        report[part] = json.loads((HERE / f"{part}.json").read_text("utf-8"))
    challenges = json.loads((HERE.parent / "challenge_replay/results.json").read_text("utf-8"))
    release = report["labels"]["release"]
    report["queries"]["labels"], report["families"]["labels"] = release["queries"], release["families"]
    report["adversary"]["exact"]["labels"] = report["labels"]["adversary"]["both"]
    challenges["treatments"]["labels"] = release
    for name, body in {"esforco-numeros": macros, "tabela-perguntas": question_rows,
                       "tabela-exposicao": exposure_rows, "tabela-defeitos": defect_rows,
                       "tabela-vinculos": link_rows, "pontos": points}.items():
        (OUTPUT / f"{name}.tex").write_text(body(report, challenges), "utf-8")


if __name__ == "__main__":
    main()
