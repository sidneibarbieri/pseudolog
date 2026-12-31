"""Turn results.json into the macros, table rows and figure points used by the paper."""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parents[1] / "paper-sbrc/gerado"
NAME = {"token_family": "Fonte", "token_global": "Unico", "ip_24": "Rede", "token_record": "Registro",
        "core_removed": "Cinco", "all_removed": "Total", "token_prepared": "Preparado"}
ROWS = {"token_family": "Pseudônimo por fonte ou único", "ip_24": "Rede /24",
        "token_record": "Pseudônimo por registro", "core_removed": "Remoção em 5 campos",
        "all_removed": "Remoção total"}
FORMAT = {
    "address_same": "Endereço igual", "account_same": "Conta igual",
    "address_text": "Endereço só no texto livre", "account_case": "Conta com outra caixa",
    "domain_before": r"Conta com domínio antes (\texttt{EMPRESA\textbackslash ana})",
    "domain_after": r"Conta com domínio depois (\texttt{ana@empresa})",
    "host_suffix": r"Equipamento com sufixo (\texttt{srv1.rede.empresa})",
    "account_text": "Conta só no texto livre",
    "other_name": "Substituto diferente em cada fonte"}
TESTS = ("exact", "relaxed", "token_family", "token_global", "token_prepared")


def share(part: float, whole: float = 1) -> str:
    """A whole percentage; a value that only rounds to 0 or 100 is not written as exact."""
    value = 100 * part / whole
    return ("<1" if 0 < value < 0.5 else ">99" if 99.5 <= value < 100 else f"{value:.0f}")


def macros(r: dict, challenges: dict) -> str:
    values = {"Consultas": f"{r['queries']['candidate']['queries']:,}".replace(",", "."),
              "ConsultasIngles": f"{r['queries']['candidate']['queries']:,}",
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
    values["PreparadoMudam"] = (r["queries"]["token_prepared"]["queries"]
                                - r["queries"]["token_prepared"]["kept"])
    for test, by_size in r["links"]["pair_noticed"].items():
        values["Um" + test.title()] = share(by_size["1"])
        values["Cinco" + test.title()] = share(by_size["5"])
    return "".join(f"\\newcommand{{\\n{k}}}{{{v}}}\n" for k, v in values.items())


def operation_rows(r: dict, challenges: dict) -> str:
    lines = []
    for name, label in ROWS.items():
        verdicts = [v for v, _ in challenges["treatments"][name]["outcomes"].values()]
        found = r["queries"][name]
        by = found["by_operation"]
        edge = [by["first"][i] + by["last"][i] for i in (0, 1)]
        low, high = (share(x) for x in found["interval"])
        interval = "" if low == high else f" [{low}; {high}]"
        cells = [str(verdicts.count(v)) for v in ("unique", "ambiguous", "contradicted")]
        cells += [share(*by[o]) for o in ("distinct", "count", "top", "once")] + [share(*edge)]
        cells.append(f"\\textbf{{{share(found['kept'], found['queries'])}}}{interval}")
        lines.append(f"{label} & " + " & ".join(cells) + " \\\\\n")
    return "".join(lines)


def link_rows(r: dict, challenges: dict) -> str:
    trials = r["links"]["trials"]
    return "".join(f"{label} & " + " & ".join(
        share(r["links"]["detected"][name][test], trials) for test in TESTS) + " \\\\\n"
        for name, label in FORMAT.items())


def points(r: dict, challenges: dict) -> str:
    """Expected share of occurrences relinked (x) against queries kept (y)."""
    return "".join(
        f"\\coordinate (p-{NAME[n]}) at ({100 * r['adversary']['exact'][n]['occurrences']:.1f},"
        f"{100 * r['queries'][n]['kept'] / r['queries'][n]['queries']:.1f});\n"
        for n in NAME if n in r["adversary"]["exact"])


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    report = json.loads((HERE / "results.json").read_text("utf-8"))
    challenges = json.loads((HERE.parent / "challenge_replay/results.json").read_text("utf-8"))
    for name, body in {"esforco-numeros": macros, "tabela-operacoes": operation_rows,
                       "tabela-vinculos": link_rows, "pontos": points}.items():
        (OUTPUT / f"{name}.tex").write_text(body(report, challenges), "utf-8")


if __name__ == "__main__":
    main()
