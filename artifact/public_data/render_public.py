"""Turn apt29.json into the macros used by the paper."""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parents[1] / "paper-sbrc/gerado"
sys.path[:0] = [str(HERE.parent / "stress")]

from render_stress import CONTENT, NAME, integer, share  # noqa: E402

DAY = {"apt29_evals_day1_manual": "Um", "apt29_evals_day2_manual": "Dois"}


def day_values(r: dict) -> dict[str, object]:
    own_pairs = [p for p in r["pairs"] if p["gap_days"] == 0 and p["addresses"] + p["other_names"]]
    values = {"Registros": integer(sum(r["records"].values())), "Identidades": r["identities"],
              "Cruzam": r["crossing"], "Maquinas": r["machines"], "Pares": len(r["pairs"]),
              "ParesAlem": len(own_pairs)}
    for name in ("token_family", "token_global", "labels", "prefix", "coded", "ip_24", "all_removed"):
        kept, seen = r["treatments"][name], r["adversary"][name]
        values |= {f"Cons{NAME[name]}": integer(kept["queries"]["kept"]),
                   f"Conteudo{NAME[name]}": sum(kept["families"][f]["kept"] for f in CONTENT),
                   f"Rede{NAME[name]}": kept["families"]["network"]["kept"],
                   f"RelId{NAME[name]}": share(seen["identities"]),
                   f"RelOc{NAME[name]}": share(seen["occurrences"])}
        if name in r["adversary_all_records"]:
            values[f"Todos{NAME[name]}"] = share(r["adversary_all_records"][name]["occurrences"])
    base = r["treatments"]["candidate"]
    gain = 100 * (r["adversary"]["prefix"]["occurrences"] - r["adversary"]["token_family"]["occurrences"])
    return values | {"Consultas": integer(base["queries"]["queries"]),
                     "Conteudo": sum(base["families"][f]["questions"] for f in CONTENT),
                     "Rede": base["families"]["network"]["questions"], "GanhoPrefixo": f"{gain:.1f}"}


def main() -> None:
    report = json.loads((HERE / "apt29.json").read_text("utf-8"))
    lines = [f"\\newcommand{{\\nLab{label}{name}}}{{{value}}}\n"
             for day, label in DAY.items() for name, value in day_values(report[day]).items()]
    (OUTPUT / "publico-numeros.tex").write_text("".join(lines), "utf-8")


if __name__ == "__main__":
    main()
