"""Turn the aggregate reading results into the macros and table rows used by the paper."""
from __future__ import annotations

import json

from items import CONDITIONS, HERE

OUTPUT = HERE.parents[1] / "paper-sbrc/gerado"
MODEL = {"mistral-small3.2:latest": "Mistral", "qwen3.6:latest": "Qwen"}
CONDITION = {"original": "Original", "marker": "Marcador", "opaque": "Opaco",
             "per_record": "Registro"}
LABEL = {"original": "Input values", "marker": "Typed marker",
         "opaque": "Opaque code", "per_record": "Marker per record"}


def points(share: float) -> str:
    """A signed difference in percentage points."""
    return f"{100 * share:+.0f}".replace("-", "$-$")


def macros(report: dict) -> str:
    values = {"LeituraItens": str(report["items"])}
    for model, name in MODEL.items():
        result = report["models"][model]
        for condition, suffix in CONDITION.items():
            values[f"Certas{name}{suffix}"] = str(result["correct"][condition])
            for form in ("top", "distinct", "follow", "last"):
                values[f"{form.title()}{name}{suffix}"] = str(result["by_form"][form][condition])
            values[f"Copia{name}{suffix}"] = str(result["miscopied"][condition])
    return "".join(f"\\newcommand{{\\n{k}}}{{{v}}}\n" for k, v in values.items())


def rows(report: dict) -> str:
    """Right answers and paired difference with interval, one pair of columns per model."""
    lines = []
    for condition in CONDITIONS:
        cells = [LABEL[condition], str(sum(f[condition] for f in report["reference"].values()))]
        for model in MODEL:
            result = report["models"][model]
            difference = "---"
            if condition != "original":
                low, high = result["versus_original"][condition]["interval"]
                mean = (result["correct"][condition] - result["correct"]["original"]) / report["items"]
                difference = f"{points(mean)} [{points(low)}, {points(high)}]"
            cells += [str(result["correct"][condition]), difference]
        lines.append(" & ".join(cells) + " \\\\\n")
    return "".join(lines)


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    report = json.loads((HERE / "results.json").read_text(encoding="utf-8"))
    (OUTPUT / "leitura-numeros.tex").write_text(macros(report), encoding="utf-8")
    (OUTPUT / "tabela-leitura.tex").write_text(rows(report), encoding="utf-8")


if __name__ == "__main__":
    main()
