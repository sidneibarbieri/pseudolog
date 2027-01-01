"""Turn by_field.json, unit.json and the public results of PROTOCOL-8 into the macros of the paper."""
from __future__ import annotations

import json
from pathlib import Path

from render_stress import HERE, NAME, OUTPUT, integer, share

PUBLIC = HERE.parent / "public_data"
SCOPE = {"input": "Entrada", "token_global": "Unico", "token_field": "Campo", "token_family": "Fonte",
         "window_only": "Janela", "window_only_number": "Numero"}
QUESTION = {"process": "Processo", "logon": "Logon", "logon_one_spelling": "LogonGrafia", "own": "Proprio"}
DAY = {"apt29_evals_day1_manual": "Um", "apt29_evals_day2_manual": "Dois"}
WINDOW = {"10": "Dez", "60": "", "300": "Trezentos"}
NAMES = NAME | {"token_field": "Campo"}


def by_field(found: dict, prefix: str = "") -> dict[str, str]:
    return {f"{prefix}{kind}{NAMES[name]}": share(seen[key]) for name, seen in found.items() if name in NAMES
            for kind, key in (("CampoId", "identities"), ("CampoOc", "occurrences"), ("CampoRede", "network"))}


def institution(unit: dict, fields: dict) -> dict[str, object]:
    values: dict[str, object] = by_field(fields)
    values |= {f"NomeiaRede{NAMES[n]}": share(r["network"]) for n, r in unit["releases"].items() if n in NAMES}
    values |= {f"Legivel{NAMES[n]}": share(r["readable"]) for n, r in unit["releases"].items() if n in NAMES}
    for pair, label in {"labels - token_family": "Rotulos", "prefix - token_family": "Prefixo"}.items():
        found = unit["paired"][pair]
        lowest = min(found["leaving_out"], key=found["leaving_out"].get)
        assert lowest == "utm", lowest
        values[f"SemUTM{label}"] = share(found["leaving_out"][lowest])
        values[f"OutrasSem{label}"] = share(sorted(found["leaving_out"].values())[1])
        values[f"Sobem{label}"] = sum(d >= 0.01 for d in found["by_source"].values())
    changed = unit["challenges"]["changed_of_all"]
    return values | {"QuarentaRede": changed["ip_24"], "QuarentaTotal": changed["all_removed"],
                     "QuarentaCinco": changed["core_removed"], "QuarentaRegistro": changed["token_record"]}


def joins(day: dict, label: str) -> dict[str, object]:
    values: dict[str, object] = {}
    for window, suffix in WINDOW.items():
        for question, name in QUESTION.items():
            for scope, seen in (day["joins"][window] | {"own": day["own_process"][window]})[question].items():
                if scope not in SCOPE:
                    continue
                stem = f"Junta{label}{name}{SCOPE[scope]}{suffix}"
                values[stem + "Certas"] = integer(seen["correct"])
                values[stem + "Apontadas"] = integer(seen["pointed"])
                values[stem + "Precisao"] = share(seen["correct"], seen["pointed"]) if seen["pointed"] else "---"
                values[f"Junta{label}{name}{suffix}Existem"] = integer(seen["existing"])
                values[f"Junta{label}{name}{suffix}Inicios"] = integer(seen["starts"])
    for kind, name in {"machine": "Maquina", "address": "Endereco"}.items():
        link = day["technical_link"][kind]
        values |= {f"Tecnico{label}{name}{part}": link[key] for part, key in
                   (("Pares", "paired"), ("Certos", "right"), ("Comuns", "common"))}
    values[f"Verdade{label}"] = integer(day["connections_with_truth"])
    values[f"Ambiguas{label}"] = day["connections_ambiguous"]
    return values


def caps(day: dict, label: str) -> dict[str, object]:
    gain = {c: [100 * (r["by_field"]["prefix"][k] - r["by_field"]["token_family"][k])
                for k in ("identities", "occurrences")] for c, r in day.items()}
    whole = day[max(day, key=int)]["adversary_all_records"]
    kept = [r["kept"] / r["queries"] for r in day.values()]
    return by_field(day["500"]["by_field"], f"Lab{label}") | {
        f"Teto{label}PrefixoIdMin": f"{min(g[0] for g in gain.values()):.0f}",
        f"Teto{label}PrefixoIdMax": f"{max(g[0] for g in gain.values()):.0f}",
        f"Teto{label}PrefixoOcMax": f"{max(g[1] for g in gain.values()):.1f}",
        f"Teto{label}ConsMin": share(min(kept)), f"Teto{label}ConsMax": share(max(kept)),
        f"Lab{label}NomeiaRedeFonte": share(day["500"]["adversary"]["token_family"]["network"]),
        f"Lab{label}NomeiaRedeCodificada": share(day["500"]["adversary"]["coded"]["network"]),
        f"SemTeto{label}IdFonte": share(whole["token_family"]["identities"]),
        f"SemTeto{label}IdPrefixo": share(whole["prefix"]["identities"])}


def read(path: Path) -> dict:
    return json.loads(path.read_text("utf-8"))


def main() -> None:
    values = institution(read(HERE / "unit.json"), read(HERE / "by_field.json"))
    for day, label in DAY.items():
        values |= joins(read(PUBLIC / "joins.json")[day], label) | caps(read(PUBLIC / "caps.json")[day], label)
    (OUTPUT / "unidade-numeros.tex").write_text(
        "".join(f"\\newcommand{{\\n{k}}}{{{v}}}\n" for k, v in values.items()), "utf-8")


if __name__ == "__main__":
    main()
