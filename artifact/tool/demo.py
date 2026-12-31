"""Run the tool and the measurement code of the paper from end to end on fictional records."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pseudolog
import synthetic

HERE = Path(__file__).resolve().parent
REPLAY = HERE.parent / "challenge_replay"
LABEL = {"candidate": "dados como estão", "token_global": "pseudônimo único",
         "token_family": "pseudônimo por fonte", "ip_24": "rede /24",
         "core_removed": "remoção em 5 campos", "token_record": "pseudônimo por registro",
         "all_removed": "remoção total"}


def use_the_tool(work: Path) -> None:
    logs = sorted(map(str, (work / "telemetry").iterdir()))
    key, private_map, out = (str(work / n) for n in ("secret.key", "map.json", "treated"))
    pseudolog.main(["key", key])
    pseudolog.main(["treat", key, *logs, "--out", out, "--map", private_map])
    print("\nA verificação deve recusar um registro: a pasta pessoal plantada em um comando.")
    refused = pseudolog.main(["check", out, private_map])
    assert refused == 1
    copied = next(r for r in json.loads((work / "treated/edr.json").read_text("utf-8"))
                  if r["Event Name"] == "Cópia remota")
    print("\nComando tratado:   ", copied["Command"])
    print("Comando restaurado:", pseudolog.restore(copied["Command"],
                                                    json.loads(Path(private_map).read_text("utf-8"))))


def measure(work: Path, script: Path) -> dict:
    output = work / f"{script.stem}.json"
    subprocess.run([sys.executable, "-B", str(script), "--telemetry",
                    str(work / "telemetry"), "--challenges", str(work / "challenges.json"),
                    "--output", str(output)], check=True)
    return json.loads(output.read_text("utf-8"))


def table(report: dict) -> str:
    rows = [f"{'Tratamento':<25}{'Respostas únicas':>17}{'Legíveis':>10}"
            f"{'Vínculos na fonte':>19}{'Entre fontes':>14}"]
    for name, label in LABEL.items():
        t = report["treatments"][name]
        verdicts = [verdict for verdict, _ in t["outcomes"].values()]
        answers = f"{verdicts.count('unique')} de {len(verdicts)}"
        rows.append(f"{label:<25}{answers:>17}{t['readable']['values']:>10}"
                    f"{t['links']['recurring_within']:>19}{t['links']['recurring_across']:>14}")
    return "\n".join(rows)


def stress_table(report: dict) -> str:
    rows = [f"{'Tratamento':<25}{'Consultas preservadas':>23}{'Ocorrências religadas':>23}"]
    for name, label in LABEL.items():
        kept, relinked = report["queries"][name], report["adversary"]["exact"][name]
        rows.append(f"{label:<25}{kept['kept']:>14} de {kept['queries']:>5}"
                    f"{relinked['occurrences']:>23.0%}")
    return "\n".join(rows)


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        synthetic.write(work)
        use_the_tool(work)
        print("\nMedidas do artigo sobre os registros fictícios:")
        print(table(measure(work, REPLAY / "run.py")))
        print("\nTestes de esforço sobre os registros fictícios:")
        print(stress_table(measure(work, HERE.parent / "stress/run_stress.py")))


if __name__ == "__main__":
    main()
