"""Count what the independent check still finds in the study data after the full treatment."""
from __future__ import annotations

import json
from collections import Counter

import pseudolog
import run
from telemetry import IDENTITY_FIELDS, load_corpus
from treatments import MIN_NAME_LENGTH

GATE = pseudolog.HERE.parent / "leak_gate"
OUTPUT = pseudolog.HERE / "audit.json"
MACROS = pseudolog.HERE.parents[1] / "paper-sbrc/gerado/auditoria.tex"


def main() -> None:
    corpus = load_corpus(run.TELEMETRY)
    treated, private_map = pseudolog.treat(corpus, "source", bytes(pseudolog.KEY_BYTES),
                                           IDENTITY_FIELDS)
    found = pseudolog.check(treated, private_map,
                            pseudolog.lines(GATE / "institution.private.txt"))
    short = [f for f in found if f.rule == "known identity" and len(f.value) < MIN_NAME_LENGTH]
    rest = [f for f in found if f not in set(short)]

    def records(findings: list[pseudolog.Finding]) -> int:
        return len({(f.source, f.record) for f in findings})

    report = {"records": sum(map(len, corpus.values())),
              "short_values": len({f.value for f in short}), "short_records": records(short),
              "other_records": records(rest),
              "other_by_rule": {rule: records([f for f in rest if f.rule == rule])
                                for rule in sorted(Counter(f.rule for f in rest))}}
    OUTPUT.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
    MACROS.write_text("".join(f"\\newcommand{{\\{name}}}{{{f'{count:,}'.replace(',', '.')}}}\n"
                              for name, count in (("nRecusados", report["other_records"]),
                                                  ("nCurtos", report["short_records"]))), "utf-8")
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
