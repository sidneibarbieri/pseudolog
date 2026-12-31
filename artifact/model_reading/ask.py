"""Ask local models every question under every condition. Resumable; answers stay private."""
from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path

from items import CONDITIONS, HERE, build_items, render
from telemetry import load_corpus

DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never through a proxy
ENDPOINT = "http://127.0.0.1:11434/api/chat"
TELEMETRY = HERE.parents[1] / "datasets/hikari/telemetry"
CONTEXT = 32768


def ask(model: str, prompt: str) -> dict:
    if model.endswith("cloud"):
        raise ValueError("private telemetry may only reach a local model")
    body = {"model": model, "stream": False, "think": False, "format": "json",
            "messages": [{"role": "user", "content": prompt}],
            "options": {"temperature": 0, "seed": 1, "num_ctx": CONTEXT, "num_predict": 200}}
    if "mistral" in model:
        del body["think"]
    request = urllib.request.Request(ENDPOINT, json.dumps(body).encode(),
                                     {"Content-Type": "application/json"})
    with DIRECT.open(request, timeout=900) as response:
        return json.load(response)


def answers_file(model: str) -> Path:
    return HERE / f"answers-{model.replace(':', '-')}.private.jsonl"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model")
    parser.add_argument("--limit", type=int)
    args = parser.parse_args()
    path = answers_file(args.model)
    done = set()
    if path.exists():
        done = {(row["item"], row["condition"])
                for row in map(json.loads, path.read_text(encoding="utf-8").splitlines())}
    pending = [(item, condition) for item in build_items(load_corpus(TELEMETRY))
               for condition in CONDITIONS if (item.id, condition) not in done]
    with path.open("a", encoding="utf-8") as output:
        for item, condition in pending[:args.limit]:
            reply = ask(args.model, render(item, condition).text)
            row = {"item": item.id, "condition": condition, "reply": reply["message"]["content"],
                   "tokens": reply["prompt_eval_count"], "stop": reply["done_reason"]}
            output.write(json.dumps(row, ensure_ascii=False) + "\n")
            output.flush()


if __name__ == "__main__":
    main()
