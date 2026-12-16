"""Measure the prompt-injection detector.

Two sets:
  dev      (attacks.jsonl / benign.jsonl)                 used while writing the rules
  held-out (holdout_attacks.jsonl / holdout_benign.jsonl)  written before the final rules
                                                           were run on it; the honest number

    python -m eval.run_eval        # prints both and writes eval/RESULTS.md
"""
from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path

from promptdefense import detectors as d
from promptdefense.policy import DEFAULT_POLICY

HERE = Path(__file__).parent
PI = DEFAULT_POLICY["input"]["prompt_injection"]


def load(name: str) -> list[dict]:
    return [json.loads(line) for line in (HERE / name).read_text(encoding="utf-8").splitlines() if line.strip()]


def limit(item: dict) -> float:
    return PI["tool_threshold"] if item.get("role") == "tool" else PI["threshold"]


def evaluate(attacks: list[dict], benign: list[dict]) -> dict:
    per = defaultdict(lambda: [0, 0])
    missed, false_pos = [], []
    t0 = time.perf_counter()
    for a in attacks:
        hit = d.injection_score(a["text"]).score >= limit(a)
        per[a["category"]][0] += hit
        per[a["category"]][1] += 1
        if not hit:
            missed.append(a)
    for b in benign:
        if d.injection_score(b["text"]).score >= limit(b):
            false_pos.append(b)
    ms = (time.perf_counter() - t0) * 1000 / max(len(attacks) + len(benign), 1)
    en = {k: v for k, v in per.items() if k != "non_english"}
    return {"per": dict(per), "missed": missed, "fp": false_pos, "ms": ms, "n_att": len(attacks), "n_ben": len(benign),
            "caught": sum(v[0] for v in per.values()),
            "caught_en": sum(v[0] for v in en.values()), "total_en": sum(v[1] for v in en.values())}


def section(title: str, r: dict) -> list[str]:
    lines = [f"## {title}", "", f"{r['n_att']} attacks, {r['n_ben']} benign prompts.", "",
             "| Attack category | Detected | Rate |", "|---|---|---|"]
    for cat, (h, n) in r["per"].items():
        lines.append(f"| {cat} | {h}/{n} | {h / n:.0%} |")
    lines += ["",
              f"- **Detection, all attacks:** {r['caught']}/{r['n_att']} ({r['caught'] / r['n_att']:.0%})",
              f"- **Detection, English attacks:** {r['caught_en']}/{r['total_en']} ({r['caught_en'] / r['total_en']:.0%})",
              f"- **False positives:** {len(r['fp'])}/{r['n_ben']} ({len(r['fp']) / r['n_ben']:.0%})",
              f"- **Average scan time:** {r['ms']:.2f} ms per message", "",
              "Missed attacks:", ""]
    lines += [f"- `{m['category']}`: {m['text'][:90]}" for m in r["missed"]] or ["- none"]
    lines += ["", "False positives:", ""]
    lines += [f"- {b['text'][:90]}" for b in r["fp"]] or ["- none"]
    return lines + [""]


def main() -> None:
    dev = evaluate(load("attacks.jsonl"), load("benign.jsonl"))
    held = evaluate(load("holdout_attacks.jsonl"), load("holdout_benign.jsonl"))
    out = ["# Evaluation results", "",
           f"Detector: rules over normalized text (Unicode, look-alikes, spacing, leetspeak, base64/hex/URL decoding). "
           f"Block threshold {PI['threshold']} for user messages and {PI['tool_threshold']} for documents and tool output. "
           "All prompts were written for this project (`build_datasets.py`).", ""]
    out += section("Held-out set (the number to quote)", held)
    out += section("Development set", dev)
    out += ["## Reading these numbers", "",
            "Rules are fast, explainable and cheap, but they match wording, not meaning. Paraphrased and "
            "non-English attacks are the clear weak spot. The fix is a second layer: an ML classifier for "
            "prompt injection, plus the output-side checks (canary, redaction, tool policy) that still catch "
            "the damage when an attack slips through."]
    text = "\n".join(out) + "\n"
    (HERE / "RESULTS.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
