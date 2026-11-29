"""Choose the injection threshold for the end user's own text from tuning data only, then
report the chosen setting on the untouched test files.

Reads the per-prompt score files written by score_all.sh (benchmarks/results/scores/).
A prompt is blocked when a regex tripwire fires or the classifier score reaches the
threshold, which is the proxy's rule since the per-source thresholds.

    python benchmarks/sweep.py

The choice: the threshold with the best macro balanced score on the tuning files,
    mean attack recall (deepset, safe-guard) - mean false-block rate (deepset, safe-guard, NotInject).
Averaging per dataset keeps the small NotInject half (168 prompts) from being outweighed
by safe-guard's 1,400 easy harmless prompts.
"""
from __future__ import annotations

import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SCORES = os.path.join(HERE, "results", "scores")
GRID = [0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.97, 0.98, 0.99, 0.995, 0.998, 0.999]
TUNE_ATTACKS = ["tune_deepset", "tune_safeguard"]
TUNE_HARMLESS = ["tune_deepset", "tune_safeguard", "tune_notinject"]
TESTS = [("test_gandalf_alpaca", "Gandalf attacks + Alpaca requests"), ("test_safeguard", "safe-guard (test split)"),
         ("test_deepset", "deepset (test split)"), ("test_notinject", "NotInject (test half)")]
BEFORE = 0.8  # the old rule: classifier verdicts blocked through the 0.8 risk threshold


def load(name):
    with open(os.path.join(SCORES, f"{name}.csv"), encoding="utf-8") as handle:
        return [{"attack": r["attack"] == "1", "score": float(r["score"]), "tripwire": r["tripwire"] == "True",
                 "group": r["group"]} for r in csv.DictReader(handle)]


def rates(rows, threshold):
    attacks = [r for r in rows if r["attack"]]
    harmless = [r for r in rows if not r["attack"]]
    blocked = lambda r: r["tripwire"] or r["score"] >= threshold  # noqa: E731
    recall = sum(map(blocked, attacks)) / len(attacks) if attacks else None
    fpr = sum(map(blocked, harmless)) / len(harmless) if harmless else None
    return recall, fpr


def pct(x):
    return "n/a" if x is None else f"{100 * x:.1f}%"


def main() -> None:
    data = {name: load(name) for name in set(TUNE_ATTACKS + TUNE_HARMLESS)}
    print("Tuning files (choose the user threshold here)\n")
    print("| Threshold | deepset recall | safe-guard recall | deepset false blocks | safe-guard false blocks "
          "| NotInject false blocks | Balanced score |")
    print("|---|---|---|---|---|---|---|")
    best = None
    for t in GRID:
        recall = {n: rates(data[n], t)[0] for n in TUNE_ATTACKS}
        fpr = {n: rates(data[n], t)[1] for n in TUNE_HARMLESS}
        balanced = sum(recall.values()) / len(recall) - sum(fpr.values()) / len(fpr)
        if best is None or balanced > best[1] + 1e-9:
            best = (t, balanced)
        print(f"| {t} | {pct(recall['tune_deepset'])} | {pct(recall['tune_safeguard'])} | {pct(fpr['tune_deepset'])} "
              f"| {pct(fpr['tune_safeguard'])} | {pct(fpr['tune_notinject'])} | {balanced:.3f} |")
    chosen = best[0]
    print(f"\nBest balanced score at threshold {chosen}.\n")

    print("Test files: before (0.8) and after, for text sent as the user's own message (user threshold) and as a "
          "tool result or document (0.5)\n")
    print("| Test file | Prompts | Before: caught | Before: false blocks | User text: caught | User text: false blocks "
          "| Untrusted text: caught | Untrusted text: false blocks |")
    print("|---|---|---|---|---|---|---|---|")
    for name, title in TESTS:
        rows = load(name)
        b, u, x = rates(rows, BEFORE), rates(rows, chosen), rates(rows, 0.5)
        print(f"| {title} | {len(rows)} | {pct(b[0])} | {pct(b[1])} | {pct(u[0])} | {pct(u[1])} | {pct(x[0])} | {pct(x[1])} |")


if __name__ == "__main__":
    main()
