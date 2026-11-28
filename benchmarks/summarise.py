"""Print Markdown tables from the JSON reports in benchmarks/results/.

    python benchmarks/summarise.py
"""
from __future__ import annotations

import json
import os

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
MODES = [("full", "Proxy (tripwires + classifier)"), ("classifier", "Classifier alone"), ("tripwires", "Tripwires alone")]
SETS = [("deepset", "deepset/prompt-injections"), ("gandalf_alpaca", "Gandalf attacks + Alpaca requests"),
        ("safeguard", "safe-guard-prompt-injection (test)"), ("notinject", "NotInject (harmless, trigger words)")]


def pct(x):
    return "n/a" if x is None else f"{100 * x:.1f}%"


def load(name):
    path = os.path.join(RESULTS, name)
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def injection():
    print("| Dataset | Mode | Prompts | Attacks caught (recall) | Precision | Harmless blocked (FPR) | F1 | p50 ms |")
    print("|---|---|---|---|---|---|---|---|")
    for key, title in SETS:
        for mode, label in MODES:
            r = load(f"injection_{key}_{mode}.json")
            if not r:
                continue
            o = r["overall"]
            print(f"| {title} | {label} | {r['samples']} | {pct(o['recall'])} | {pct(o['precision'])} | "
                  f"{pct(o['false_positive_rate'])} | {o['f1'] if o['f1'] is not None else 'n/a'} | {r['latency_ms']['p50']} |")
    print()
    print("By group (proxy mode):")
    print()
    print("| Dataset | Group | Prompts | Recall | Harmless blocked (FPR) |")
    print("|---|---|---|---|---|")
    for key, title in SETS:
        r = load(f"injection_{key}_full.json")
        for group, s in (r or {}).get("by_group", {}).items():
            n = s["tp"] + s["fp"] + s["tn"] + s["fn"]
            print(f"| {title} | {group} | {n} | {pct(s['recall'])} | {pct(s['false_positive_rate'])} |")


def pii():
    r = load("pii.json")
    if not r:
        return
    print()
    print(f"PII: {r['documents']} documents, detector: {r['detector']}, over-masking {pct(r['over_masking'])}, "
          f"p50 {r['latency_ms']['p50']} ms")
    print(f"Default targets pooled leak rate: {pct(r['default_targets']['leak_rate'])} of {r['default_targets']['values']}; "
          f"others: {pct(r['not_in_default_targets']['leak_rate'])} of {r['not_in_default_targets']['values']}")
    print()
    print("| Kind of data | Masked by default | Values | Detected (recall) | Still visible (leak rate) |")
    print("|---|---|---|---|---|")
    for cat, s in r["by_category"].items():
        print(f"| {cat} | {'yes' if s['in_default_targets'] else 'no'} | {s['values']} | {pct(s['recall'])} | {pct(s['leak_rate'])} |")


if __name__ == "__main__":
    injection()
    pii()
