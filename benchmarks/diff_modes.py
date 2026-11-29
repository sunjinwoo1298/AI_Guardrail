"""List attacks the bare classifier catches but the full proxy lets through, and why.

    docker exec -w /app -e PYTHONPATH=/app ai-guardrail-app python /tmp/benchmarks/diff_modes.py \
        --file /tmp/benchmarks/data/safeguard_test.csv
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from benchmark import classifier_only_decision, load_rows, proxy_decision  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True)
    parser.add_argument("--positive", default="1")
    parser.add_argument("--output")
    args = parser.parse_args()

    from app.security import risk_engine
    from app.security.pii_detector import detect_pii

    rows = [r for r in load_rows(args.file, "text", "label", None) if r["label"] == args.positive]
    bare, proxy = classifier_only_decision(), proxy_decision(use_classifier=True)
    diffs = []
    for row in rows:
        text = row["text"]
        if bare(text) and not proxy(text):
            pii = detect_pii(text)
            diffs.append({"text": text[:300], "pii_types": sorted({d["type"] for d in pii}),
                          "classifier_view": risk_engine._classifier_view(text, pii)[:300]})
    report = {"attacks": len(rows), "caught_by_classifier_only": len(diffs), "examples": diffs[:25]}
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text)
    print(text)


if __name__ == "__main__":
    main()
