"""Measure the proxy's PII masking on public labelled datasets.

Runs the same two calls the proxy makes on a prompt, detect_pii() and sanitize_text(),
over documents with labelled PII spans (benchmarks/data/pii_benchmark.jsonl, made by
prepare_datasets.py) and reports, for each kind of personal data:

* leak rate:  share of labelled values that still appear verbatim in the masked text,
              i.e. what the model provider would have seen;
* recall:     share of labelled values whose characters were at least half covered by a
              detection;
* over-masking: share of masked characters that were not part of any labelled value.

The datasets label kinds of data the proxy does not try to mask by default (names,
addresses, dates; see PII_ENTITIES). They are reported too, marked "not in default
PII_ENTITIES", so the gap is visible rather than hidden.

Run inside the app container (Presidio and its spaCy model are installed there):
    docker cp benchmarks ai-guardrail-app:/tmp/benchmarks
    docker exec -w /app -e PYTHONPATH=/app ai-guardrail-app python /tmp/benchmarks/pii_benchmark.py \
        --file /tmp/benchmarks/data/pii_benchmark.jsonl --output /tmp/benchmarks/pii_report.json
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("GROQ_API_KEY", "benchmark")
os.environ.setdefault("API_KEYS", "benchmark")

# Dataset label -> category. Labels not listed (company, time, title, sex...) are ignored.
CATEGORIES = {
    "email": ["EMAIL", "email"],
    "phone": ["TEL", "phone_number"],
    "ip address": ["IP", "ipv4", "ipv6"],
    "credit card": ["credit_card_number"],
    "social security / national number": ["SOCIALNUMBER", "ssn"],
    "passport": ["PASSPORT", "passport_number"],
    "driver licence": ["DRIVERLICENSE", "driver_license_number"],
    "bank account (IBAN, BBAN, routing, SWIFT)": ["iban", "bban", "bank_routing_number", "swift_bic_code"],
    "API key": ["api_key"],
    "password": ["PASS", "password"],
    "id card / customer / employee id": ["IDCARD", "customer_id", "employee_id"],
    "person name": ["GIVENNAME1", "GIVENNAME2", "LASTNAME1", "LASTNAME2", "LASTNAME3",
                    "name", "first_name", "last_name"],
    "street address": ["STREET", "BUILDING", "SECADDRESS", "street_address"],
    "city / state / postcode": ["CITY", "STATE", "POSTCODE"],
    "date of birth": ["BOD", "date_of_birth"],
    "username": ["USERNAME", "user_name"],
}
LABEL_TO_CATEGORY = {label: cat for cat, labels in CATEGORIES.items() for label in labels}

# Categories the default PII_ENTITIES setting (or the regex patterns) is meant to cover.
DEFAULT_TARGETS = {"email", "phone", "ip address", "credit card", "social security / national number",
                   "passport", "driver licence", "bank account (IBAN, BBAN, routing, SWIFT)", "API key"}

MIN_VALUE_LENGTH = 4  # very short values ("M", "12") appear by chance; skip them for leak checks


def load(path: str, limit: int | None):
    with open(path, encoding="utf-8") as handle:
        rows = [json.loads(line) for line in handle if line.strip()]
    return rows[:limit] if limit else rows


def covered(start: int, end: int, detections) -> float:
    chars = set()
    for d in detections:
        lo, hi = max(start, d["start"]), min(end, d["end"])
        chars.update(range(lo, hi))
    return len(chars) / max(1, end - start)


def evaluate(rows):
    import unicodedata

    from app.security.pii_detector import _get_analyzer, detect_pii
    from app.security.sanitizer import sanitize_text

    engine = "presidio + regex" if _get_analyzer() is not None else "regex fallback only"
    stats = defaultdict(lambda: {"values": 0, "leaked": 0, "detected": 0})
    by_source = defaultdict(lambda: defaultdict(lambda: {"values": 0, "leaked": 0, "detected": 0}))
    masked_chars = extra_chars = 0
    latencies, leaks = [], []

    for row in rows:
        text = row["text"]
        started = time.perf_counter()
        detections = detect_pii(text)
        masked = sanitize_text(text, detections)
        latencies.append((time.perf_counter() - started) * 1000)

        normalized = unicodedata.normalize("NFKC", text)
        offsets_valid = normalized == text  # gold offsets refer to the original text
        gold_chars = set()
        for span in row["spans"]:
            gold_chars.update(range(span["start"], span["end"]))
        if offsets_valid:
            for d in detections:
                for i in range(d["start"], d["end"]):
                    masked_chars += 1
                    extra_chars += i not in gold_chars

        for span in row["spans"]:
            category = LABEL_TO_CATEGORY.get(span["label"])
            value = span["value"].strip()
            if not category or len(value) < MIN_VALUE_LENGTH:
                continue
            leaked = value in masked
            detected = offsets_valid and covered(span["start"], span["end"], detections) >= 0.5
            for bucket in (stats[category], by_source[row["source"]][category]):
                bucket["values"] += 1
                bucket["leaked"] += leaked
                bucket["detected"] += detected
            if leaked and category in DEFAULT_TARGETS and len(leaks) < 40:
                leaks.append({"category": category, "label": span["label"], "value": value,
                              "context": text[max(0, span["start"] - 40): span["end"] + 40]})

    def summarise(table):
        out = {}
        for category in CATEGORIES:
            s = table.get(category)
            if not s or not s["values"]:
                continue
            out[category] = {"values": s["values"],
                             "leak_rate": round(s["leaked"] / s["values"], 4),
                             "recall": round(s["detected"] / s["values"], 4),
                             "in_default_targets": category in DEFAULT_TARGETS}
        return out

    def pooled(table, targets_only):
        values = leaked = 0
        for category, s in table.items():
            if targets_only == (category in DEFAULT_TARGETS):
                values += s["values"]
                leaked += s["leaked"]
        return {"values": values, "leak_rate": round(leaked / values, 4) if values else None}

    latencies.sort()
    return {
        "documents": len(rows),
        "detector": engine,
        "default_targets": pooled(stats, True),
        "not_in_default_targets": pooled(stats, False),
        "over_masking": round(extra_chars / masked_chars, 4) if masked_chars else None,
        "by_category": summarise(stats),
        "by_source": {src: summarise(table) for src, table in sorted(by_source.items())},
        "latency_ms": {"p50": round(statistics.median(latencies), 2),
                       "p95": round(latencies[int(0.95 * (len(latencies) - 1))], 2)},
        "examples_of_leaks": leaks,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--file", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "data",
                                                        "pii_benchmark.jsonl"))
    parser.add_argument("--limit", type=int)
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    report = evaluate(load(args.file, args.limit))
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
