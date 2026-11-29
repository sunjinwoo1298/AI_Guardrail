"""Where the proxy's time goes: per-step durations from Jaeger traces.

Reads the traces of POST /v1/chat/completions requests in a time window from Jaeger's
query API and reports the median and 90th percentile of each step (security scan, cache
lookup, model call, redaction, cache writes). Requests answered from cache (no
model.call span) are reported separately.

    python load_test/trace_breakdown.py --since-minutes 15 --output docs/latency/trace_breakdown.json
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import time
import urllib.parse
import urllib.request
from collections import defaultdict

STEPS = ["security.risk_engine", "cache.lookup", "cache.redis_lookup", "cache.semantic_lookup", "model.call",
         "response.redaction", "cache.redis_write", "cache.semantic_write"]


def fetch(jaeger: str, service: str, operation: str, start_us: int, end_us: int, limit: int):
    query = urllib.parse.urlencode({"service": service, "operation": operation, "start": start_us, "end": end_us,
                                    "limit": limit})
    with urllib.request.urlopen(f"{jaeger}/api/traces?{query}", timeout=30) as response:
        return json.load(response)["data"]


def pct(values, q):
    values = sorted(values)
    return round(values[int(q * (len(values) - 1))], 1)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--jaeger", default="http://localhost:16686")
    parser.add_argument("--service", default="AI Guardrail Proxy")
    parser.add_argument("--since-minutes", type=float, default=15)
    parser.add_argument("--output", default="docs/latency/trace_breakdown.json")
    args = parser.parse_args()

    end = int(time.time() * 1e6)
    start = end - int(args.since_minutes * 60 * 1e6)
    traces = fetch(args.jaeger, args.service, "POST /v1/chat/completions", start, end, 1000)
    groups = {"model_called": defaultdict(list), "cache_hit": defaultdict(list)}
    overhead = []  # per request: total time minus the model call
    for trace in traces:
        spans = trace["spans"]
        names = {s["operationName"] for s in spans}
        group = groups["model_called" if "model.call" in names else "cache_hit"]
        root = [s["duration"] for s in spans if s["operationName"] == "POST /v1/chat/completions"]
        model = [s["duration"] for s in spans if s["operationName"] == "model.call"]
        if root and model:
            overhead.append((max(root) - sum(model)) / 1000)
        for span in spans:
            name = span["operationName"]
            if name in STEPS or name == "POST /v1/chat/completions":
                group["request total" if name == "POST /v1/chat/completions" else name].append(span["duration"] / 1000)

    report = {}
    for label, steps in groups.items():
        total = steps.get("request total", [])
        if not total:
            continue
        rows = {}
        for name in ["request total"] + STEPS:
            values = steps.get(name)
            if values:
                rows[name] = {"n": len(values), "median_ms": pct(values, 0.5), "p90_ms": pct(values, 0.9)}
        report[label] = {"requests": len(total), "steps": rows}
        if label == "model_called" and overhead:
            report[label]["proxy_time_excluding_model"] = {"median_ms": round(statistics.median(overhead), 1),
                                                           "p90_ms": pct(overhead, 0.9)}
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
