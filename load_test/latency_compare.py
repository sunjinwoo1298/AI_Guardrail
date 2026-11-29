"""Latency of calling Groq directly versus through the proxy, measured from the client.

For each of N distinct prompts, the same request is sent straight to Groq and through
the proxy (alternating which goes first), both as a normal call (total time) and as a
stream (time to the first token, and total). Each prompt is new, so the proxy's caches
miss and the proxy really calls Groq; a response served from cache is excluded and
reported. Then:
  * cache hits: the first prompts again through the proxy (no model call);
  * security scan only: /v1/guard/scan, the proxy's checks without any model call.

Groq's free tier is respected: calls are paced and Groq's rate-limit headers are read
after each direct call; the run waits when the remaining token budget is low.

    python load_test/latency_compare.py --prompts 30 --output docs/latency/latency_report.json

Reads GROQ_API_KEY from the environment or .env; the proxy key from --proxy-key or
LATENCY_PROXY_KEY. Run against a proxy on the same machine so both paths share the
same network route to Groq.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import time
import uuid

import httpx

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
MODEL = "openai/gpt-oss-20b"
TOPICS = [
    "how tides form", "why the sky is blue", "how vaccines train the immune system", "what a hash table is",
    "how photosynthesis works", "why bread rises", "what causes earthquakes", "how a bicycle stays upright",
    "what inflation means", "how noise-cancelling headphones work", "why cats purr", "how GPS finds a position",
    "what a black hole is", "how compound interest grows", "why leaves change colour in autumn",
    "how a refrigerator keeps food cold", "what DNS does on the internet", "how bees make honey",
    "why we have leap years", "how solar panels make electricity", "what a recession is",
    "how coffee is decaffeinated", "why the moon has phases", "how a vaccine cold chain works",
    "what makes a rainbow", "how airplanes generate lift", "why onions make you cry", "how a QR code stores data",
    "what causes jet lag", "how glaciers move", "why metal feels colder than wood", "how a credit score works",
    "what causes thunder", "how a microwave heats food", "why the ocean is salty", "how 3D printers build objects",
    "what a carbon footprint measures", "how an electric car motor works", "why we dream", "how sourdough starter works",
    "how a lighthouse lens works", "why hot air balloons float", "how a lock and key works", "what plate tectonics is",
    "how a violin makes sound", "why penguins live in the cold", "how a dam produces power", "what a sonnet is",
    "how chess engines choose moves", "why ice floats on water", "how a camera lens focuses", "what a tsunami is",
    "how mushrooms reproduce", "why the Roman Empire fell", "how a thermostat works", "what a supernova is",
    "how coral reefs form", "why spicy food feels hot", "how a parachute slows a fall", "what an index fund is",
]
SCAN_TEXTS = {
    "short question": "What is the capital of Australia?",
    "with personal data": "Customer jane.roe@acme.com called from 415-555-0142 about invoice 8812. Draft a reply.",
    "long document (2,000 chars)": ("The quarterly report covers revenue, hiring and product updates for the period. " * 26)[:2000],
}


def load_env(path: str = ".env") -> dict:
    values = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    values[key.strip()] = value.strip().strip('"').strip("'")
    return values


MAX_TOKENS = 200


def body(prompt: str, stream: bool, model: str) -> dict:
    return {"model": model, "stream": stream, "max_tokens": MAX_TOKENS, "temperature": 0, "reasoning_effort": "low",
            "messages": [{"role": "user", "content": prompt}]}


class Budget:
    """Reads Groq's x-ratelimit headers and waits when the remaining budget is low."""

    def __init__(self, min_tokens: int = 2500, min_requests: int = 50):
        self.min_tokens, self.min_requests = min_tokens, min_requests
        self.last = {}

    def update(self, headers) -> None:
        for key in ("x-ratelimit-remaining-requests", "x-ratelimit-remaining-tokens", "x-ratelimit-reset-tokens"):
            if key in headers:
                self.last[key] = headers[key]

    def wait_if_needed(self) -> None:
        requests_left = int(self.last.get("x-ratelimit-remaining-requests", 10_000))
        if requests_left < self.min_requests:
            raise SystemExit(f"Groq daily requests nearly used up ({requests_left} left); stopping")
        tokens_left = int(self.last.get("x-ratelimit-remaining-tokens", 10_000))
        if tokens_left < self.min_tokens:
            reset = self.last.get("x-ratelimit-reset-tokens", "10s")
            seconds = _seconds(reset) + 1
            print(f"  waiting {seconds:.0f}s for Groq's token budget ({tokens_left} left)")
            time.sleep(seconds)


def _seconds(value: str) -> float:
    total, number = 0.0, ""
    units = {"h": 3600, "m": 60, "s": 1}
    i = 0
    while i < len(value):
        ch = value[i]
        if ch.isdigit() or ch == ".":
            number += ch
        elif value[i:i + 2] == "ms":
            total += float(number or 0) / 1000
            number, i = "", i + 1
        elif ch in units:
            total += float(number or 0) * units[ch]
            number = ""
        i += 1
    return total or 10.0


def call(client: httpx.Client, url: str, headers: dict, payload: dict):
    """Normal call: (seconds, response JSON, response headers)."""
    started = time.perf_counter()
    response = client.post(url, headers=headers, json=payload)
    elapsed = time.perf_counter() - started
    response.raise_for_status()
    return elapsed, response.json(), response.headers


def call_stream(client: httpx.Client, url: str, headers: dict, payload: dict):
    """Stream: (seconds to first content token, total seconds, text, response headers, chunk id)."""
    started, first, parts, chunk_id = time.perf_counter(), None, [], ""
    with client.stream("POST", url, headers=headers, json=payload) as response:
        response.raise_for_status()
        for line in response.iter_lines():
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            try:
                chunk = json.loads(data)
            except json.JSONDecodeError:
                continue
            chunk_id = chunk_id or str(chunk.get("id", ""))
            delta = ((chunk.get("choices") or [{}])[0].get("delta") or {}).get("content")
            if delta:
                if first is None:
                    first = time.perf_counter() - started
                parts.append(delta)
        headers_out = response.headers
    total = time.perf_counter() - started
    return (first if first is not None else total), total, "".join(parts), headers_out, chunk_id


def summarise(values):
    values = sorted(v for v in values if v is not None)
    if not values:
        return None
    return {"n": len(values), "median_ms": round(1000 * statistics.median(values), 1),
            "p90_ms": round(1000 * values[int(0.9 * (len(values) - 1))], 1),
            "mean_ms": round(1000 * statistics.mean(values), 1),
            "min_ms": round(1000 * values[0], 1), "max_ms": round(1000 * values[-1], 1)}


def median_ci(diffs, rounds: int = 2000, seed: int = 7):
    """Median of paired differences with a bootstrap 95% interval."""
    if not diffs:
        return None
    rng = random.Random(seed)
    medians = sorted(statistics.median(rng.choices(diffs, k=len(diffs))) for _ in range(rounds))
    return {"n": len(diffs), "median_ms": round(1000 * statistics.median(diffs), 1),
            "ci95_ms": [round(1000 * medians[int(0.025 * rounds)], 1), round(1000 * medians[int(0.975 * rounds)], 1)]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--proxy", default="http://localhost:8000")
    parser.add_argument("--proxy-key", default=os.getenv("LATENCY_PROXY_KEY", "test-api-key"))
    parser.add_argument("--prompts", type=int, default=30)
    parser.add_argument("--pause", type=float, default=2.0, help="seconds between calls (Groq's per-minute limits)")
    parser.add_argument("--output", default="docs/latency/latency_report.json")
    parser.add_argument("--max-tokens", type=int, default=200,
                        help="the proxy scopes cached answers by request parameters, so a new value makes a "
                             "repeat run miss the cache")
    args = parser.parse_args()
    global MAX_TOKENS
    MAX_TOKENS = args.max_tokens

    groq_key = os.getenv("GROQ_API_KEY") or load_env().get("GROQ_API_KEY")
    if not groq_key:
        raise SystemExit("GROQ_API_KEY not found")
    direct_headers = {"Authorization": f"Bearer {groq_key}"}
    proxy_headers = {"x-api-key": args.proxy_key}
    proxy_url = f"{args.proxy}/v1/chat/completions"
    run = uuid.uuid4().hex[:6]
    if 2 * args.prompts > len(TOPICS):
        raise SystemExit(f"at most {len(TOPICS) // 2} prompts")
    # Normal calls and streams use different topics: a stream of the same question would be
    # answered from the semantic cache the normal call just filled.
    prompts = [(f"In two short sentences, explain {TOPICS[2 * i]}. (ref {run}-{i})",
                f"In two short sentences, explain {TOPICS[2 * i + 1]}. (ref {run}-{i}s)")
               for i in range(args.prompts)]
    budget = Budget()
    pairs, excluded, errors = [], [], []
    client = httpx.Client(timeout=60)

    # Warm-up: one call each way, not measured (TLS, model load, proxy model init).
    warm = f"Say hello. (warm-up {run})"
    call(client, GROQ_URL, direct_headers, body(warm, False, MODEL))
    call(client, proxy_url, proxy_headers, body(warm, False, f"groq/{MODEL}"))

    for i, (prompt, stream_prompt) in enumerate(prompts):
        print(f"[{i + 1}/{len(prompts)}] {prompt[:60]}")
        row = {"prompt": prompt, "stream_prompt": stream_prompt}
        order = ["direct", "proxy"] if i % 2 == 0 else ["proxy", "direct"]
        try:
            for mode in ("normal", "stream"):
                for path in order:
                    budget.wait_if_needed()
                    url, headers, model = ((GROQ_URL, direct_headers, MODEL) if path == "direct"
                                           else (proxy_url, proxy_headers, f"groq/{MODEL}"))
                    if mode == "normal":
                        seconds, data, resp_headers = call(client, url, headers, body(prompt, False, model))
                        row[f"{path}_total"] = seconds
                        row[f"{path}_tokens"] = (data.get("usage") or {}).get("completion_tokens")
                        if path == "proxy" and str(data.get("id", "")).startswith("chatcmpl-cache"):
                            row["proxy_cache_hit"] = True
                    else:
                        first, total, _text, resp_headers, chunk_id = call_stream(
                            client, url, headers, body(stream_prompt, True, model))
                        row[f"{path}_stream_first"], row[f"{path}_stream_total"] = first, total
                        if path == "proxy" and chunk_id.startswith("chatcmpl-cache"):
                            row["proxy_cache_hit"] = True
                    if path == "direct":
                        budget.update(resp_headers)
                    time.sleep(args.pause)
        except (httpx.HTTPError, KeyError) as exc:
            errors.append({"prompt": prompt, "error": f"{exc.__class__.__name__}: {exc}"[:200]})
            print(f"  error: {errors[-1]['error']}")
            continue
        (excluded if row.get("proxy_cache_hit") else pairs).append(row)

    # Cache hits: the first prompts again through the proxy (no model call).
    cache_hits, cache_misses = [], 0
    for row in pairs[:10]:
        seconds, data, _ = call(client, proxy_url, proxy_headers, body(row["prompt"], False, f"groq/{MODEL}"))
        if str(data.get("id", "")).startswith("chatcmpl-cache"):
            cache_hits.append(seconds)
        else:
            cache_misses += 1
        time.sleep(0.2)

    # The proxy's checks alone, without a model call.
    scan = {}
    for label, text in SCAN_TEXTS.items():
        times = []
        for _ in range(20):
            started = time.perf_counter()
            client.post(f"{args.proxy}/v1/guard/scan", headers=proxy_headers, json={"input": text}).raise_for_status()
            times.append(time.perf_counter() - started)
        scan[label] = summarise(times)

    def col(name):
        return [r.get(name) for r in pairs]

    def diff(a, b):
        return [r[a] - r[b] for r in pairs if r.get(a) is not None and r.get(b) is not None]

    report = {
        "measured_at": time.strftime("%Y-%m-%d %H:%M"),
        "model": MODEL, "max_tokens": MAX_TOKENS, "reasoning_effort": "low", "pairs": len(pairs),
        "normal_call_total": {"direct": summarise(col("direct_total")), "proxy": summarise(col("proxy_total")),
                              "proxy_minus_direct": median_ci(diff("proxy_total", "direct_total"))},
        "stream_first_token": {"direct": summarise(col("direct_stream_first")),
                               "proxy": summarise(col("proxy_stream_first")),
                               "proxy_minus_direct": median_ci(diff("proxy_stream_first", "direct_stream_first"))},
        "stream_total": {"direct": summarise(col("direct_stream_total")), "proxy": summarise(col("proxy_stream_total")),
                         "proxy_minus_direct": median_ci(diff("proxy_stream_total", "direct_stream_total"))},
        "completion_tokens_median": {"direct": statistics.median([t for t in col("direct_tokens") if t] or [0]),
                                     "proxy": statistics.median([t for t in col("proxy_tokens") if t] or [0])},
        "proxy_cache_hit": {"latency": summarise(cache_hits), "misses": cache_misses},
        "security_scan_only": scan,
        "excluded_cache_hits": len(excluded),
        "errors": errors,
        "groq_rate_limit_after_run": budget.last,
        "raw_pairs": [{k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.items()} for r in pairs],
    }
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    shown = {k: v for k, v in report.items() if k != "raw_pairs"}
    print(json.dumps(shown, indent=2))


if __name__ == "__main__":
    main()
