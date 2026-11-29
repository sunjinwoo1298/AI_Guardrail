# Latency: calling the model directly versus through the proxy

Measured on 29 November 2026 on one Windows laptop: the proxy running in Docker Desktop (the full Compose stack) and
the client on the same machine, so both paths share the same internet route to Groq.

- **Model and request:** `openai/gpt-oss-20b` on Groq's free tier, `reasoning_effort: low`, `max_tokens: 200`,
  `temperature: 0`. Answers were two short sentences (median 58 tokens).
- **Pairs:** 27 prompts, each sent once directly and once through the proxy, alternating which went first. Every
  prompt was new, so the proxy's caches missed and it called Groq. Three prompts that the cache answered anyway were
  excluded.
- **Script:** [`load_test/latency_compare.py`](../../load_test/latency_compare.py). Step timings come from Jaeger
  traces of the same run ([`load_test/trace_breakdown.py`](../../load_test/trace_breakdown.py)).
- **Raw data:** [`latency_report.json`](latency_report.json) and [`trace_breakdown.json`](trace_breakdown.json).

## The answer

| What the user waits for | Direct to Groq (median) | Through the proxy (median) | Added by the proxy, median of the 27 pairs [95% interval] |
|---|---|---|---|
| Whole answer, normal call | 603 ms | 727 ms | **+164 ms** [57–235] |
| First token of a stream | 419 ms | 573 ms | **+162 ms** [128–257] |
| Whole answer, streamed | 442 ms | 641 ms | **+165 ms** [125–235] |
| Same question again (proxy cache hit) | 603 ms | **76 ms** | **−527 ms**: no model call |

**The proxy adds about 0.16 seconds to each request that reaches the model.** How much that matters depends on how
fast the model is:

| Model speed | Typical answer time | +0.16 s is |
|---|---|---|
| Groq (this test, one of the fastest providers) | 0.4–0.6 s | **27–38% slower**: noticeable |
| A typical hosted chat model, short answer | 1–3 s | 5–15% |
| Long answers or reasoning models | 5–30 s | under 3% |

**Verdict: balanced for most applications, but not free.** For a chat assistant on a typical model, 0.16 s is less
than the normal variation between two identical calls. A repeated or reworded question is about 8 times faster than
calling the model, because it's answered from cache. On a very fast provider like Groq the overhead is a large share
of the total. It is too high for long documents (see below).

## Where the 0.16 seconds go

Median per request that called the model, from Jaeger:

| Step | Median | 90th percentile | What it is |
|---|---|---|---|
| Security scan | **77 ms** | 93 ms | PII detection (Presidio) plus the injection classifier (DeBERTa on ONNX, CPU) |
| Write to the semantic cache | **49 ms** | 54 ms | Embedding the prompt and storing it in ChromaDB; **finishes before the answer is returned** |
| Cache lookup | 19 ms | 21 ms | Embedding the prompt (18 ms) and searching ChromaDB; Redis exact lookup 0.3 ms |
| Output redaction | 0.2 ms | 0.4 ms | Masking PII and secrets in the answer |
| Redis cache write | 0.5 ms | 0.9 ms | |
| Everything except the model call | **201 ms** | 277 ms | Includes HTTP handling, middleware and Docker networking |

The security scan is what the proxy is for. The other two large items are cache work that the user doesn't need to
wait for. Both have since been moved off the user's path (see the next section).

## After the two quick fixes

Two changes went in after the measurement above:
1. **Cache writes after responding.** The answer is stored in Redis and ChromaDB by a background task once it has
   been returned (`CACHE_WRITE_IN_BACKGROUND`, on by default).
2. **Embedding computed alongside the security scan.** The middleware starts embedding the cache query while the scan
   runs (`EMBEDDING_PREFETCH`, on by default). The cache lookup uses that embedding only when PII masking left the
   text unchanged; otherwise it embeds the masked text. Nothing is looked up or returned before the scan passes the
   request, and an embedding of unmasked text is never stored.

Both fixes can be switched off with these settings, so they were compared in **one session**: first with the fixes
on, then with the proxy restarted and both off. Each run used 30 new prompts, so the network and Groq were in the same
state for both.

| Added by the proxy, median of the pairs [95% interval] | Fixes off (30 pairs) | Fixes on (29 pairs) | Change |
|---|---|---|---|
| Whole answer, normal call | +240 ms [162–283] | **+143 ms** [73–173] | −97 ms |
| First token of a stream | +185 ms [168–213] | **+72 ms** [0–153] | −112 ms |
| Whole answer, streamed | +201 ms [183–242] | **+30 ms** [−45–108] | −171 ms |
| Proxy time outside the model call (Jaeger) | 245 ms | **137 ms** | −108 ms |
| Cache hit (repeat question) | 101 ms | 102 ms | unchanged |

Where the time went in the traces:

| Step | Fixes off | Fixes on |
|---|---|---|
| Security scan | 91 ms | 71 ms |
| Cache lookup | 21 ms | **4 ms**: the embedding is ready when the lookup starts |
| Semantic cache write | 69 ms, before the answer is returned | 32 ms, **after** the answer is returned |

**What this shows.**
- **Writing the cache after responding** helps streams most. Before, the end of the stream waited for the write; now
  the whole streamed answer arrives only about 30 ms later than calling Groq directly.
- **Prefetching the embedding** takes about 17 ms off every cache lookup.
- **The first-token gain (−112 ms) is larger than these two steps explain.** The security scan was also faster in
  the "on" run (71 ms vs 91 ms), which looks like ordinary run-to-run variation. The "on" interval is wide (0–153 ms),
  so the honest summary is **about 0.1 s less overhead**.
- **Results vary between sessions.** Earlier, the same "off" code added 164 ms; this time it added 240 ms. Compare
  runs from the same session, as in this table.

Raw data: [`before_fixes.json`](before_fixes.json), [`after_fixes.json`](after_fixes.json) and their `*_trace.json`
breakdowns.

## Long prompts

The injection classifier dominates long texts: one 1,500-character window (~265 tokens) takes about **0.8 s** on one
CPU thread, against 45 ms for PII detection and 1 ms for the regex checks. Long text is read in overlapping windows,
and they used to be classified one after another, the first one long and the last one short.

Two changes:
- **Equal windows:** the same number of windows, now of equal size. A 2,000-character text is two windows of about
  1,100 characters, instead of 1,500 + 700.
- **Classified in parallel:** a pool shared by all requests (`INJECTION_WINDOW_THREADS`: 4, or the number of CPUs if fewer) classifies a
  text's windows at the same time. The pool is bounded, so long documents from many requests can't take more than 4
  extra threads between them. Short prompts (one window) don't use it.

| Input | Security scan before | After | Through `/v1/guard/scan` before | After |
|---|---|---|---|---|
| Short question | 45 ms | 51 ms | 44 ms | 57 ms |
| 2,000 characters (2 windows) | 1,185 ms | **688 ms** | 930 ms | **701 ms** |
| 6,000 characters (5 windows) | 3,725 ms | **2,023 ms** | not measured | **2,048 ms** |

"Security scan" is `calculate_risk_score` timed inside the container (median of 10). The short-question figures are
within run-to-run noise. Long documents are still slow, because each window costs about 0.6–0.7 s of single-thread
CPU. The next steps would be an int8-quantised classifier (needs the `onnx` package and a fresh run of the detection
benchmarks), or shorter windows for more parallelism (also needs re-benchmarking, since the classifier then sees
less context).

## How to reduce it further

Done: writing the cache after responding, computing the embedding alongside the scan
([quick fixes](#after-the-two-quick-fixes)), and parallel, equal windows for long text ([long prompts](#long-prompts)).
Still open:

1. **A faster classifier:** an int8-quantised ONNX model, or a GPU, could roughly halve the 77 ms scan. Check the
   detection rates again with [the benchmarks](../../benchmarks/README.md) before switching.


## Limits of this measurement

- **Scale:** one machine, one provider and 27 pairs. The 95% intervals above show the uncertainty.
- **Docker Desktop on Windows** adds some networking time that a Linux server wouldn't. The 201 ms of non-model time
  in the traces is higher than the 164 ms client-side difference, partly because the two clocks measure slightly
  different things.
- **Load:** the proxy was otherwise idle. Under load, scans queue behind each other (see the README's load test), so
  added latency grows.
- **Answer length:** short answers make the fixed overhead look large. With long answers the relative cost is smaller.

## Run it yourself

With the Docker stack running and `GROQ_API_KEY` in `.env` (about 120 Groq calls; the script reads Groq's rate-limit
headers and waits when needed):

```bash
conda run -n minor python load_test\latency_compare.py --prompts 30 --output docs\latency\latency_report.json
conda run -n minor python load_test\trace_breakdown.py --since-minutes 20 --output docs\latency\trace_breakdown.json
```

`--proxy-key` sets the proxy API key (default `test-api-key`). The proxy scopes cached answers by request parameters, so
a repeat run within the cache's hour needs a new `--max-tokens` value (210 and 220 were used above) to miss the cache.
To compare with the fixes off, restart the app with `CACHE_WRITE_IN_BACKGROUND=false` and `EMBEDDING_PREFETCH=false`.
