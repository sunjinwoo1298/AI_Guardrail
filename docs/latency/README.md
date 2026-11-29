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
wait for.

## Long prompts are slow

The same checks run alone (`/v1/guard/scan`, no model call), 20 times each:

| Input | Median | 90th percentile |
|---|---|---|
| Short question | 44 ms | 48 ms |
| Short message with an email and a phone number | 66 ms | 78 ms |
| **2,000-character document** | **930 ms** | 976 ms |

The classifier reads long text in overlapping windows, one after another, and Presidio's cost grows with length. An
application that sends retrieved documents (RAG) or long tool results would add close to a second per request. This
is the proxy's largest latency problem.

## How to reduce it

Ordered by gain for the effort. None of these are implemented yet.

1. **Write to the cache after responding** (saves about 49 ms per model call). Store the answer in ChromaDB in a
   background task once the response has been sent.
2. **Run the cache lookup alongside the security scan** (saves about 19 ms). Today they run one after the other. A
   cache hit still has to pass the scan before it is returned.
3. **Batch the classifier windows for long text** (most of the 930 ms). Classify all windows of a document in one
   ONNX call instead of one call per window, and skip Presidio's NLP step for parts that are clearly not personal
   data.
4. **A faster classifier:** an int8-quantised ONNX model, or a GPU, could roughly halve the 77 ms scan. Check the
   detection rates again with [the benchmarks](../../benchmarks/README.md) before switching.

Items 1 and 2 together would bring the added time to roughly 0.1 s.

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

`--proxy-key` sets the proxy API key (default `test-api-key`).
