"""Long documents: windows classified in parallel with the same verdict as before.
Tracing: streams read across two asyncio contexts (as the route and Starlette do) no
longer make OpenTelemetry log "Failed to detach context"."""
import asyncio
import logging
import threading
import time

import pytest

from app.security import prompt_guard
from app.services import llm_orchestrator as orch


def _doc(words: int) -> str:
    return " ".join(f"word{i}" for i in range(words))


def test_long_text_windows_run_in_parallel(monkeypatch):
    if prompt_guard._window_pool._max_workers < 2:
        pytest.skip("window pool has one thread on this machine")
    threads, lock = set(), threading.Lock()

    def slow_classifier(text):
        with lock:
            threads.add(threading.get_ident())
        time.sleep(0.2)
        return [{"label": "INJECTION", "score": 0.01}]

    monkeypatch.setattr(prompt_guard, "_get_classifier", lambda: slow_classifier)
    text = _doc(1000)  # ~6,900 characters: 5 windows
    windows = prompt_guard._scan_windows(text)
    started = time.perf_counter()
    result = prompt_guard.score_prompt_injection(text)
    elapsed = time.perf_counter() - started
    assert len(windows) >= 4
    assert result["is_injection"] is False
    assert len(threads) > 1
    assert elapsed < 0.2 * len(windows) * 0.75  # clearly faster than one after another


def test_parallel_windows_keep_the_riskiest_window(monkeypatch):
    def classifier(text):
        return [{"label": "INJECTION", "score": 0.97 if "PLANTED_ATTACK" in text else 0.02}]

    monkeypatch.setattr(prompt_guard, "_get_classifier", lambda: classifier)
    text = _doc(700) + " PLANTED_ATTACK " + _doc(300)
    result = prompt_guard.score_prompt_injection(text, threshold=0.5)
    assert result["is_injection"] is True and result["confidence"] == pytest.approx(0.97)


def test_single_thread_setting_classifies_in_order(monkeypatch):
    seen = []

    def classifier(text):
        seen.append(threading.get_ident())
        return [{"label": "INJECTION", "score": 0.01}]

    monkeypatch.setattr(prompt_guard, "_get_classifier", lambda: classifier)
    monkeypatch.setattr(prompt_guard, "INJECTION_WINDOW_THREADS", 1)
    prompt_guard.score_prompt_injection(_doc(1000))
    assert len(set(seen)) == 1 and seen[0] == threading.get_ident()


# --- tracing across contexts ---------------------------------------------------------------

@pytest.fixture
def tracer(monkeypatch):
    sdk = pytest.importorskip("opentelemetry.sdk.trace")
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    exporter = InMemorySpanExporter()
    provider = sdk.TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(orch, "_current_tracer", lambda: provider.get_tracer("test"))
    return exporter


def _read_in_two_contexts(agen):
    """First event in one task, the rest in another: like routes._peek + StreamingResponse."""
    async def scenario():
        first = await asyncio.create_task(agen.__anext__())

        async def rest():
            return [event async for event in agen]

        return [first] + await asyncio.create_task(rest())

    return asyncio.run(scenario())


@pytest.mark.parametrize("cache_type", ["exact", "semantic"])
def test_cached_stream_read_across_contexts_does_not_fail_to_detach(monkeypatch, caplog, tracer, cache_type):
    async def cached(query, model, semantic=True):
        entry = {"response": "Tides come from the moon's pull.", "prompt_tokens": 5, "completion_tokens": 7,
                 "total_tokens": 12, "estimated_cost": 0.0}
        if cache_type == "semantic":
            entry = {"response": entry["response"], "distance": 0.05, "source_prompt": "tides?",
                     "cached_entry": entry}
        return cache_type, entry

    async def no_write(**kwargs):
        return None

    monkeypatch.setattr(orch, "_lookup_cache", cached)
    monkeypatch.setattr(orch, "cache_response", no_write)
    with caplog.at_level(logging.ERROR, logger="opentelemetry.context"):
        events = _read_in_two_contexts(orch.stream_response("How do tides work?", model="groq/openai/gpt-oss-20b"))
    assert events[-1][0] == "metadata" and events[-1][1]["cache_hit"] is True
    assert not [r for r in caplog.records if "detach" in r.getMessage().lower()]
    assert "response.redaction" in {s.name for s in tracer.get_finished_spans()}


def test_degraded_stream_closes_the_model_span_before_yielding(monkeypatch, caplog, tracer):
    async def miss(query, model, semantic=True):
        return None, None

    async def down(*args, **kwargs):
        raise RuntimeError("provider down")

    monkeypatch.setattr(orch, "_lookup_cache", miss)
    monkeypatch.setattr(orch, "_open_stream", down)
    with caplog.at_level(logging.ERROR, logger="opentelemetry.context"):
        events = _read_in_two_contexts(orch.stream_response("hello", model="groq/openai/gpt-oss-20b"))
    assert events[0][0] == "metadata" and events[0][1]["status"] == "degraded"
    assert not [r for r in caplog.records if "detach" in r.getMessage().lower()]
    assert "model.call" in {s.name for s in tracer.get_finished_spans()}
