"""Latency fixes: cache writes run after the response, and the cache query's embedding
is computed while the security scan runs (used only if masking left the text unchanged)."""
import asyncio
import time

import pytest

from app.core import config
from app.middleware import security_middleware as sm
from app.services import cache_service
from app.services import llm_orchestrator as orch

APP = config.API_KEY_APPS["test-api-key"]


# --- cache writes in the background -----------------------------------------------------

def _slow_writer(record):
    async def slow(**kwargs):
        await asyncio.sleep(0.3)
        record.append(kwargs["prompt"])
    return slow


def test_cache_write_does_not_delay_the_caller(monkeypatch):
    written = []
    monkeypatch.setattr(orch, "cache_response", _slow_writer(written))
    monkeypatch.setattr(orch, "CACHE_WRITE_IN_BACKGROUND", True)

    async def scenario():
        started = time.perf_counter()
        await orch._store_in_cache(prompt="q")
        returned_after = time.perf_counter() - started
        assert written == []  # not written yet
        await orch.drain_cache_writes()
        return returned_after

    assert asyncio.run(scenario()) < 0.1
    assert written == ["q"]


def test_cache_write_can_still_run_inline(monkeypatch):
    written = []
    monkeypatch.setattr(orch, "cache_response", _slow_writer(written))
    monkeypatch.setattr(orch, "CACHE_WRITE_IN_BACKGROUND", False)
    asyncio.run(orch._store_in_cache(prompt="q"))
    assert written == ["q"]


def test_failed_background_write_is_swallowed(monkeypatch):
    async def broken(**kwargs):
        raise RuntimeError("chroma down")

    monkeypatch.setattr(orch, "cache_response", broken)
    monkeypatch.setattr(orch, "CACHE_WRITE_IN_BACKGROUND", True)

    async def scenario():
        await orch._store_in_cache(prompt="q")
        await orch.drain_cache_writes()

    asyncio.run(scenario())  # no exception
    assert not orch._background_writes


# --- embedding prefetch -----------------------------------------------------------------

@pytest.fixture
def embeddings(monkeypatch):
    calls = []

    def fake(text):
        calls.append(text)
        return [float(len(text))]

    monkeypatch.setattr(cache_service, "generate_embedding", fake)
    token = cache_service._prefetch.set(None)
    yield calls
    cache_service._prefetch.reset(token)


def test_prefetched_embedding_is_reused_for_the_same_text(embeddings):
    cache_service.start_embedding_prefetch("what is a tide?")
    assert cache_service.embedding_for("what is a tide?") == [15.0]
    assert embeddings == ["what is a tide?"]  # computed once


def test_masked_text_is_embedded_again(embeddings):
    cache_service.start_embedding_prefetch("mail jane@example.com")
    assert cache_service.embedding_for("mail [EMAIL]") == [12.0]
    assert embeddings[-1] == "mail [EMAIL]"


def test_failed_prefetch_falls_back(monkeypatch, embeddings):
    from concurrent.futures import Future

    future = Future()
    future.set_exception(RuntimeError("model not loaded"))
    cache_service._prefetch.set(("q", future))
    assert cache_service.embedding_for("q") == [1.0]


@pytest.fixture
def started(monkeypatch):
    seen = []
    monkeypatch.setattr(cache_service, "start_embedding_prefetch", lambda text: seen.append(text))
    monkeypatch.setitem(config.APP_POLICIES, APP, {})
    return seen


def test_middleware_prefetches_the_last_user_message(started):
    sm._prefetch_cache_embedding({"messages": [{"role": "system", "content": "Be brief."},
                                               {"role": "user", "content": "first"},
                                               {"role": "assistant", "content": "ok"},
                                               {"role": "user", "content": "second"}]})
    sm._prefetch_cache_embedding({"prompt": "a generate prompt"})
    assert started == ["second", "a generate prompt"]


def test_no_prefetch_when_the_semantic_cache_is_not_used(monkeypatch, started):
    sm._prefetch_cache_embedding({"messages": [{"role": "user", "content": "hi"}],
                                  "tools": [{"type": "function", "function": {"name": "f"}}]})
    from app.core.context import app_context

    monkeypatch.setitem(config.APP_POLICIES, APP, {"cache": {"semantic": False}})
    token = app_context.set(APP)
    try:
        sm._prefetch_cache_embedding({"messages": [{"role": "user", "content": "hi"}]})
    finally:
        app_context.reset(token)
    assert started == []
