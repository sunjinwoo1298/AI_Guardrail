import asyncio
import contextvars
import hashlib
import json
import os
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Optional

try:
    import chromadb
except ImportError:  # pragma: no cover - optional in test environments
    chromadb = None

try:
    import redis
except ImportError:  # pragma: no cover - optional in test environments
    redis = None

try:
    from app.core.onnx_models import OnnxSentenceEmbedder
except ImportError:  # pragma: no cover - optional in test environments
    OnnxSentenceEmbedder = None

from app.core.config import (
    CACHE_SIMILARITY_THRESHOLD,
    CACHE_TTL_SECONDS,
    CHROMA_COLLECTION_NAME,
    CHROMA_PERSIST_DIR,
    EMBEDDING_MODEL_NAME,
    CHROMA_TIMEOUT_SECONDS,
    REDIS_URL,
    REDIS_TIMEOUT_SECONDS,
)
from app.core.logger import logger
from app.core.redis_client import get_redis
from app.observability.metrics import record_cache_lookup, record_cache_write
from app.observability.tracing import trace
from app.security.sanitizer import public_security_metadata

_redis_client = None
_chroma_client = None
_collection = None
_embedding_model = None
_lock = threading.Lock()


def normalize_prompt(prompt: str) -> str:
    return " ".join(prompt.strip().split()).lower()


def normalize_model(model: str) -> str:
    return (model or "").strip().lower()


def build_exact_cache_key(prompt: str, model: str) -> str:
    """Key on model + normalized prompt so one model's answer is never served for another."""
    material = f"{normalize_model(model)}\x00{normalize_prompt(prompt)}"
    return f"semantic_cache:exact:{hashlib.sha256(material.encode('utf-8')).hexdigest()}"


def _chroma_metadata(payload: dict) -> dict:
    """Chroma metadata must be flat str/int/float/bool: drop None, JSON-encode nested values."""
    meta = {}
    for key, value in payload.items():
        if value is None:
            continue
        meta[key] = value if isinstance(value, (str, int, float, bool)) else json.dumps(value, default=str)
    return meta


def get_redis_client():
    # Shared, time-bounded client (app/core/redis_client.py).
    return get_redis()


def get_chroma_collection():
    global _chroma_client, _collection
    if _collection is not None:
        return _collection

    if chromadb is None:
        logger.warning("ChromaDB library is unavailable")
        return None

    with _lock:
        if _collection is not None:
            return _collection

        if CHROMA_PERSIST_DIR:
            # Survives restarts (mount a volume here in Docker).
            _chroma_client = chromadb.PersistentClient(path=CHROMA_PERSIST_DIR)
        else:
            _chroma_client = chromadb.Client()
        _collection = _chroma_client.get_or_create_collection(
            name=CHROMA_COLLECTION_NAME,
            metadata={"hnsw:space": "cosine"},
        )
        logger.info("Chroma semantic cache initialized")

    return _collection


def get_embedding_model():
    global _embedding_model
    if _embedding_model is not None:
        return _embedding_model

    if OnnxSentenceEmbedder is None:
        logger.warning("ONNX embedding runtime is unavailable")
        return None

    with _lock:
        if _embedding_model is not None:
            return _embedding_model

        _embedding_model = OnnxSentenceEmbedder(EMBEDDING_MODEL_NAME)
        logger.info(f"Embedding model loaded: {EMBEDDING_MODEL_NAME}")

    return _embedding_model


def generate_embedding(text: str):
    model = get_embedding_model()
    if model is None:
        raise RuntimeError("Embedding model is unavailable")
    embedding = model.encode(text)
    return embedding.tolist()


# Embedding prefetch. The security middleware starts embedding the prompt while the
# security scan runs (they used to run one after the other: ~18 ms of every semantic
# lookup). The lookup uses the result only when the text it searches for is exactly the
# prefetched text, i.e. PII masking changed nothing; otherwise it embeds the masked text
# itself. Only the embedding is computed early: nothing is looked up or returned before
# the scan has passed the request, and an embedding of unmasked text is never stored.
_prefetch: contextvars.ContextVar = contextvars.ContextVar("embedding_prefetch", default=None)
_PREFETCH_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="embedding-prefetch")
EMBEDDING_PREFETCH = os.getenv("EMBEDDING_PREFETCH", "true").lower() == "true"


def start_embedding_prefetch(text: str) -> Optional[Future]:
    """Begin embedding ``text`` in the background for this request's cache lookup."""
    if not EMBEDDING_PREFETCH or not text or not text.strip():
        return None
    try:
        future = _PREFETCH_EXECUTOR.submit(generate_embedding, text)
    except RuntimeError:  # executor shut down
        return None
    _prefetch.set((text, future))
    return future


def embedding_for(text: str):
    """The prefetched embedding when it was computed for exactly ``text``, else a new one."""
    item = _prefetch.get()
    if item is not None and item[0] == text:
        try:
            return item[1].result(timeout=CHROMA_TIMEOUT_SECONDS)
        except Exception as exc:
            logger.warning(f"Embedding prefetch failed, embedding again: {exc!r}")
    return generate_embedding(text)


async def get_exact_cache(prompt: str, model: str):
    async def _lookup():
        def _sync_lookup():
            tracer = trace.get_tracer("ai_guardrail_proxy") if trace else None
            span_ctx = tracer.start_as_current_span("cache.redis_lookup") if tracer else None
            if span_ctx:
                span_ctx.__enter__()
            try:
                redis_client = get_redis_client()
                if redis_client is None:
                    record_cache_lookup("redis", "unavailable")
                    return None

                cached_value = redis_client.get(build_exact_cache_key(prompt, model))
                if cached_value is None:
                    record_cache_lookup("redis", "miss")
                    return None

                record_cache_lookup("redis", "hit")
                try:
                    return json.loads(cached_value)
                except json.JSONDecodeError:
                    logger.warning("Invalid JSON in Redis exact cache entry")
                    record_cache_lookup("redis", "error")
                    return None
            finally:
                if span_ctx:
                    span_ctx.__exit__(None, None, None)

        return await asyncio.to_thread(_sync_lookup)
    # The cache is optional: a slow or unavailable Redis is a miss, never a failed
    # request. (Uncaught, the first lookup after startup timed out and returned a 500.)
    try:
        return await asyncio.wait_for(_lookup(), timeout=REDIS_TIMEOUT_SECONDS)
    except Exception as exc:
        logger.warning(f"Exact cache lookup failed: {exc!r}")
        record_cache_lookup("redis", "error")
        return None


async def search_semantic_cache(prompt: str, model: str):
    async def _search():
        def _sync_search():
            tracer = trace.get_tracer("ai_guardrail_proxy") if trace else None
            span_ctx = tracer.start_as_current_span("cache.semantic_lookup") if tracer else None
            if span_ctx:
                span_ctx.__enter__()
            try:
                collection = get_chroma_collection()
                query_embedding = embedding_for(prompt)

                # Honour CACHE_TTL_SECONDS like the Redis cache does. Semantic entries
                # never expired before; with a persistent store that would serve stale
                # answers forever.
                results = collection.query(
                    query_embeddings=[query_embedding],
                    n_results=1,
                    where={"$and": [
                        {"cache_model": normalize_model(model)},
                        {"cached_at": {"$gte": time.time() - CACHE_TTL_SECONDS}},
                    ]},
                    include=["documents", "metadatas", "distances"],
                )

                if not results.get("ids") or not results["ids"][0]:
                    record_cache_lookup("semantic", "miss")
                    return None

                distance = float(results["distances"][0][0])
                if distance > CACHE_SIMILARITY_THRESHOLD:
                    record_cache_lookup("semantic", "miss")
                    return None

                record_cache_lookup("semantic", "hit")

                metadata = results.get("metadatas", [[{}]])[0][0] or {}
                documents = results.get("documents", [[""]])[0][0]

                return {
                    "response": documents,
                    "distance": distance,
                    "source_prompt": metadata.get("prompt"),
                    "cached_entry": metadata,
                }
            finally:
                if span_ctx:
                    span_ctx.__exit__(None, None, None)

        return await asyncio.to_thread(_sync_search)
    try:
        return await asyncio.wait_for(_search(), timeout=CHROMA_TIMEOUT_SECONDS)
    except Exception as exc:
        logger.warning(f"Semantic cache lookup failed: {exc}")
        record_cache_lookup("semantic", "error")
        return None


async def cache_response(
    *,
    prompt: str,
    response: str,
    request_id: str,
    model_name: str,
    cache_model: str,
    prompt_tokens: int,
    completion_tokens: int,
    total_tokens: int,
    estimated_cost: float,
    cache_type: str,
    source_prompt: Optional[str] = None,
    similarity_distance: Optional[float] = None,
    security_metadata: Optional[dict] = None,
):
    payload = {
        "prompt": prompt,
        "response": response,
        "request_id": request_id,
        "model": model_name,
        "cache_model": normalize_model(cache_model),
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
        "estimated_cost": estimated_cost,
        "cache_type": cache_type,
        "source_prompt": source_prompt,
        "similarity_distance": similarity_distance,
        "cached_at": time.time(),
        "security_metadata": public_security_metadata(security_metadata),
    }

    redis_client = get_redis_client()
    if redis_client is not None:
        try:
            def _redis_write():
                tracer = trace.get_tracer("ai_guardrail_proxy") if trace else None
                span_ctx = tracer.start_as_current_span("cache.redis_write") if tracer else None
                if span_ctx:
                    span_ctx.__enter__()
                try:
                    redis_client.setex(
                        build_exact_cache_key(prompt, cache_model),
                        CACHE_TTL_SECONDS,
                        json.dumps(payload),
                    )
                finally:  # a failed write must still close (and detach) its span
                    if span_ctx:
                        span_ctx.__exit__(None, None, None)

            await asyncio.wait_for(asyncio.to_thread(_redis_write), timeout=REDIS_TIMEOUT_SECONDS)
            record_cache_write("redis", "success")
        except Exception as exc:
            logger.warning(f"Failed to write Redis cache: {exc}")
            record_cache_write("redis", "failed")

    try:
        def _semantic_write():
            tracer = trace.get_tracer("ai_guardrail_proxy") if trace else None
            span_ctx = tracer.start_as_current_span("cache.semantic_write") if tracer else None
            if span_ctx:
                span_ctx.__enter__()
            try:
                collection = get_chroma_collection()
                collection.add(
                    documents=[response],
                    embeddings=[embedding_for(prompt)],
                    metadatas=[_chroma_metadata(payload)],
                    ids=[str(uuid.uuid4())],
                )
            finally:
                if span_ctx:
                    span_ctx.__exit__(None, None, None)

        await asyncio.wait_for(asyncio.to_thread(_semantic_write), timeout=CHROMA_TIMEOUT_SECONDS)
        record_cache_write("semantic", "success")
    except Exception as exc:
        logger.warning(f"Failed to write semantic cache: {exc}")
        record_cache_write("semantic", "failed")
