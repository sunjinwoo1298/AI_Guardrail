from dotenv import load_dotenv
import os

load_dotenv()

GROQ_API_KEY = os.getenv("GROQ_API_KEY")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")
OPEN_ROUTER_API_KEY = os.getenv("OPEN_ROUTER_API_KEY") or os.getenv("OPENROUTER_API_KEY")
# Only allow OpenRouter's free models (":free"), so proxy traffic never spends credits.
OPENROUTER_FREE_ONLY = os.getenv("OPENROUTER_FREE_ONLY", "true").lower() == "true"
DEFAULT_PROVIDER = os.getenv("DEFAULT_PROVIDER", "groq").lower()
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
CHROMA_COLLECTION_NAME = os.getenv("CHROMA_COLLECTION_NAME", "semantic_cache")
# Max cosine distance for a semantic cache hit. Measured: real paraphrases 0.01-0.10,
# different questions with the same template as low as 0.11, so 0.15 served wrong answers.
CACHE_SIMILARITY_THRESHOLD = float(os.getenv("CACHE_SIMILARITY_THRESHOLD", "0.10"))
CACHE_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "3600"))
EMBEDDING_MODEL_NAME = os.getenv("EMBEDDING_MODEL_NAME", "BAAI/bge-small-en-v1.5")
ENABLE_PII_MASKING = os.getenv("ENABLE_PII_MASKING", "true").lower() == "true"
BLOCK_PROMPT_INJECTION = os.getenv("BLOCK_PROMPT_INJECTION", "true").lower() == "true"
BLOCK_HIGH_RISK_PROMPTS = os.getenv("BLOCK_HIGH_RISK_PROMPTS", "true").lower() == "true"
MAX_RISK_SCORE = float(os.getenv("MAX_RISK_SCORE", "0.8"))
ALLOW_EMAILS = os.getenv("ALLOW_EMAILS", "false").lower() == "true"
ALLOW_PHONE_NUMBERS = os.getenv("ALLOW_PHONE_NUMBERS", "false").lower() == "true"
def _parse_api_keys(raw: str) -> dict:
    """API_KEYS entries are either "key" or "appname:key" (appname = letters, digits,
    "_" or "-"). The app name labels metrics and logs so you can see which application
    is spending tokens or being blocked; unnamed keys get "key-<hash prefix>" so the
    secret itself never appears in metrics or logs."""
    import hashlib
    import re

    apps = {}
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        match = re.fullmatch(r"([A-Za-z0-9_-]{1,40}):(.+)", entry)
        if match:
            apps[match.group(2).strip()] = match.group(1)
        else:
            apps[entry] = "key-" + hashlib.sha256(entry.encode("utf-8")).hexdigest()[:8]
    return apps


API_KEY_APPS = _parse_api_keys(os.getenv("API_KEYS", ""))
API_KEYS = list(API_KEY_APPS)


def _parse_app_policies(raw: str) -> dict:
    """APP_POLICIES is JSON keyed by app name (the name in API_KEYS "appname:key"):
        {"support-bot": {"rpm": 30, "tpm": 4000,
                         "allowed_models": ["groq/*", "openrouter/*:free"],
                         "max_risk_score": 0.9}}
    Every field is optional; apps without a policy use the global settings."""
    import json

    if not raw.strip():
        return {}
    try:
        policies = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"APP_POLICIES is not valid JSON: {exc}") from exc
    if not isinstance(policies, dict) or not all(isinstance(v, dict) for v in policies.values()):
        raise ValueError('APP_POLICIES must be a JSON object like {"app-name": {"rpm": 30}}')
    return policies


APP_POLICIES = _parse_app_policies(os.getenv("APP_POLICIES", ""))


def get_app_policy(app_name: str) -> dict:
    """Policy fields for ``app_name`` as a plain dict.

    For a control-plane tenant (resolved by the auth middleware for this request) this is
    its active, validated policy document; otherwise the env APP_POLICIES entry.
    """
    from app.core.context import tenant_context

    tenant = tenant_context.get()
    if tenant is not None and getattr(tenant, "app_name", None) == app_name:
        return tenant.policy_dict
    return APP_POLICIES.get(app_name, {})


def get_canaries(app_name: str) -> list:
    """Canary tokens to redact from this app's responses: the global one plus the app's
    own (APP_POLICIES {"app": {"canary": "..."}}), so each tenant can plant a private
    token in its system prompt instead of sharing one published default."""
    canaries = [SYSTEM_PROMPT_CANARY] if SYSTEM_PROMPT_CANARY else []
    own = get_app_policy(app_name).get("canary")
    if isinstance(own, str) and own and own not in canaries:
        canaries.append(own)
    return canaries
REQUIRE_API_KEY = os.getenv("REQUIRE_API_KEY", "true").lower() == "true"
MAX_PROMPT_CHARS = int(os.getenv("MAX_PROMPT_CHARS", "4000"))
MAX_RESPONSE_CHARS = int(os.getenv("MAX_RESPONSE_CHARS", "12000"))
REQUEST_TIMEOUT_SECONDS = float(os.getenv("REQUEST_TIMEOUT_SECONDS", "20"))
REDIS_TIMEOUT_SECONDS = float(os.getenv("REDIS_TIMEOUT_SECONDS", "0.5"))
CHROMA_TIMEOUT_SECONDS = float(os.getenv("CHROMA_TIMEOUT_SECONDS", "1.5"))
GROQ_TIMEOUT_SECONDS = float(os.getenv("GROQ_TIMEOUT_SECONDS", "15"))
GROQ_RETRY_ATTEMPTS = int(os.getenv("GROQ_RETRY_ATTEMPTS", "2"))
GROQ_RETRY_BASE_DELAY_SECONDS = float(os.getenv("GROQ_RETRY_BASE_DELAY_SECONDS", "0.25"))
GROQ_CIRCUIT_BREAKER_FAILURE_THRESHOLD = int(os.getenv("GROQ_CIRCUIT_BREAKER_FAILURE_THRESHOLD", "3"))
GROQ_CIRCUIT_BREAKER_RESET_SECONDS = float(os.getenv("GROQ_CIRCUIT_BREAKER_RESET_SECONDS", "30"))
SECONDARY_MODEL_NAME = os.getenv("SECONDARY_MODEL_NAME", "openai/gpt-oss-20b")
PROMPT_INJECTION_MODEL_NAME = os.getenv(
    "PROMPT_INJECTION_MODEL_NAME",
    "protectai/deberta-v3-base-prompt-injection-v2",
)
# Second-opinion injection model (Llama Prompt Guard 2 on Groq), consulted only when
# the local classifier is the sole signal; cuts false positives on harmless prompts.
# OFF by default: on load_test/security_eval.py the verifier cleared most classifier false
# positives but also overruled real attacks (held-out detection 93% -> 47%), because it
# scores system-prompt extraction and authority claims as safe. Enable per app with
# APP_POLICIES {"app": {"injection_verifier": true}} where false blocks matter more.
INJECTION_VERIFIER_ENABLED = os.getenv("INJECTION_VERIFIER_ENABLED", "false").lower() == "true"
# Injection classifier score at which a prompt is blocked, by where the text came from.
# "user": the end user's own messages. A user typing an attack mostly attacks their own
# session, and harmless requests full of words like "ignore" or "unfiltered" are common,
# so this is lenient. "untrusted": tool and function results, documents, MCP output:
# text an attacker can plant, so the classifier's own 0.5 cut-off applies. Regex
# tripwires block at any score. Chosen on tuning data in benchmarks/sweep.py.
INJECTION_THRESHOLD_USER = float(os.getenv("INJECTION_THRESHOLD_USER", "0.97"))
INJECTION_THRESHOLD_UNTRUSTED = float(os.getenv("INJECTION_THRESHOLD_UNTRUSTED", "0.5"))
INJECTION_VERIFIER_MODEL = os.getenv("INJECTION_VERIFIER_MODEL", "meta-llama/llama-prompt-guard-2-86m")
INJECTION_VERIFIER_THRESHOLD = float(os.getenv("INJECTION_VERIFIER_THRESHOLD", "0.5"))
INJECTION_VERIFIER_TIMEOUT_SECONDS = float(os.getenv("INJECTION_VERIFIER_TIMEOUT_SECONDS", "3"))
SYSTEM_PROMPT_CANARY = os.getenv("SYSTEM_PROMPT_CANARY", "AI_GUARDRAIL_SYSTEM_CANARY_7f3b9a")
MAX_BEHAVIOR_RISK_SCORE = float(os.getenv("MAX_BEHAVIOR_RISK_SCORE", "0.35"))
BEHAVIOR_RISK_WINDOW_SECONDS = int(os.getenv("BEHAVIOR_RISK_WINDOW_SECONDS", "300"))
BEHAVIOR_RISK_RATE_THRESHOLD = int(os.getenv("BEHAVIOR_RISK_RATE_THRESHOLD", "4"))
RPM_LIMIT_PER_MINUTE = int(os.getenv("RPM_LIMIT_PER_MINUTE", "120"))
TPM_LIMIT_PER_MINUTE = int(os.getenv("TPM_LIMIT_PER_MINUTE", "12000"))
# Models advertised by GET /v1/models (comma-separated, "<provider>/<model>").
AVAILABLE_MODELS = [
    m.strip()
    for m in os.getenv(
        "AVAILABLE_MODELS",
        "groq/openai/gpt-oss-120b,groq/openai/gpt-oss-20b,groq/qwen/qwen3.8-27b,"
        "openrouter/openrouter/free,openrouter/nvidia/nemotron-3.5-super-vl:free,openrouter/google/gemma-4-31b-it:free,"
        "openai/gpt-4o-mini,gemini/gemini-2.5-flash,anthropic/claude-opus-5-5",
    ).split(",")
    if m.strip()
]
# Output hardening options.
# HTML-escape responses (for clients that render them as raw HTML). Off by default:
# JSON clients and the bundled console render text safely, and escaping corrupts code.
ESCAPE_HTML_RESPONSES = os.getenv("ESCAPE_HTML_RESPONSES", "false").lower() == "true"
# Return the model's chain-of-thought ("reasoning" fields). Off by default: it can
# echo system-prompt content and is not PII-redacted by providers.
EXPOSE_REASONING = os.getenv("EXPOSE_REASONING", "false").lower() == "true"
# Characters of streamed output held back so PII/canary redaction can see a whole
# sentence before it is sent.
STREAM_REDACTION_HOLDBACK_CHARS = int(os.getenv("STREAM_REDACTION_HOLDBACK_CHARS", "64"))
# Seconds clients should wait after a degraded (503) response.
DEGRADED_RETRY_AFTER_SECONDS = int(os.getenv("DEGRADED_RETRY_AFTER_SECONDS", "30"))
# Directory for a persistent semantic cache; empty keeps it in memory.
CHROMA_PERSIST_DIR = os.getenv("CHROMA_PERSIST_DIR", "")
# With masking on, the most PII alone may add to the risk score. Kept below
# MAX_RISK_SCORE minus the max behaviour risk (0.35) so masked PII is never blocked alone.
MASKED_PII_RISK_CAP = float(os.getenv("MASKED_PII_RISK_CAP", "0.4"))
# Presidio entity types treated as PII. Context-dependent types (PERSON, LOCATION,
# DATE_TIME, NRP, URL) are off by default: the small spaCy model flags ordinary words
# ("France", "tomorrow") and masking them breaks normal prompts. Add them here to enable.
PII_ENTITIES = frozenset(
    e.strip().upper()
    for e in os.getenv(
        "PII_ENTITIES",
        "EMAIL_ADDRESS,PHONE_NUMBER,CREDIT_CARD,US_SSN,IP_ADDRESS,IBAN_CODE,US_BANK_NUMBER,"
        "US_PASSPORT,US_DRIVER_LICENSE,US_ITIN,CRYPTO,MEDICAL_LICENSE,IN_AADHAAR,IN_PAN",
    ).split(",")
    if e.strip()
)

# ---------------------------------------------------------------------------
# Production hardening (Phase 0)
# ---------------------------------------------------------------------------
# "production" turns on strict checks in validate_settings(): no public default canary,
# /metrics must be protected, interactive docs off unless ENABLE_DOCS=true.
ENVIRONMENT = os.getenv("ENVIRONMENT", "development").strip().lower()
IS_PRODUCTION = ENVIRONMENT == "production"
DEFAULT_SYSTEM_PROMPT_CANARY = "AI_GUARDRAIL_SYSTEM_CANARY_7f3b9a"
# Interactive API docs (/docs, /redoc, /openapi.json). Off by default in production.
ENABLE_DOCS = os.getenv("ENABLE_DOCS", "false" if IS_PRODUCTION else "true").lower() == "true"
# Bearer token required to scrape /metrics. Empty = public (development only).
METRICS_AUTH_TOKEN = os.getenv("METRICS_AUTH_TOKEN", "").strip()
# Hard cap on the raw request body, checked before any parsing or scanning.
MAX_REQUEST_BODY_BYTES = int(os.getenv("MAX_REQUEST_BODY_BYTES", str(1024 * 1024)))
# Total characters of untrusted text (user + tool messages) in one chat request.
# MAX_PROMPT_CHARS only applied to /generate's "prompt", so chat payloads were unbounded.
MAX_CHAT_INPUT_CHARS = int(os.getenv("MAX_CHAT_INPUT_CHARS", "32000"))
# The injection classifier reads at most 512 tokens, so longer texts are scanned in
# overlapping windows of this many characters (~400 tokens of English).
INJECTION_SCAN_WINDOW_CHARS = int(os.getenv("INJECTION_SCAN_WINDOW_CHARS", "1500"))
INJECTION_SCAN_OVERLAP_CHARS = int(os.getenv("INJECTION_SCAN_OVERLAP_CHARS", "200"))
# Threads shared by all requests for classifying the windows of long texts in parallel
# (1: one window after another, as before).
INJECTION_WINDOW_THREADS = int(os.getenv("INJECTION_WINDOW_THREADS", str(min(4, os.cpu_count() or 1))))
# Provider HTTP timeouts. The adapters used a hardcoded 30 s and ignored config.
PROVIDER_CONNECT_TIMEOUT_SECONDS = float(os.getenv("PROVIDER_CONNECT_TIMEOUT_SECONDS", "5"))
PROVIDER_READ_TIMEOUT_SECONDS = float(os.getenv("PROVIDER_READ_TIMEOUT_SECONDS", "60"))
PROVIDER_MAX_CONNECTIONS = int(os.getenv("PROVIDER_MAX_CONNECTIONS", "200"))
# Upper bound for one retry back-off sleep (also caps a provider's Retry-After).
RETRY_MAX_DELAY_SECONDS = float(os.getenv("RETRY_MAX_DELAY_SECONDS", "4"))
# Mask PII and secrets in tool-call arguments the model produces.
REDACT_TOOL_CALL_ARGUMENTS = os.getenv("REDACT_TOOL_CALL_ARGUMENTS", "true").lower() == "true"
# What to do when Redis (rate limiting) is unreachable: "open" lets traffic through
# unlimited, "closed" rejects with 503. Production defaults to closed.
RATE_LIMIT_FAIL_MODE = os.getenv("RATE_LIMIT_FAIL_MODE", "closed" if IS_PRODUCTION else "open").strip().lower()

# ---------------------------------------------------------------------------
# Control plane (Phase 1): tenants, hashed keys, policies, BYOK, audit
# ---------------------------------------------------------------------------
# SQLAlchemy URL, e.g. postgresql+psycopg2://user:pass@db:5432/guardrail. Empty disables
# the control plane: only the env API_KEYS / APP_POLICIES tenants exist.
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
# Create missing tables at startup (development convenience). In production run
# `alembic upgrade head` instead.
DB_AUTO_CREATE = os.getenv("DB_AUTO_CREATE", "false" if IS_PRODUCTION else "true").lower() == "true"
DEV_KEY_HASH_SECRET = "dev-only-key-hash-secret-change-me"
# Server-side secret for HMAC-hashing API keys. Only hashes are stored, so a database leak
# does not expose usable keys; rotating this secret invalidates every issued key.
KEY_HASH_SECRET = os.getenv("KEY_HASH_SECRET", DEV_KEY_HASH_SECRET)
# Fernet keys (comma-separated, newest first) encrypting tenants' provider keys (BYOK).
# Generate: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
PROVIDER_KEY_ENCRYPTION_KEYS = [k.strip() for k in os.getenv("PROVIDER_KEY_ENCRYPTION_KEYS", "").split(",") if k.strip()]
# Bearer token for the /admin/v1 API. Empty disables the admin API.
ADMIN_API_TOKEN = os.getenv("ADMIN_API_TOKEN", "").strip()
# Prefix of issued keys: "<prefix>_<random>", e.g. gpk_9fQ...; recognisable in logs and by
# secret scanners.
API_KEY_PREFIX = os.getenv("API_KEY_PREFIX", "gpk")
# How long a resolved key / policy may be served from memory. Admin changes also bump a
# version in Redis, which every replica checks every CONTROL_VERSION_CHECK_SECONDS.
CONTROL_CACHE_TTL_SECONDS = float(os.getenv("CONTROL_CACHE_TTL_SECONDS", "30"))
CONTROL_VERSION_CHECK_SECONDS = float(os.getenv("CONTROL_VERSION_CHECK_SECONDS", "2"))
# Audit log of security decisions and admin actions (never prompt contents).
AUDIT_ENABLED = os.getenv("AUDIT_ENABLED", "true").lower() == "true"
# Also record allowed requests (blocked, flagged and monitor-mode events are always kept).
AUDIT_LOG_ALLOWED_REQUESTS = os.getenv("AUDIT_LOG_ALLOWED_REQUESTS", "false").lower() == "true"
AUDIT_RETENTION_DAYS = int(os.getenv("AUDIT_RETENTION_DAYS", "90"))

# ---------------------------------------------------------------------------
# Enterprise (Phase 3): admin SSO / RBAC, metering, webhooks, SIEM
# ---------------------------------------------------------------------------
# OpenID Connect single sign-on for the admin API. Users present their IdP-issued JWT
# (Authorization: Bearer <jwt>); their e-mail is matched to org memberships.
OIDC_ISSUER = os.getenv("OIDC_ISSUER", "").strip().rstrip("/")
OIDC_AUDIENCE = os.getenv("OIDC_AUDIENCE", "").strip()
# Optional; discovered from <issuer>/.well-known/openid-configuration when empty.
OIDC_JWKS_URL = os.getenv("OIDC_JWKS_URL", "").strip()
OIDC_EMAIL_CLAIM = os.getenv("OIDC_EMAIL_CLAIM", "email")
OIDC_REQUIRE_EMAIL_VERIFIED = os.getenv("OIDC_REQUIRE_EMAIL_VERIFIED", "true").lower() == "true"
OIDC_ALGORITHMS = [a.strip() for a in os.getenv("OIDC_ALGORITHMS", "RS256,ES256").split(",") if a.strip()]
# E-mails (SSO) with platform-wide admin rights.
PLATFORM_ADMIN_EMAILS = frozenset(e.strip().lower() for e in os.getenv("PLATFORM_ADMIN_EMAILS", "").split(",") if e.strip())
ADMIN_TOKEN_PREFIX = os.getenv("ADMIN_TOKEN_PREFIX", "gpa")
# Usage counters are aggregated in memory and written to usage_daily this often.
USAGE_FLUSH_SECONDS = float(os.getenv("USAGE_FLUSH_SECONDS", "10"))
# Operator-wide SIEM feed: every audit event from every org, signed with the secret.
AUDIT_SIEM_WEBHOOK_URL = os.getenv("AUDIT_SIEM_WEBHOOK_URL", "").strip()
AUDIT_SIEM_WEBHOOK_SECRET = os.getenv("AUDIT_SIEM_WEBHOOK_SECRET", "").strip()
# Allow webhook / MCP targets on private networks (local development only).
WEBHOOK_ALLOW_PRIVATE_TARGETS = os.getenv("WEBHOOK_ALLOW_PRIVATE_TARGETS", "false").lower() == "true"


def validate_settings():
    errors = []

    if DEFAULT_PROVIDER not in {"groq", "openai", "gemini", "anthropic", "openrouter"}:
        errors.append("DEFAULT_PROVIDER must be one of: groq, openai, gemini, anthropic, openrouter")

    if DEFAULT_PROVIDER == "groq" and not GROQ_API_KEY:
        errors.append("GROQ_API_KEY is required when DEFAULT_PROVIDER=groq")
    elif DEFAULT_PROVIDER == "openai" and not OPENAI_API_KEY:
        errors.append("OPENAI_API_KEY is required when DEFAULT_PROVIDER=openai")
    elif DEFAULT_PROVIDER == "gemini" and not GEMINI_API_KEY:
        errors.append("GEMINI_API_KEY is required when DEFAULT_PROVIDER=gemini")
    elif DEFAULT_PROVIDER == "anthropic" and not ANTHROPIC_API_KEY:
        errors.append("ANTHROPIC_API_KEY is required when DEFAULT_PROVIDER=anthropic")
    elif DEFAULT_PROVIDER == "openrouter" and not OPEN_ROUTER_API_KEY:
        errors.append("OPEN_ROUTER_API_KEY is required when DEFAULT_PROVIDER=openrouter")

    if not 0.0 <= CACHE_SIMILARITY_THRESHOLD <= 1.0:
        errors.append("CACHE_SIMILARITY_THRESHOLD must be between 0.0 and 1.0")

    if CACHE_TTL_SECONDS <= 0:
        errors.append("CACHE_TTL_SECONDS must be a positive integer")

    if not 0.0 <= MAX_RISK_SCORE <= 1.0:
        errors.append("MAX_RISK_SCORE must be between 0.0 and 1.0")

    for name, value in (("INJECTION_THRESHOLD_USER", INJECTION_THRESHOLD_USER),
                        ("INJECTION_THRESHOLD_UNTRUSTED", INJECTION_THRESHOLD_UNTRUSTED)):
        if not 0.0 < value <= 1.0:
            errors.append(f"{name} must be greater than 0.0 and at most 1.0")

    if MAX_PROMPT_CHARS <= 0:
        errors.append("MAX_PROMPT_CHARS must be a positive integer")

    if MAX_RESPONSE_CHARS <= 0:
        errors.append("MAX_RESPONSE_CHARS must be a positive integer")

    if REQUEST_TIMEOUT_SECONDS <= 0:
        errors.append("REQUEST_TIMEOUT_SECONDS must be positive")
    if REDIS_TIMEOUT_SECONDS <= 0:
        errors.append("REDIS_TIMEOUT_SECONDS must be positive")
    if CHROMA_TIMEOUT_SECONDS <= 0:
        errors.append("CHROMA_TIMEOUT_SECONDS must be positive")
    if GROQ_TIMEOUT_SECONDS <= 0:
        errors.append("GROQ_TIMEOUT_SECONDS must be positive")
    if GROQ_RETRY_ATTEMPTS < 0:
        errors.append("GROQ_RETRY_ATTEMPTS must be zero or positive")
    if GROQ_RETRY_BASE_DELAY_SECONDS <= 0:
        errors.append("GROQ_RETRY_BASE_DELAY_SECONDS must be positive")
    if GROQ_CIRCUIT_BREAKER_FAILURE_THRESHOLD <= 0:
        errors.append("GROQ_CIRCUIT_BREAKER_FAILURE_THRESHOLD must be positive")
    if GROQ_CIRCUIT_BREAKER_RESET_SECONDS <= 0:
        errors.append("GROQ_CIRCUIT_BREAKER_RESET_SECONDS must be positive")
    if MAX_BEHAVIOR_RISK_SCORE < 0.0 or MAX_BEHAVIOR_RISK_SCORE > 1.0:
        errors.append("MAX_BEHAVIOR_RISK_SCORE must be between 0.0 and 1.0")
    if BEHAVIOR_RISK_WINDOW_SECONDS <= 0:
        errors.append("BEHAVIOR_RISK_WINDOW_SECONDS must be positive")
    if BEHAVIOR_RISK_RATE_THRESHOLD <= 0:
        errors.append("BEHAVIOR_RISK_RATE_THRESHOLD must be positive")
    if RPM_LIMIT_PER_MINUTE <= 0:
        errors.append("RPM_LIMIT_PER_MINUTE must be positive")
    if TPM_LIMIT_PER_MINUTE <= 0:
        errors.append("TPM_LIMIT_PER_MINUTE must be positive")

    if not 0.0 <= MASKED_PII_RISK_CAP <= 1.0:
        errors.append("MASKED_PII_RISK_CAP must be between 0.0 and 1.0")

    if REQUIRE_API_KEY and not API_KEYS:
        errors.append("API_KEYS must contain at least one key when REQUIRE_API_KEY=true")

    if ENVIRONMENT not in {"development", "production", "test"}:
        errors.append("ENVIRONMENT must be one of: development, production, test")
    if RATE_LIMIT_FAIL_MODE not in {"open", "closed"}:
        errors.append("RATE_LIMIT_FAIL_MODE must be 'open' or 'closed'")
    if MAX_REQUEST_BODY_BYTES <= 0:
        errors.append("MAX_REQUEST_BODY_BYTES must be positive")
    if MAX_CHAT_INPUT_CHARS <= 0:
        errors.append("MAX_CHAT_INPUT_CHARS must be positive")
    if not 0 <= INJECTION_SCAN_OVERLAP_CHARS < INJECTION_SCAN_WINDOW_CHARS:
        errors.append("INJECTION_SCAN_OVERLAP_CHARS must be >= 0 and smaller than INJECTION_SCAN_WINDOW_CHARS")
    if INJECTION_WINDOW_THREADS < 1:
        errors.append("INJECTION_WINDOW_THREADS must be at least 1")
    if PROVIDER_CONNECT_TIMEOUT_SECONDS <= 0 or PROVIDER_READ_TIMEOUT_SECONDS <= 0:
        errors.append("PROVIDER_*_TIMEOUT_SECONDS must be positive")
    for app_name, policy in APP_POLICIES.items():
        canary = policy.get("canary")
        if canary is not None and (not isinstance(canary, str) or len(canary) < 12):
            errors.append(f"APP_POLICIES[{app_name}].canary must be a string of at least 12 characters")

    # Env policies use the same schema as control-plane policies.
    from app.control.policy import PolicyError, parse_policy

    for app_name, policy in APP_POLICIES.items():
        try:
            parse_policy(policy)
        except PolicyError as exc:
            errors.append(f"APP_POLICIES[{app_name}]: {exc}")
    if ADMIN_API_TOKEN and len(ADMIN_API_TOKEN) < 32:
        errors.append("ADMIN_API_TOKEN must be at least 32 characters")
    if PROVIDER_KEY_ENCRYPTION_KEYS:
        from app.control.crypto import validate_keys

        problem = validate_keys(PROVIDER_KEY_ENCRYPTION_KEYS)
        if problem:
            errors.append(problem)

    if bool(OIDC_ISSUER) != bool(OIDC_AUDIENCE):
        errors.append("OIDC_ISSUER and OIDC_AUDIENCE must be set together")
    if OIDC_ISSUER and not OIDC_ISSUER.startswith("https://") and IS_PRODUCTION:
        errors.append("OIDC_ISSUER must be an https URL in production")
    if AUDIT_SIEM_WEBHOOK_URL and len(AUDIT_SIEM_WEBHOOK_SECRET) < 16:
        errors.append("AUDIT_SIEM_WEBHOOK_SECRET (16+ characters) is required with AUDIT_SIEM_WEBHOOK_URL")
    if IS_PRODUCTION and WEBHOOK_ALLOW_PRIVATE_TARGETS:
        errors.append("WEBHOOK_ALLOW_PRIVATE_TARGETS must not be enabled in production")

    if IS_PRODUCTION and DATABASE_URL:
        if KEY_HASH_SECRET == DEV_KEY_HASH_SECRET or len(KEY_HASH_SECRET) < 32:
            errors.append("KEY_HASH_SECRET must be a private value of at least 32 characters in production")
        if not PROVIDER_KEY_ENCRYPTION_KEYS:
            errors.append("PROVIDER_KEY_ENCRYPTION_KEYS is required in production when DATABASE_URL is set")

    if IS_PRODUCTION:
        # The default canary is published in this repository, so it protects nothing.
        if SYSTEM_PROMPT_CANARY == DEFAULT_SYSTEM_PROMPT_CANARY:
            errors.append("SYSTEM_PROMPT_CANARY must be set to a private random value in production")
        if not METRICS_AUTH_TOKEN:
            errors.append("METRICS_AUTH_TOKEN is required in production (/metrics exposes app names and traffic)")
        if not REQUIRE_API_KEY:
            errors.append("REQUIRE_API_KEY cannot be false in production")

    if errors:
        raise ValueError("Invalid configuration: " + "; ".join(errors))
