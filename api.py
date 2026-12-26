
"""FastAPI application for KRYPTRION Role-Based RAG."""

import base64
import binascii
from email.parser import BytesParser
from email.policy import default as email_default_policy
import importlib.util
import json
import logging
import math
import os
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from typing import Literal
from urllib.parse import urlparse
from uuid import UUID

from fastapi import Body, Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from src.approval import ApprovalExecutionError, approve_document
from src.auth import get_current_identity
from src.classification import validate_document_metadata
from src.config import (
    GEMINI_EMBEDDING_MODEL,
    SUPPORTED_EMBEDDING_DIMENSIONS,
    SUPPORTED_EMBEDDING_MODEL,
    VALID_ROLES,
    settings,
)
from src.diagnostics import format_safe_error_fields
from src.document_lifecycle import (
    DocumentLifecycleError,
    LifecycleNotFoundError,
    LifecycleStateError,
    deactivate_document,
    get_document_audit,
    get_document_audit_paginated,
    get_document_versions,
    get_kb_detailed_health,
    get_kb_summary,
    get_release,
    list_documents,
    list_documents_paginated,
    list_releases,
    publish_document,
    publish_release,
    restore_document,
    validate_release,
    validate_staged_document,
)
from src.pdf_upload import (
    CANONICAL_GROUPS,
    MAX_PDF_BYTES,
    ROLE_ONLY_GROUPS,
    PdfValidationError,
    prepare_five_group_release_from_combined_pdfs,
    prepare_five_group_release_from_pdfs,
    prepare_single_pdf_submission,
)
from src.rag_pipeline import answer_question
from src.submission import (
    DocumentSubmissionError,
    DuplicateDocumentError,
    check_duplicate_document,
    stage_five_group_release,
    stage_pdf_draft,
    submit_document,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title=settings.APP_NAME,
    version="1.0.0",
    description="Authenticated, role-based KRYPTRION RAG API.",
)


class _SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self, max_buckets: int = 10000) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        self._max_buckets = max_buckets

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def check(
        self,
        key: str,
        limit: int,
        window_seconds: int,
    ) -> int | None:
        """Record an allowed request or return Retry-After seconds."""

        if (
            not isinstance(key, str)
            or not key.strip()
            or isinstance(limit, bool)
            or not isinstance(limit, int)
            or limit <= 0
            or isinstance(window_seconds, bool)
            or not isinstance(window_seconds, int)
            or window_seconds <= 0
        ):
            return 60

        now = time.monotonic()
        cutoff = now - float(window_seconds)

        with self._lock:
            if (
                len(self._buckets) >= self._max_buckets
                and key not in self._buckets
            ):
                stale_keys = [
                    existing_key
                    for existing_key, timestamps in self._buckets.items()
                    if not timestamps or timestamps[-1] <= cutoff
                ]
                for stale_key in stale_keys:
                    del self._buckets[stale_key]
                if len(self._buckets) >= self._max_buckets:
                    return max(1, window_seconds)

            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = math.ceil(bucket[0] + window_seconds - now)
                return max(1, retry_after)

            bucket.append(now)
            return None


rate_limiter = _SlidingWindowRateLimiter()


def configure_cors_middleware(
    target_app: FastAPI,
    allowed_origins: list[str],
) -> None:
    """Attach explicit CORS allowlisting without wildcard origins."""

    if "*" in allowed_origins:
        raise ValueError("Wildcard '*' CORS origins are not permitted.")

    target_app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
        max_age=600,
    )


configure_cors_middleware(app, settings.cors_origins)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), microphone=(), camera=()",
    )

    if (
        request.url.path.startswith("/api/")
        or request.url.path in {"/health/ready", "/ready", "/health/knowledge-base"}
        or response.status_code >= 400
    ):
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("Pragma", "no-cache")

    return response


def _enforce_rate_limit(
    scope: str,
    identity: dict,
    limit: int,
    window_seconds: int,
) -> dict:
    if not settings.RATE_LIMIT_ENABLED:
        return identity

    if not isinstance(identity, dict) or not identity.get("user_id"):
        raise HTTPException(
            status_code=503,
            detail="Rate limiting could not verify the request identity.",
        )

    key = f"{scope}:{str(identity['user_id']).strip()}"
    retry_after = rate_limiter.check(
        key=key,
        limit=limit,
        window_seconds=window_seconds,
    )
    if retry_after is not None:
        logger.warning("Rate limit exceeded for scope=%s.", scope)
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Please retry later.",
            headers={"Retry-After": str(retry_after)},
        )

    return identity


def enforce_chat_rate_limit(
    identity: dict = Depends(get_current_identity),
) -> dict:
    return _enforce_rate_limit(
        scope="chat",
        identity=identity,
        limit=settings.CHAT_RATE_LIMIT_REQUESTS,
        window_seconds=settings.CHAT_RATE_LIMIT_WINDOW_SECONDS,
    )


def enforce_admin_rate_limit(
    identity: dict = Depends(get_current_identity),
) -> dict:
    return _enforce_rate_limit(
        scope="admin",
        identity=identity,
        limit=settings.ADMIN_RATE_LIMIT_REQUESTS,
        window_seconds=settings.ADMIN_RATE_LIMIT_WINDOW_SECONDS,
    )


def _is_configured_secret(value: str) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped:
        return False
    lowered = stripped.lower()
    return not (
        lowered.startswith("your-")
        or lowered.startswith("your_")
        or lowered.startswith("replace-with-")
        or lowered.startswith("replace_with_")
        or lowered in {"changeme", "placeholder", "example"}
    )


def _is_valid_http_url(url: str, require_https: bool = False) -> bool:
    if not isinstance(url, str) or not url.strip():
        return False
    parsed = urlparse(url.strip())
    allowed_schemes = {"https"} if require_https else {"http", "https"}
    return (
        parsed.scheme in allowed_schemes
        and bool(parsed.netloc)
        and parsed.username is None
        and parsed.password is None
        and "@" not in parsed.netloc
    )


def _check_auth_config_readiness() -> bool:
    require_https = settings.APP_ENV == "production"
    return (
        _is_valid_http_url(settings.SUPABASE_URL, require_https=require_https)
        and _is_valid_http_url(
            settings.SUPABASE_JWKS_URL,
            require_https=require_https,
        )
        and _is_valid_http_url(
            settings.SUPABASE_JWT_ISSUER,
            require_https=require_https,
        )
        and _is_configured_secret(settings.SUPABASE_PUBLISHABLE_KEY)
    )


def _check_llm_config_readiness() -> bool:
    if settings.LLM_PROVIDER == "groq":
        return _is_configured_secret(settings.GROQ_API_KEY)
    if settings.LLM_PROVIDER == "xai":
        return _is_configured_secret(settings.XAI_API_KEY)
    return False


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP redirects during JWKS readiness probes."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are not permitted during JWKS readiness checks.",
            headers,
            fp,
        )


def _check_jwks_readiness(timeout_seconds: float) -> bool:
    jwks_url = (settings.SUPABASE_JWKS_URL or "").strip()
    require_https = settings.APP_ENV == "production"
    if not _is_valid_http_url(jwks_url, require_https=require_https):
        return False

    try:
        request = urllib.request.Request(
            jwks_url,
            headers={"Accept": "application/json"},
            method="GET",
        )
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(request, timeout=timeout_seconds) as resp:
            if getattr(resp, "status", 200) != 200:
                return False
            payload = json.loads(resp.read(65536).decode("utf-8"))
        keys = payload.get("keys") if isinstance(payload, dict) else None
        return isinstance(keys, list) and len(keys) > 0
    except Exception as error:
        logger.warning(
            "JWKS readiness check failed: %s",
            type(error).__name__,
        )
        return False


def _open_reader_readiness_connection(timeout_seconds: float):
    """Validate all role reader URLs and open a short-timeout read connection."""
    for role in sorted(VALID_ROLES):
        settings.get_reader_connection(role)

    connection_url = settings.get_reader_connection("soc_analyst")
    import psycopg

    connect_timeout = max(1, int(math.ceil(timeout_seconds)))
    return psycopg.connect(
        connection_url,
        connect_timeout=connect_timeout,
    )


def _check_database_readiness(timeout_seconds: float) -> bool:
    """Verify role-reader configuration and PostgreSQL connectivity without requiring published corpus."""
    try:
        with _open_reader_readiness_connection(timeout_seconds) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                alive = cursor.fetchone()
        return alive is not None
    except Exception as error:
        logger.warning(
            "Database readiness check failed: %s",
            type(error).__name__,
        )
        return False


def _check_knowledge_base_readiness(timeout_seconds: float) -> bool:
    """Verify at least one active approved chunk matches the configured model and dimensions."""
    try:
        if settings.EMBEDDING_DIMENSIONS != SUPPORTED_EMBEDDING_DIMENSIONS:
            return False
        with _open_reader_readiness_connection(timeout_seconds) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SET search_path TO extensions, rag, public")
                cursor.execute(
                    """
                    SELECT EXISTS (
                        SELECT 1
                        FROM rag.document_chunks
                        WHERE classification_status = 'approved'
                          AND is_active = TRUE
                          AND embedding_model = %s
                          AND extensions.vector_dims(embedding) = %s
                    )
                    """,
                    (settings.EMBEDDING_MODEL, settings.EMBEDDING_DIMENSIONS),
                )
                corpus_row = cursor.fetchone()
        return bool(corpus_row and corpus_row[0])
    except Exception as error:
        logger.warning(
            "Knowledge-base readiness check failed: %s",
            type(error).__name__,
        )
        return False


def _check_embedding_readiness() -> bool:
    try:
        if settings.EMBEDDING_DIMENSIONS != SUPPORTED_EMBEDDING_DIMENSIONS:
            return False
        if settings.EMBEDDING_PROVIDER == "gemini":
            gemini_key = settings.GEMINI_API_KEY or os.environ.get("GEMINI_API_KEY", "")
            return (
                settings.EMBEDDING_MODEL == GEMINI_EMBEDDING_MODEL
                and importlib.util.find_spec("google.genai") is not None
                and _is_configured_secret(gemini_key)
            )
        return (
            settings.EMBEDDING_MODEL == SUPPORTED_EMBEDDING_MODEL
            and importlib.util.find_spec("sentence_transformers") is not None
        )
    except Exception as error:
        logger.warning(
            "Embedding readiness check failed: %s",
            type(error).__name__,
        )
        return False


class _ReadinessCoordinator:
    """Thread-safe TTL cache and single-flight coalescer for readiness."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cached_at: float | None = None
        self._cached_result: tuple[bool, dict[str, str]] | None = None
        self._in_flight: tuple[threading.Event, list] | None = None

    def reset(self) -> None:
        with self._lock:
            self._cached_at = None
            self._cached_result = None

    def evaluate(
        self,
        probe_fn,
        cache_ttl_seconds: float,
    ) -> tuple[bool, dict[str, str]]:
        now = time.monotonic()
        wait_pair: tuple[threading.Event, list] | None = None
        own_pair: tuple[threading.Event, list] | None = None

        with self._lock:
            if (
                self._cached_result is not None
                and self._cached_at is not None
                and cache_ttl_seconds > 0
                and (now - self._cached_at) < cache_ttl_seconds
            ):
                is_ready, checks = self._cached_result
                return is_ready, dict(checks)

            if self._in_flight is not None:
                wait_pair = self._in_flight
            else:
                own_pair = (threading.Event(), [None])
                self._in_flight = own_pair

        if wait_pair is not None:
            event, holder = wait_pair
            event.wait()
            if holder[0] is not None:
                is_ready, checks = holder[0]
                return is_ready, dict(checks)
            return False, {"readiness": "unavailable"}

        computed: tuple[bool, dict[str, str]] = (
            False,
            {"readiness": "unavailable"},
        )
        try:
            is_ready, checks = probe_fn()
            computed = (bool(is_ready), dict(checks))
        except Exception as error:
            logger.error(
                "Readiness evaluation failed: %s",
                type(error).__name__,
            )
        finally:
            finished_at = time.monotonic()
            event, holder = own_pair
            holder[0] = computed
            with self._lock:
                self._cached_result = computed
                self._cached_at = finished_at
                if self._in_flight is own_pair:
                    self._in_flight = None
            event.set()

        return computed[0], dict(computed[1])


readiness_coordinator = _ReadinessCoordinator()
knowledge_base_coordinator = _ReadinessCoordinator()


def reset_readiness_cache() -> None:
    readiness_coordinator.reset()
    knowledge_base_coordinator.reset()


def _run_readiness_probes() -> tuple[bool, dict[str, str]]:
    timeout_seconds = float(settings.READINESS_PROBE_TIMEOUT_SECONDS)
    results = {
        "auth_config": _check_auth_config_readiness(),
        "llm_config": _check_llm_config_readiness(),
        "jwks": _check_jwks_readiness(timeout_seconds),
        "database": _check_database_readiness(timeout_seconds),
        "embedding": _check_embedding_readiness(),
    }
    checks = {
        name: "ok" if passed else "unavailable"
        for name, passed in results.items()
    }
    return all(results.values()), checks


def _run_knowledge_base_probes() -> tuple[bool, dict[str, str]]:
    timeout_seconds = float(settings.READINESS_PROBE_TIMEOUT_SECONDS)
    db_ok = _check_database_readiness(timeout_seconds)
    emb_ok = _check_embedding_readiness()
    kb_ok = _check_knowledge_base_readiness(timeout_seconds) if (db_ok and emb_ok) else False
    results = {
        "database": db_ok,
        "embedding": emb_ok,
        "knowledge_base": kb_ok,
    }
    checks = {
        name: "ok" if passed else "unavailable"
        for name, passed in results.items()
    }
    return all(results.values()), checks


def _evaluate_readiness() -> tuple[bool, dict[str, str]]:
    return readiness_coordinator.evaluate(
        probe_fn=_run_readiness_probes,
        cache_ttl_seconds=float(settings.READINESS_CACHE_TTL_SECONDS),
    )


def _evaluate_knowledge_base_readiness() -> tuple[bool, dict[str, str]]:
    return knowledge_base_coordinator.evaluate(
        probe_fn=_run_knowledge_base_probes,
        cache_ttl_seconds=float(settings.READINESS_CACHE_TTL_SECONDS),
    )


class QuestionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=3, max_length=4000)


class SourceReference(BaseModel):
    source: str
    page: int | str


class QuestionResponse(BaseModel):
    answer: str
    sources: list[SourceReference]
    retrieved_chunks: int


class DocumentDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["approved", "rejected"]
    remarks: str | None = Field(default=None, max_length=2000)


class DocumentSubmissionRequest(BaseModel):
    """Classified text document submitted by an approved Super Admin."""

    model_config = ConfigDict(extra="forbid")
    source: str = Field(min_length=1, max_length=255)
    content: str = Field(min_length=1, max_length=2_000_000)
    document_type: str = Field(min_length=1, max_length=100)
    access_scope: Literal["shared", "role"]
    allowed_roles: list[str] = Field(min_length=1, max_length=4)
    section: str | None = Field(default=None, max_length=100)


CanonicalGroupLiteral = Literal[
    "shared",
    "soc_analyst",
    "security_engineer",
    "it_operations",
    "super_admin",
]


class PdfUploadRequest(BaseModel):
    """JSON payload for single PDF draft upload."""

    model_config = ConfigDict(extra="forbid")
    filename: str = Field(min_length=5, max_length=255)
    pdf_base64: str = Field(min_length=4, max_length=36_000_000)
    group_key: CanonicalGroupLiteral
    source: str | None = Field(default=None, max_length=255)
    document_type: str | None = Field(default=None, max_length=100)


class ReleasePdfItemRequest(BaseModel):
    """One PDF file payload inside an atomic five-group release request."""

    model_config = ConfigDict(extra="forbid")
    filename: str = Field(min_length=5, max_length=255)
    pdf_base64: str = Field(min_length=4, max_length=36_000_000)
    document_type: str | None = Field(default=None, max_length=100)


class ReleaseUploadRequest(BaseModel):
    """JSON payload for atomic 5-group canonical release draft upload."""

    model_config = ConfigDict(extra="forbid")
    release_name: str = Field(min_length=1, max_length=255)
    mode: Literal["five_group_pdfs", "combined_role_pdf"] = "five_group_pdfs"
    groups: dict[CanonicalGroupLiteral, ReleasePdfItemRequest] | None = None
    shared_file: ReleasePdfItemRequest | None = None
    role_file: ReleasePdfItemRequest | None = None


class DocumentValidateRequest(BaseModel):
    """Optional validation metadata for staging-to-validated transition."""

    model_config = ConfigDict(extra="forbid")
    validation_report: dict | None = None


class DocumentPublishRequest(BaseModel):
    """Optional Super Admin publish remarks."""

    model_config = ConfigDict(extra="forbid")
    remarks: str | None = Field(default=None, max_length=500)


_MAX_SINGLE_UPLOAD_REQUEST_BYTES = 36 * 1024 * 1024
_MAX_RELEASE_UPLOAD_REQUEST_BYTES = 180 * 1024 * 1024


def _decode_base64_pdf(encoded: str, filename: str) -> bytes:
    """Decode strict base64 PDF content within size bounds."""
    if not isinstance(encoded, str) or not encoded.strip():
        raise PdfValidationError(f"PDF payload for '{filename}' is empty.")
    try:
        decoded = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError, binascii.Error) as error:
        raise PdfValidationError(
            f"PDF payload for '{filename}' is not valid base64."
        ) from error
    if len(decoded) > MAX_PDF_BYTES:
        raise PdfValidationError(
            f"Uploaded PDF '{filename}' exceeds max size of {MAX_PDF_BYTES} bytes."
        )
    return decoded


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    """Read an HTTP request body up to max_bytes without trusting Content-Length alone."""
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            declared = int(content_length)
        except ValueError as error:
            raise HTTPException(
                status_code=400,
                detail="Invalid Content-Length header.",
            ) from error
        if declared > max_bytes:
            raise HTTPException(
                status_code=413,
                detail="Upload payload exceeds maximum permitted request size.",
            )

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail="Upload payload exceeds maximum permitted request size.",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_multipart_form(
    *,
    content_type: str,
    raw_body: bytes,
    allowed_fields: set[str],
) -> tuple[dict[str, str], dict[str, tuple[str, bytes]]]:
    """Parse multipart/form-data strictly via Python stdlib without python-multipart."""
    if "boundary=" not in content_type.lower():
        raise HTTPException(
            status_code=400,
            detail="Multipart upload header lacks a boundary parameter.",
        )

    header_block = (
        f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode(
            "latin-1",
            errors="ignore",
        )
    )
    message = BytesParser(policy=email_default_policy).parsebytes(
        header_block + raw_body
    )
    if not message.is_multipart():
        raise HTTPException(
            status_code=400,
            detail="Malformed multipart upload payload.",
        )

    text_fields: dict[str, str] = {}
    file_fields: dict[str, tuple[str, bytes]] = {}

    for part in message.iter_parts():
        field_name = part.get_param("name", header="content-disposition")
        if not field_name or field_name not in allowed_fields:
            raise HTTPException(
                status_code=400,
                detail="Upload contains an unexpected form field.",
            )
        if field_name in text_fields or field_name in file_fields:
            raise HTTPException(
                status_code=400,
                detail=f"Duplicate form field '{field_name}'.",
            )

        filename = part.get_filename()
        payload = part.get_payload(decode=True)
        if payload is None:
            payload = b""

        if filename is not None:
            file_fields[field_name] = (filename, payload)
        else:
            charset = part.get_content_charset() or "utf-8"
            try:
                text_fields[field_name] = payload.decode(charset)
            except (UnicodeDecodeError, LookupError) as error:
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid encoding for form field '{field_name}'.",
                ) from error

    return text_fields, file_fields


def _check_upload_duplicates(prepared_items: list[dict]) -> None:
    """Reject duplicate file or content hashes before entering write transactions."""
    for item in prepared_items:
        duplicate = check_duplicate_document(
            file_sha256=item["file_sha256"],
            content_hash=item["content_hash"],
            source=item["source"],
            embedding_model=settings.EMBEDDING_MODEL,
        )
        if duplicate.get("duplicate") is True:
            raise DuplicateDocumentError(
                "A matching PDF file or document content version already exists."
            )


def _upload_error_response(error: Exception) -> HTTPException:
    """Translate upload/staging errors to safe HTTP exceptions without internal leaks."""
    if isinstance(error, DuplicateDocumentError):
        logger.warning(
            "Duplicate document upload rejected: %s",
            type(error).__name__,
        )
        return HTTPException(
            status_code=409,
            detail="A matching PDF or document version already exists.",
        )
    if isinstance(error, PdfValidationError):
        logger.warning(
            "PDF validation failed: %s",
            type(error).__name__,
        )
        return HTTPException(
            status_code=400,
            detail=str(error),
        )
    if isinstance(error, ValueError):
        logger.warning(
            "Upload validation failed: %s",
            type(error).__name__,
        )
        return HTTPException(
            status_code=400,
            detail="The document upload request contains invalid data.",
        )
    if isinstance(error, DocumentSubmissionError):
        logger.error(
            "Document staging failed: %s",
            type(error).__name__,
        )
        return HTTPException(
            status_code=503,
            detail="The document staging service is temporarily unavailable.",
        )
    logger.error(
        "Unexpected document upload failure: %s",
        type(error).__name__,
    )
    return HTTPException(
        status_code=500,
        detail="An unexpected error occurred.",
    )


def _require_super_admin(identity: dict) -> UUID:
    """Validate the verified identity and return its user UUID."""

    if not isinstance(identity, dict):
        raise HTTPException(
            status_code=403,
            detail="Verified identity is invalid.",
        )

    if (
        identity.get("account_status") != "approved"
        or identity.get("role") != "super_admin"
    ):
        raise HTTPException(
            status_code=403,
            detail="Only approved Super Admin accounts may manage documents.",
        )

    try:
        return UUID(str(identity["user_id"]))
    except (KeyError, ValueError, TypeError, AttributeError) as error:
        raise HTTPException(
            status_code=403,
            detail="Verified Super Admin identity is invalid.",
        ) from error


def _lifecycle_error_response(error: Exception) -> HTTPException:
    """Translate lifecycle service errors into safe HTTP responses."""

    if isinstance(error, LifecycleNotFoundError):
        logger.warning(
            "Document lifecycle target not found: %s",
            type(error).__name__,
        )
        return HTTPException(
            status_code=404,
            detail="The requested document or release was not found.",
        )

    if isinstance(error, (ValueError, LifecycleStateError)):
        logger.warning(
            "Document lifecycle validation failed: %s",
            type(error).__name__,
        )
        return HTTPException(
            status_code=400,
            detail="The document lifecycle request contains invalid data or state transition.",
        )

    logger.error(
        "Document lifecycle operation failed: %s",
        type(error).__name__,
    )
    return HTTPException(
        status_code=503,
        detail="The document lifecycle service is temporarily unavailable.",
    )


@app.api_route("/", methods=["GET", "HEAD"])
async def root():
    return {
        "application": settings.APP_NAME,
        "status": "running",
    }


@app.api_route("/health", methods=["GET", "HEAD"])
@app.api_route("/health/live", methods=["GET", "HEAD"])
async def health_check():
    return {
        "status": "healthy",
        "application": settings.APP_NAME,
    }


@app.api_route("/health/ready", methods=["GET", "HEAD"])
@app.api_route("/ready", methods=["GET", "HEAD"])
def readiness_check():
    is_ready, checks = _evaluate_readiness()
    if checks.get("database") == "ok" and checks.get("embedding") == "ok":
        kb_ready, _kb_checks = _evaluate_knowledge_base_readiness()
    else:
        kb_ready = False
    status_code = 200 if is_ready else 503
    return JSONResponse(
        status_code=status_code,
        content={
            "status": "ready" if is_ready else "not_ready",
            "application": settings.APP_NAME,
            "checks": checks,
            "knowledge_base": "ready" if kb_ready else "not_ready",
        },
    )


@app.api_route("/health/knowledge-base", methods=["GET", "HEAD"])
def knowledge_base_readiness_check():
    is_ready, checks = _evaluate_knowledge_base_readiness()
    status_code = 200 if is_ready else 503
    return JSONResponse(
        status_code=status_code,
        content={
            "status": "ready" if is_ready else "not_ready",
            "application": settings.APP_NAME,
            "embedding_model": settings.EMBEDDING_MODEL,
            "embedding_dimensions": settings.EMBEDDING_DIMENSIONS,
            "checks": checks,
        },
    )


@app.post("/api/v1/chat", response_model=QuestionResponse)
async def chat(
    request: QuestionRequest,
    identity: dict = Depends(enforce_chat_rate_limit),
):
    try:
        return await run_in_threadpool(
            answer_question,
            question=request.question,
            user_role=identity["role"],
            account_status=identity["account_status"],
        )
    except HTTPException:
        raise
    except PermissionError as error:
        logger.warning(
            "RAG authorization denied: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=403,
            detail="You are not authorized to perform this request.",
        ) from error
    except ValueError as error:
        logger.warning(
            "RAG request validation failed: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=400,
            detail="The submitted question is invalid.",
        ) from error
    except RuntimeError as error:
        logger.error(
            "RAG request failed (%s)",
            format_safe_error_fields(error, default_stage="rag_pipeline"),
        )
        raise HTTPException(
            status_code=503,
            detail="The RAG service is temporarily unavailable.",
        ) from error
    except Exception as error:
        logger.error(
            "Unexpected chat endpoint failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.post("/api/v1/admin/documents/submit", deprecated=True)
def submit_new_document(
    request: DocumentSubmissionRequest,
    identity: dict = Depends(enforce_admin_rate_limit),
):
    uploader_id = _require_super_admin(identity)

    source = request.source.strip()
    document_type = request.document_type.strip()
    section = request.section.strip() if request.section else None

    if not source or not document_type:
        raise HTTPException(
            status_code=400,
            detail="Document source and type are required.",
        )

    if section == "":
        section = None

    classification = {
        "source": source,
        "document_type": document_type,
        "access_scope": request.access_scope,
        "allowed_roles": request.allowed_roles,
        "classification_status": "approved",
    }

    if section is not None:
        classification["section"] = section

    if not validate_document_metadata(classification):
        raise HTTPException(
            status_code=400,
            detail="Document classification is invalid.",
        )

    logger.warning(
        "Blocked call to deprecated Phase I submission route /api/v1/admin/documents/submit by user %s.",
        uploader_id,
    )
    raise HTTPException(
        status_code=410,
        detail=(
            "Legacy Phase I pending submission (/api/v1/admin/documents/submit) "
            "is disabled in Phase II because it creates dual-control 'pending' "
            "documents incompatible with the Super Admin draft/validate/publish "
            "lifecycle. Use POST /api/v1/admin/documents/upload or "
            "POST /api/v1/admin/releases/upload instead."
        ),
    )


@app.post("/api/v1/admin/documents/{document_id}/decision")
def decide_document(
    document_id: UUID,
    request: DocumentDecisionRequest,
    identity: dict = Depends(enforce_admin_rate_limit),
):
    approver_id = _require_super_admin(identity)

    try:
        return approve_document(
            document_id=str(document_id),
            decision=request.decision,
            approver_id=str(approver_id),
            remarks=request.remarks,
        )
    except HTTPException:
        raise
    except ValueError as error:
        logger.warning(
            "Document decision validation failed: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=400,
            detail="The document decision contains invalid data.",
        ) from error
    except ApprovalExecutionError as error:
        logger.error(
            "Document approval failed: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=503,
            detail="The document approval operation is temporarily unavailable.",
        ) from error
    except Exception as error:
        logger.error(
            "Unexpected document approval failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.get("/api/v1/admin/documents")
def admin_list_documents(
    limit: int | None = None,
    offset: int | None = None,
    status: str | None = None,
    group_key: str | None = None,
    identity: dict = Depends(enforce_admin_rate_limit),
):
    _require_super_admin(identity)

    try:
        if (
            limit is None
            and offset is None
            and status is None
            and group_key is None
        ):
            return {"documents": list_documents()}

        return list_documents_paginated(
            limit=50 if limit is None else limit,
            offset=0 if offset is None else offset,
            status=status,
            group_key=group_key,
        )
    except (ValueError, DocumentLifecycleError) as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected document listing failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.get("/api/v1/admin/documents/audit")
def admin_document_audit(
    limit: int = 100,
    offset: int | None = None,
    action: str | None = None,
    document_id: UUID | None = None,
    identity: dict = Depends(enforce_admin_rate_limit),
):
    _require_super_admin(identity)

    try:
        if offset is None and action is None and document_id is None:
            return {"events": get_document_audit(limit=limit)}

        return get_document_audit_paginated(
            limit=limit,
            offset=0 if offset is None else offset,
            action=action,
            document_id=str(document_id) if document_id is not None else None,
        )
    except (ValueError, DocumentLifecycleError) as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected document audit failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.get("/api/v1/admin/documents/summary")
def admin_document_summary(
    identity: dict = Depends(enforce_admin_rate_limit),
):
    _require_super_admin(identity)

    try:
        return get_kb_summary()
    except (ValueError, DocumentLifecycleError) as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected document summary failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.get("/api/v1/admin/documents/health")
def admin_document_health(
    identity: dict = Depends(enforce_admin_rate_limit),
):
    _require_super_admin(identity)

    try:
        infra_ready, infra_checks = _evaluate_readiness()
        content_health = get_kb_detailed_health(
            expected_model=settings.EMBEDDING_MODEL,
            expected_dimensions=settings.EMBEDDING_DIMENSIONS,
        )
        content_ready = bool(content_health.get("content_ready"))
        return {
            "status": "healthy" if (infra_ready and content_ready) else "degraded",
            "infrastructure": {
                "ready": infra_ready,
                "checks": infra_checks,
            },
            "content_health": {
                "embedding_model": settings.EMBEDDING_MODEL,
                "embedding_dimensions": settings.EMBEDDING_DIMENSIONS,
                **content_health,
            },
        }
    except (ValueError, DocumentLifecycleError) as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected document health failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.get("/api/v1/admin/documents/{document_id}/versions")
def admin_document_versions(
    document_id: UUID,
    identity: dict = Depends(enforce_admin_rate_limit),
):
    _require_super_admin(identity)

    try:
        return {
            "document_id": str(document_id),
            "versions": get_document_versions(str(document_id)),
        }
    except (ValueError, DocumentLifecycleError) as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected document version lookup failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.post("/api/v1/admin/documents/{document_id}/deactivate")
def admin_deactivate_document(
    document_id: UUID,
    identity: dict = Depends(enforce_admin_rate_limit),
):
    actor_id = _require_super_admin(identity)

    try:
        return deactivate_document(
            document_id=str(document_id),
            actor_id=str(actor_id),
        )
    except (ValueError, DocumentLifecycleError) as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected document deactivation failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.post("/api/v1/admin/documents/{document_id}/restore")
def admin_restore_document(
    document_id: UUID,
    identity: dict = Depends(enforce_admin_rate_limit),
):
    actor_id = _require_super_admin(identity)

    try:
        return restore_document(
            document_id=str(document_id),
            actor_id=str(actor_id),
        )
    except (ValueError, DocumentLifecycleError) as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected document restoration failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


def _extract_optional_document_type(
    fields: dict[str, str],
    files: dict[str, tuple[str, bytes]],
    field_name: str,
) -> str | None:
    """Validate and extract an optional multipart document_type field."""
    if field_name in files:
        raise PdfValidationError(f"Field '{field_name}' must be provided as text.")

    raw_value = fields.get(field_name)
    if raw_value is None:
        return None

    cleaned = raw_value.strip()
    if not cleaned:
        return None

    if len(cleaned) > 100:
        raise PdfValidationError(
            f"Field '{field_name}' exceeds maximum length of 100 characters."
        )
    return cleaned


def _handle_single_pdf_upload_sync(
    *,
    media_type: str,
    content_type: str,
    raw_body: bytes,
    uploader_id: str,
) -> dict:
    """Synchronously parse, validate, embed, deduplicate, and stage a single PDF."""
    if media_type == "multipart/form-data":
        fields, files = _parse_multipart_form(
            content_type=content_type,
            raw_body=raw_body,
            allowed_fields={"file", "group_key", "source", "document_type"},
        )
        if "file" not in files:
            raise PdfValidationError("A 'file' PDF upload part is required.")
        filename, raw_bytes = files["file"]
        group_key = fields.get("group_key", "")
        source = fields.get("source")
        document_type = _extract_optional_document_type(
            fields,
            files,
            "document_type",
        )
    elif media_type == "application/json" or not media_type:
        try:
            decoded_json = json.loads(raw_body.decode("utf-8"))
            parsed = PdfUploadRequest.model_validate(decoded_json)
        except HTTPException:
            raise
        except Exception as error:
            raise HTTPException(
                status_code=422,
                detail="Invalid JSON PDF upload payload.",
            ) from error
        filename = parsed.filename
        raw_bytes = _decode_base64_pdf(parsed.pdf_base64, filename)
        group_key = parsed.group_key
        source = parsed.source
        document_type = parsed.document_type
    else:
        raise HTTPException(
            status_code=415,
            detail="Unsupported Content-Type. Use application/json or multipart/form-data.",
        )

    prepared = prepare_single_pdf_submission(
        filename=filename,
        raw_bytes=raw_bytes,
        group_key=group_key,
        source=source,
        document_type=document_type,
    )
    _check_upload_duplicates([prepared])

    staged = stage_pdf_draft(
        source=prepared["source"],
        document_type=prepared["document_type"],
        access_scope=prepared["access_scope"],
        allowed_roles=prepared["allowed_roles"],
        content_hash=prepared["content_hash"],
        file_sha256=prepared["file_sha256"],
        uploader_id=uploader_id,
        classification=prepared["classification"],
        chunks=prepared["chunks"],
    )
    return {
        **staged,
        "page_count": prepared["page_count"],
        "file_sha256": prepared["file_sha256"],
        "content_hash": prepared["content_hash"],
    }


def _handle_five_group_release_upload_sync(
    *,
    media_type: str,
    content_type: str,
    raw_body: bytes,
    uploader_id: str,
) -> dict:
    """Synchronously parse, validate, embed, deduplicate, and stage a 5-group release."""
    if media_type == "multipart/form-data":
        group_doc_type_fields = {
            f"{group}_document_type" for group in CANONICAL_GROUPS
        }
        allowed = {
            "release_name",
            "mode",
            "shared_file",
            "role_file",
            "role_document_type",
            *CANONICAL_GROUPS,
            *group_doc_type_fields,
        }
        fields, files = _parse_multipart_form(
            content_type=content_type,
            raw_body=raw_body,
            allowed_fields=allowed,
        )
        release_name = fields.get("release_name", "")
        mode = fields.get("mode", "five_group_pdfs")
        if mode == "five_group_pdfs":
            if "role_document_type" in fields or "role_document_type" in files:
                raise PdfValidationError(
                    "'role_document_type' is only supported in 'combined_role_pdf' mode."
                )
            missing = [group for group in CANONICAL_GROUPS if group not in files]
            if missing:
                raise PdfValidationError(
                    f"Missing required canonical group PDFs: {', '.join(missing)}."
                )
            group_files = {
                group: files[group] for group in CANONICAL_GROUPS
            }
            doc_types: dict[str, str] = {}
            for group in CANONICAL_GROUPS:
                doc_type = _extract_optional_document_type(
                    fields,
                    files,
                    f"{group}_document_type",
                )
                if doc_type is not None:
                    doc_types[group] = doc_type
            prepared_items = prepare_five_group_release_from_pdfs(
                group_files=group_files,
                document_types=doc_types,
            )
        elif mode == "combined_role_pdf":
            for role in ROLE_ONLY_GROUPS:
                role_field = f"{role}_document_type"
                if role_field in fields or role_field in files:
                    raise PdfValidationError(
                        "Combined mode uses 'shared_document_type' and "
                        "'role_document_type' rather than per-role document_type fields."
                    )
            if "shared_file" not in files or "role_file" not in files:
                raise PdfValidationError(
                    "Combined mode requires 'shared_file' and 'role_file' PDF uploads."
                )
            shared_name, shared_bytes = files["shared_file"]
            role_name, role_bytes = files["role_file"]
            shared_doc_type = _extract_optional_document_type(
                fields,
                files,
                "shared_document_type",
            )
            role_doc_type = _extract_optional_document_type(
                fields,
                files,
                "role_document_type",
            )
            prepared_items = prepare_five_group_release_from_combined_pdfs(
                shared_filename=shared_name,
                shared_bytes=shared_bytes,
                role_filename=role_name,
                role_bytes=role_bytes,
                shared_document_type=shared_doc_type,
                role_document_type=role_doc_type,
            )
        else:
            raise PdfValidationError("Unsupported release upload mode.")

    elif media_type == "application/json" or not media_type:
        try:
            decoded_json = json.loads(raw_body.decode("utf-8"))
            parsed = ReleaseUploadRequest.model_validate(decoded_json)
        except HTTPException:
            raise
        except Exception as error:
            raise HTTPException(
                status_code=422,
                detail="Invalid JSON release upload payload.",
            ) from error

        release_name = parsed.release_name
        if parsed.mode == "five_group_pdfs":
            if not parsed.groups:
                raise PdfValidationError(
                    "Five-group mode requires 'groups' containing all 5 canonical groups."
                )
            group_files = {
                group_key: (
                    item.filename,
                    _decode_base64_pdf(item.pdf_base64, item.filename),
                )
                for group_key, item in parsed.groups.items()
            }
            doc_types = {
                group_key: item.document_type
                for group_key, item in parsed.groups.items()
                if item.document_type is not None
            }
            prepared_items = prepare_five_group_release_from_pdfs(
                group_files=group_files,
                document_types=doc_types,
            )
        else:
            if parsed.shared_file is None or parsed.role_file is None:
                raise PdfValidationError(
                    "Combined mode requires both 'shared_file' and 'role_file'."
                )
            prepared_items = prepare_five_group_release_from_combined_pdfs(
                shared_filename=parsed.shared_file.filename,
                shared_bytes=_decode_base64_pdf(
                    parsed.shared_file.pdf_base64,
                    parsed.shared_file.filename,
                ),
                role_filename=parsed.role_file.filename,
                role_bytes=_decode_base64_pdf(
                    parsed.role_file.pdf_base64,
                    parsed.role_file.filename,
                ),
                shared_document_type=parsed.shared_file.document_type,
                role_document_type=parsed.role_file.document_type,
            )
    else:
        raise HTTPException(
            status_code=415,
            detail="Unsupported Content-Type. Use application/json or multipart/form-data.",
        )

    _check_upload_duplicates(prepared_items)

    return stage_five_group_release(
        release_name=release_name,
        created_by=uploader_id,
        items=prepared_items,
        release_type="five_group_release",
    )


@app.post("/api/v1/admin/documents/upload")
async def admin_upload_pdf_document(
    request: Request,
    identity: dict = Depends(enforce_admin_rate_limit),
):
    uploader_id = _require_super_admin(identity)
    content_type = (request.headers.get("content-type") or "").strip()
    media_type = content_type.split(";", 1)[0].strip().lower()

    try:
        raw_body = await _read_bounded_body(
            request,
            _MAX_SINGLE_UPLOAD_REQUEST_BYTES,
        )
        return await run_in_threadpool(
            _handle_single_pdf_upload_sync,
            media_type=media_type,
            content_type=content_type,
            raw_body=raw_body,
            uploader_id=str(uploader_id),
        )
    except HTTPException:
        raise
    except Exception as error:
        raise _upload_error_response(error) from error


@app.post("/api/v1/admin/releases/upload")
async def admin_upload_five_group_release(
    request: Request,
    identity: dict = Depends(enforce_admin_rate_limit),
):
    uploader_id = _require_super_admin(identity)
    content_type = (request.headers.get("content-type") or "").strip()
    media_type = content_type.split(";", 1)[0].strip().lower()

    try:
        raw_body = await _read_bounded_body(
            request,
            _MAX_RELEASE_UPLOAD_REQUEST_BYTES,
        )
        return await run_in_threadpool(
            _handle_five_group_release_upload_sync,
            media_type=media_type,
            content_type=content_type,
            raw_body=raw_body,
            uploader_id=str(uploader_id),
        )
    except HTTPException:
        raise
    except Exception as error:
        raise _upload_error_response(error) from error


@app.post("/api/v1/admin/documents/{document_id}/validate")
def admin_validate_document(
    document_id: UUID,
    request: DocumentValidateRequest | None = Body(default=None),
    identity: dict = Depends(enforce_admin_rate_limit),
):
    actor_id = _require_super_admin(identity)

    try:
        return validate_staged_document(
            document_id=str(document_id),
            actor_id=str(actor_id),
            validation_report=(
                request.validation_report if request is not None else None
            ),
        )
    except (ValueError, DocumentLifecycleError) as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected document validation failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.post("/api/v1/admin/documents/{document_id}/publish")
def admin_publish_document(
    document_id: UUID,
    request: DocumentPublishRequest | None = Body(default=None),
    identity: dict = Depends(enforce_admin_rate_limit),
):
    actor_id = _require_super_admin(identity)

    try:
        return publish_document(
            document_id=str(document_id),
            actor_id=str(actor_id),
            remarks=request.remarks if request is not None else None,
        )
    except (ValueError, DocumentLifecycleError) as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected document publication failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.post("/api/v1/admin/releases/{release_id}/validate")
def admin_validate_release(
    release_id: UUID,
    identity: dict = Depends(enforce_admin_rate_limit),
):
    actor_id = _require_super_admin(identity)

    try:
        return validate_release(
            release_id=str(release_id),
            actor_id=str(actor_id),
        )
    except (ValueError, DocumentLifecycleError) as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected release validation failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.post("/api/v1/admin/releases/{release_id}/publish")
def admin_publish_release(
    release_id: UUID,
    request: DocumentPublishRequest | None = Body(default=None),
    identity: dict = Depends(enforce_admin_rate_limit),
):
    actor_id = _require_super_admin(identity)

    try:
        return publish_release(
            release_id=str(release_id),
            actor_id=str(actor_id),
            remarks=request.remarks if request is not None else None,
        )
    except (ValueError, DocumentLifecycleError) as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected release publication failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.get("/api/v1/admin/releases")
def admin_list_releases(
    identity: dict = Depends(enforce_admin_rate_limit),
):
    _require_super_admin(identity)

    try:
        return {"releases": list_releases()}
    except DocumentLifecycleError as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected release listing failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error


@app.get("/api/v1/admin/releases/{release_id}")
def admin_get_release(
    release_id: UUID,
    identity: dict = Depends(enforce_admin_rate_limit),
):
    _require_super_admin(identity)

    try:
        return get_release(release_id=str(release_id))
    except (ValueError, DocumentLifecycleError) as error:
        raise _lifecycle_error_response(error) from error
    except Exception as error:
        logger.error(
            "Unexpected release lookup failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred.",
        ) from error
