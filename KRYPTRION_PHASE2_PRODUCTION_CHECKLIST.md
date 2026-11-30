# KRYPTRION Phase II — Production Deployment & Security Checklist

> **Status note:** This checklist reflects local API hardening and code review only. Live staging validation, Linux container builds, database migrations/RLS verification, and PDF restoration remain required before any production cutover.

---

## 1. Mandatory Pre-Deployment Blockers

Complete every item below before building/promoting a production release or running database ingestion:

- [ ] **Restore clean knowledge base PDF (`data/roles/KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf`)**:
  - The workspace file currently contains prepended CLI command text (`& .\.venv\Scripts\python.exe .\.local_phase2_chunk_diagnostic.py%PDF-1.4\n`) and has SHA-256 `c0c4eeb120a1726ca8682bd5e99af8b60bed40122dfaa32e196d6d47b2e1be41` (`2,807,641` bytes).
  - No clean backup copy exists inside the repository.
  - Obtain the uncorrupted original PDF from trusted external storage/source control and verify its SHA-256 matches `3dc5ae7749f771aad1acaf0d0191e462897edda4d6e7085c3ceeeda4fc9016b1` before running ingestion.
- [ ] **Resolve dual-control vs self-approval governance conflict**:
  - `README.md` requires separation of duties ("The uploader must not approve their own submission.").
  - `migrations/001_document_lifecycle.sql` currently drops `approval_no_self_approval` and removes the self-approval guard inside `rag.approve_document`.
  - Restore dual control or formally amend `README.md` before applying `migrations/001_document_lifecycle.sql`.
- [ ] **Rotate all credentials previously stored in local `.env` files**:
  - Provision fresh production values for LLM provider keys (`GROQ_API_KEY` or `XAI_API_KEY`), Supabase publishable key, `SUPABASE_DB_URL`, `SUPABASE_APPROVAL_DB_URL`, and the four least-privilege role reader connections (`RAG_SOC_READER_DB_URL`, `RAG_SECURITY_READER_DB_URL`, `RAG_IT_READER_DB_URL`, `RAG_ADMIN_READER_DB_URL`).
  - Inject runtime secrets via your orchestrator/secret manager; never commit `.env` or bake `.env` into Docker images.

---

## 2. Production Configuration Verification

Verify all environment variables against `.env.example` and `src/config.py`:

- [ ] `APP_ENV=production`
- [ ] `DEBUG=false`
- [ ] `CORS_ALLOW_ALL=false` (validation fails closed if `true` or `DEBUG=true` in production)
- [ ] `CORS_ALLOWED_ORIGINS` set strictly to explicit trusted `https://` frontend origins (comma-separated; wildcards `*`, URL userinfo `user:pass@`, paths, queries, and plaintext `http://` are rejected in production; empty if strictly same-origin)
- [ ] `RATE_LIMIT_ENABLED=true` with vetted thresholds (`CHAT_RATE_LIMIT_REQUESTS`, `CHAT_RATE_LIMIT_WINDOW_SECONDS`, `ADMIN_RATE_LIMIT_REQUESTS`, `ADMIN_RATE_LIMIT_WINDOW_SECONDS`)
- [ ] `READINESS_PROBE_TIMEOUT_SECONDS` (default `3.0`, bounded `0 < t <= 30.0`)
- [ ] `READINESS_CACHE_TTL_SECONDS` (default `10.0`, bounded `0 <= t <= 300.0`)
- [ ] `SUPABASE_URL`, `SUPABASE_JWKS_URL`, `SUPABASE_JWT_ISSUER` all use `https://` without URL userinfo, plus non-placeholder `SUPABASE_PUBLISHABLE_KEY`
- [ ] `LLM_PROVIDER` (`groq` or `xai`) and its corresponding non-placeholder API key are set
- [ ] `EMBEDDING_MODEL=sentence-transformers/all-MiniLM-L6-v2` and `EMBEDDING_DIMENSIONS=384`

---

## 3. Reverse Proxy, TLS, and Scaling Controls

- [ ] Terminate HTTPS/TLS at the ingress/reverse proxy and reject plaintext external HTTP traffic.
- [ ] Forward trusted proxy headers only from the ingress hop; the container `CMD` passes `--proxy-headers --no-server-header`.
- [ ] Enforce HSTS (`Strict-Transport-Security`) and request body limits at the TLS-terminating reverse proxy.
- [ ] Container runs as unprivileged user `kryptrion` (UID `10001`).
- [ ] **Rate-limiting architecture note:** `api.py` uses an in-memory per-process `_SlidingWindowRateLimiter`. Keep `--workers 1` per container unless shared distributed rate limiting is enforced at the reverse proxy/gateway tier across workers and replicas.

---

## 4. Packaging, Linux Dependencies & Embedding Cache

- [ ] **Validate Linux dependency build and generate hashed Linux lockfile:**
  - `requirements-lock.txt` separates runtime production dependencies from dev/test tools (`pytest`, `iniconfig`, `pluggy`, unused `faiss-cpu`, `langchain-community`, `langgraph`, `python-docx`), constrains `colorama` to `sys_platform == "win32"`, and specifies `torch>=2.15.0,<2.16.0` for CPU wheel compatibility.
  - Because `requirements-lock.txt` has not yet been built on Linux Python 3.13, generate and verify a `--require-hashes` lockfile (`pip-compile` / `uv pip compile`) inside a Linux `python:3.13-slim` environment before production release.
- [ ] **Container image build & runtime checks:**
  - `Dockerfile` installs `ca-certificates` and `libgomp1`, installs CPU-only PyTorch from `https://download.pytorch.org/whl/cpu` prior to `requirements-lock.txt`, pre-fetches `sentence-transformers/all-MiniLM-L6-v2` when `PREFETCH_EMBEDDING_MODEL=true`, and sets writable cache directories under `/app/.cache` owned by `kryptrion`.
  - If building/running air-gapped (`PREFETCH_EMBEDDING_MODEL=false`), mount the pre-populated embedding cache to `/app/.cache` and set `HF_HUB_OFFLINE=1` at runtime.
  - Confirm `docker build` passes cleanly in CI before promoting an image.

---

## 5. Health & Readiness Probe Contract

Configure orchestrator probes separately:

- [ ] **Liveness probe:** `GET /health` or `GET /health/live` -> returns `200 {"status": "healthy", ...}` without calling external dependencies.
- [ ] **Readiness probe:** `GET /health/ready` or `GET /ready` -> uses bounded TTL caching (`READINESS_CACHE_TTL_SECONDS`, default `10s`) and single-flight request coalescing so concurrent or repeated probes reuse cached/in-flight results instead of hammering JWKS or opening repeated PostgreSQL connections.
- [ ] **Readiness dependency contract (sanitized `"ok"` / `"unavailable"` only):**
  - `auth_config`: validates `SUPABASE_URL`, `SUPABASE_JWKS_URL`, `SUPABASE_JWT_ISSUER` (`https://` in production, no userinfo), and non-placeholder `SUPABASE_PUBLISHABLE_KEY`.
  - `llm_config`: validates non-placeholder active provider API key (`GROQ_API_KEY` or `XAI_API_KEY`).
  - `jwks`: bounded-timeout GET to `SUPABASE_JWKS_URL` rejecting HTTP redirects cleanly (`_NoRedirectHandler`), validating JSON `keys`.
  - `database`: verifies all four role-specific reader DB URLs (`soc_analyst`, `security_engineer`, `it_operations`, `super_admin`) are configured via `get_reader_connection()` and executes one `SELECT 1` health query on `soc_analyst` (never opening submission/approval privileged connections on readiness probes).
  - `embedding`: verifies `get_embedding_model()` resolves/loads cleanly under the configured cache/network mode.
- [ ] Verify security headers on API responses (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and `Cache-Control: no-store` / `Pragma: no-cache` on `/api/*`, `/health/ready`, `/ready`, and error responses).

---

## 6. Live Staging / Pre-Cutover Verification

- [ ] Apply reviewed database schemas and verify RLS + least-privilege grants across `rag` tables for `soc_analyst`, `security_engineer`, `it_operations`, and `super_admin`.
- [ ] Verify ES256 JWKS verification rejects missing, expired, malformed, wrong-issuer, wrong-audience, and unapproved-account tokens.
- [ ] Verify Super Admin isolation and role-scoped retrieval across all four roles.
- [ ] Test CORS preflight/simple requests from allowed and disallowed origins, plus `429` + `Retry-After` rate limiting.
- [ ] Re-ingest clean `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf` (`3dc5ae77...`) and run end-to-end grounded RAG & abstention verification.
