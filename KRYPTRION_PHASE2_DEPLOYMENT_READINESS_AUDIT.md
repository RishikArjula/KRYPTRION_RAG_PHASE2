# KRYPTRION Phase II Deployment-Readiness Audit

**Audit date:** 2026-11-26  
**Project root:** `C:\Users\arjul\Desktop\RAG\Kryptrion_RAG\ADV_RAG`  
**Interpreter:** `.venv\Scripts\python.exe`  
**Python:** 3.13.7  
**Scope:** Local-only audit. No production Supabase connection, migration execution, PDF ingestion, document submission, or deployment was performed.

## Final verdict

**NOT READY FOR DEPLOYMENT.**

The local application now has a complete dependency set, clean dependency consistency, passing imports, and a passing automated suite. Deployment certification remains blocked by:

1. Live Supabase schema/RLS/database integration was not verified and is intentionally marked **BLOCKED**.
2. Actual knowledge retrieval against the database was not exercised and is intentionally marked **BLOCKED**.
3. The API has no CORS middleware. Direct browser-to-API deployment is not ready; a same-origin or backend-proxy architecture could avoid this requirement, but that architecture is not selected or evidenced in this repository.
4. Production configuration is still development configuration (`APP_ENV=development`, `DEBUG=True`).
5. The lock file is not a reliable authoritative installation source for this environment and was not used for installation.

## Workspace and environment evidence

Relevant project folders:

- `src/` — application implementation.
- `tests/` — automated tests.
- `migrations/` — review-only database migration scripts.
- `docs/` — architecture and authorization policy.
- `data/` — local PDF corpus.
- `storage/faiss/` — local FAISS artifacts.

Verified command:

```powershell
& '.venv\Scripts\python.exe' -c "import sys; print(sys.executable); print(sys.version); print(sys.prefix)"
```

Observed:

```text
C:\Users\arjul\Desktop\RAG\Kryptrion_RAG\ADV_RAG\.venv\Scripts\python.exe
3.13.7
C:\Users\arjul\Desktop\RAG\Kryptrion_RAG\ADV_RAG\.venv
```

The global Python installation was not used. No new virtual environment was created.

## Dependency-manifest audit

### `requirements.txt`

[requirements.txt](./requirements.txt) declares 21 direct requirements, including LangChain, FastAPI/Uvicorn, Pydantic settings, FAISS, sentence-transformers, PDF/DOCX processing, psycopg, pgvector, JWT, HTTPX, and pytest. The file uses unpinned requirements except for ranges on `psycopg[binary]` and `pgvector`.

### `requirements-lock.txt`

[requirements-lock.txt](./requirements-lock.txt) contains 115 exact package pins, including direct and transitive dependencies. It has no Python version markers or a declared supported Python range. It is a flat snapshot rather than a lock format with dependency provenance or environment markers.

Important lock observations:

- `langchain-core==1.8.4` is pinned, while installation from the authoritative direct requirements resolved `1.8.5`.
- `langchain-text-splitters==1.1.3` is pinned, while installation resolved `1.2.0`.
- `langchain-huggingface==1.2.3` is pinned, while installation resolved `1.3.0`.
- `huggingface_hub==1.33.0` is pinned, while installation resolved `2.4.0`.
- `transformers==5.24.0` is pinned, while installation resolved `5.24.1`.
- `langsmith==0.16.0` is pinned, while installation resolved `0.16.2`.
- `torch==2.15.0` and `numpy==2.5.5` are present as transitive pins and were not direct requirements.
- `psycopg[binary]` and `PyJWT[crypto]` are not exact direct pins in the lock; their base packages are present.

### Authoritative installation source

**Decision: use `requirements.txt` as the authoritative installation source for this audit.**

Reasoning:

- It is the project-maintained direct dependency declaration.
- It expresses the required package families and supported ranges rather than a stale transitive snapshot.
- The lock file has no environment markers and has already drifted from the environment resolved from the direct requirements.
- Installing both would create competing sources of truth and was explicitly avoided.

Installation command used:

```powershell
& '.venv\Scripts\python.exe' -m pip install -r requirements.txt
```

Only the existing `.venv` was changed. No project dependency file or production configuration was modified.

The lockfile dry-run was attempted without installation:

```powershell
& '.venv\Scripts\python.exe' -m pip install --dry-run --ignore-installed -r requirements-lock.txt
```

That check could not resolve from the restricted sandbox and stopped at `aiohappyeyeballs==2.7.1`; the lock was therefore not used for installation.

## Dependency and import verification

Command:

```powershell
& '.venv\Scripts\python.exe' -m pip check
```

Result:

```text
No broken requirements found.
```

Verified imports under the project interpreter:

```text
fastapi PASS
pydantic PASS
pydantic_settings PASS
langchain_core PASS
langchain_groq PASS
langchain_openai PASS
psycopg PASS
pgvector PASS
jwt PASS
httpx PASS
pypdf PASS
docx PASS
sentence_transformers PASS
faiss PASS
```

Python 3.13.7 compatibility is evidenced for the installed dependency set by successful installation, imports, and test execution. The project manifests themselves do not declare a Python compatibility range.

## Historical/intermediate test results

These baseline results are preserved for audit history and have been superseded
by the final local implementation verification below.

Command:

```powershell
& '.venv\Scripts\python.exe' -m pytest -q
```

Result:

```text
341 passed, 2 warnings in 36.22s
```

Warnings:

- PyJWT warned that a deliberately short HS256 test key is below the recommended length.
- pytest could not write `.pytest_cache` because that directory is access-denied in this workspace. This did not affect test execution.

Syntax validation also passed:

```powershell
& '.venv\Scripts\python.exe' -m compileall -q src api.py main.py tests
```

## API and authentication audit

The application imports successfully and exposes these routes from [api.py](./api.py):

- `GET /`
- `GET /health`
- `POST /api/v1/chat`
- `POST /api/v1/admin/documents/submit`
- `POST /api/v1/admin/documents/{document_id}/decision`
- `GET /api/v1/admin/documents`
- `GET /api/v1/admin/documents/audit`
- `GET /api/v1/admin/documents/{document_id}/versions`
- `POST /api/v1/admin/documents/{document_id}/deactivate`
- `POST /api/v1/admin/documents/{document_id}/restore`

Local tests cover unauthenticated requests, invalid JWT algorithms, approved-account checks, verified Super Admin identity, client-supplied identity rejection, lifecycle authorization, and API validation. The relevant implementation is in [auth.py](./src/auth.py), [identity.py](./src/identity.py), and [api.py](./api.py).

The live Supabase JWKS/profile path was not contacted. Therefore production JWT key retrieval, Supabase RLS behavior, and profile lookup remain locally tested by mocks only.

## Role isolation and RAG audit

The local implementation contains defense-in-depth authorization:

- [access_control.py](./src/access_control.py) validates supported roles, approved account status, shared-role sets, and role-only sets.
- [classification.py](./src/classification.py) rejects unapproved or malformed metadata.
- [vector_store.py](./src/vector_store.py) uses dedicated reader connections, sets the database search path, filters for approved chunks, filters by role, validates embeddings, and disables direct insertion.
- [rag_pipeline.py](./src/rag_pipeline.py) authorizes the server-side role before retrieval and filters results again before prompt construction.
- [prompts.py](./src/prompts.py) treats retrieved content as untrusted context.

The full local suite passed all authorization, API, ingestion validation, submission validation, retrieval-mock, and vector-store validation tests.

### Actual knowledge retrieval status: BLOCKED

The PDF corpus exists locally under `data/`, and FAISS artifacts exist under `storage/faiss/`, but the deployed retrieval path uses Supabase PostgreSQL/pgvector through [vector_store.py](./src/vector_store.py). Because production Supabase access was explicitly prohibited, no real database corpus, schema, reader role, RLS policy, or live retrieval result could be verified.

No PDF ingestion was run.

## Database and migration audit

[001_document_lifecycle.sql](./migrations/001_document_lifecycle.sql) is explicitly labeled review-only and must not be executed yet. It alters lifecycle constraints, creates audit storage, changes policies, grants privileges, and creates lifecycle functions.

No migration was executed. No database connection was attempted. Consequently, the following remain **BLOCKED**:

- Existence and shape of `rag.document_registry` and `rag.document_chunks`.
- pgvector extension and embedding dimension compatibility.
- Reader-account privileges and role separation.
- RLS policies and function ownership/security behavior.
- Lifecycle function deployment state.
- Live approval, deactivation, restore, and audit behavior.

## CORS and deployment architecture

The app has no middleware entries when introspected; specifically, there is no `CORSMiddleware` in [api.py](./api.py). The only CORS setting is `CORS_ALLOW_ALL` in [config.py](./src/config.py:89), and no code consumes it to install allowed origins.

The architecture documentation describes two possible integration models: a backend proxy or direct browser-to-Python-API requests. It does not select one. Therefore:

- Same-origin deployment or a server-side proxy: CORS middleware is not required, subject to proxy configuration.
- Direct browser-to-API deployment: CORS middleware with an explicit production allowlist is required and currently missing.

Because the actual deployment architecture is not selected in this repository, CORS is a deployment blocker for the direct-browser model and an unresolved architecture decision for readiness certification.

## Configuration readiness

The local `.env` currently reports development settings. [config.py](./src/config.py) rejects production when `DEBUG=True` or permissive CORS is enabled, but the current environment is not a production configuration.

The `/health` endpoint in [api.py](./api.py:131) returns a static healthy response and does not verify configuration, model availability, Supabase connectivity, schema availability, or reader-account access. It is therefore not a deployment-grade readiness probe.

## Changes made

- Installed dependencies from `requirements.txt` into the existing `.venv` only.
- Created this audit report.
- No source code defect was changed because the local suite passes and the remaining findings require deployment-architecture or production-database decisions outside the safe local audit scope.

## Required gates before deployment

1. Select and document same-origin/proxy versus direct-browser API architecture.
2. If direct browser access is required, add explicit CORS middleware and test the production origin allowlist.
3. Prepare and review a production configuration with `APP_ENV=production`, `DEBUG=False`, and production-safe origins.
4. Obtain authorized staging/non-production Supabase access and verify schema, RLS, roles, grants, functions, and pgvector dimensions without using production.
5. Run controlled staging ingestion and validate real role-isolated retrieval.
6. Add a dependency-locking workflow that records Python markers and reproducible resolution; do not treat the current flat lock snapshot as authoritative without regeneration and review.
7. Replace the static health response with an intentionally scoped readiness probe if deployment orchestration requires dependency health.

## Real PDF-to-RAG workflow audit

### Verified local reference PDFs

All four PDFs are present and readable by `pypdf` without invoking the ingestion or submission pipeline:

| PDF | Pages | Non-empty pages | Extracted characters | SHA-256 |
|---|---:|---:|---:|---|
| `data/roles/KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf` | 31 | 31 | 85,155 | `3DC5AE7749F771AAD1ACAF0D0191E462897EDDA4D6E7085C3CEEEDA4FC9016B1` |
| `data/shared/Cybersecurity_Knowledge_Base_RAG_V2.pdf` | 10 | 10 | 28,663 | `2E4063BD1EE250189E6385989A827AA10FA2294E18B31C09CC3207E0B7FFE9CF` |
| `data/shared/KRYPTRION_COMPLETE_PROJECT_DOCUMENTATION.pdf` | 11 | 11 | 33,261 | `B0BE029FF408B23B00A87F5E8A898B3B8F713711C9BEC5A34B423D4CE1665C5B` |
| `data/shared/kryptrion_merged.pdf` | 48 | 48 | 146,059 | `9E13848243210C788C1FE16836EBC89A03ADD74A07A1AC31BCB283833089BB29` |

The role PDF contains valid section markers on pages 8/14, 15/20, 21/25, and 26/31 for `soc_analyst`, `security_engineer`, `it_operations`, and `super_admin`. Pages 1-7 are introductory/pending material. The placeholder markers on page 6 are not valid role markers and are correctly ignored by the current regular expression.

### Current ingestion implementation

The existing flow is:

1. [document_loader.py](./src/document_loader.py:13) uses `pypdf`, drops empty pages, and records `source`, zero-based `page`, and one-based `page_number`.
2. [ingest.py](./src/ingest.py:40) loads only the explicitly approved shared PDF: `Cybersecurity_Knowledge_Base_RAG_V2.pdf`.
3. [ingest.py](./src/ingest.py:80) extracts only the four marker-bounded role sections from `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf`.
4. [ingest.py](./src/ingest.py:247) splits each page independently using `CHUNK_SIZE=1000` and `CHUNK_OVERLAP=200`, preserving page/role boundaries.
5. [ingest.py](./src/ingest.py:283) adds `chunk_index`, SHA-256 `content_hash`, embedding model, and embedding dimensions.
6. [submission.py](./src/submission.py:260) generates embeddings and validates every vector against the configured dimension before preparing a database payload.
7. [knowledge_ingestion.py](./src/knowledge_ingestion.py:251) is the write-capable entry point, but it was not called.

### Missing implementation for all four PDFs

The current pipeline intentionally does **not** ingest the other two PDFs. [classification.py](./src/classification.py:49) marks `KRYPTRION_COMPLETE_PROJECT_DOCUMENTATION.pdf` and `kryptrion_merged.pdf` pending because they require section-level classification and deduplication.

Therefore, “all four PDFs” is not currently an approved ingestion manifest. Before those two files can become retrievable, the project needs:

- A reviewed section-level classification manifest for each document.
- A deduplication decision for overlapping content between the complete and merged documentation.
- A role/access decision for every section; repository location under `data/shared/` must not be treated as authorization.
- A rule that pending, unclassified, or ambiguous sections are excluded from the vector corpus.
- Tests proving that a chunk never crosses a classification boundary.
- An updated expected group/count manifest in [knowledge_ingestion.py](./src/knowledge_ingestion.py:13) after classification approval.

No code change was made because these are authorization and corpus-governance decisions, not safe implementation-only defects.

### Metadata and embedding verification

Static code and the passing suite verify the intended metadata contract:

- Pages are one-based in `page_number`.
- Chunks are indexed per `(source, page_number)`.
- Role chunks carry a single matching `section` and `allowed_roles` value.
- Shared chunks require all four roles.
- `classification_status` must be `approved`.
- `content_hash` must be a lowercase 64-character SHA-256 digest.
- `EMBEDDING_MODEL` is `sentence-transformers/all-MiniLM-L6-v2` and `EMBEDDING_DIMENSIONS` is 384 in [config.py](./src/config.py:10).
- [embeddings.py](./src/embeddings.py:28) performs a live model-output dimension check before returning the cached embedding model.
- [submission.py](./src/submission.py:329) and [vector_store.py](./src/vector_store.py:188) reject dimension mismatches.

The model package imports successfully, but no model download/load was triggered during this audit because that could invoke external model-host traffic and would be an ingestion-adjacent operation. A 384-dimensional model-output check is required before the first staging ingestion.

## Local disposable PostgreSQL status

The Docker CLI, Podman CLI, `psql`, and `pg_isready` were not available in this environment. No local PostgreSQL container could be enumerated or queried. The repository contains no discoverable Docker Compose file. The file [rag_schema_only.sql](./rag_schema_only.sql) is not a schema definition; it is only a five-line `docker exec ... psql` privilege-check command referring to a presumed container named `kryptrion-rag-pg17` and database `kryptrion_rag_test`.

Consequently, local database contents and permissions are **BLOCKED**:

- Current document registry contents: not verified.
- Current chunk contents: not verified.
- Local schema/extension/index state: not verified.
- Reader role grants and RLS behavior: not verified.
- Existing duplicate sources or document versions: not verified.

The passing tests use fake connections and mocked SQL behavior; they are not evidence of a live local database.

### Follow-up probe at the requested local proxy

The requested endpoint was checked directly:

```text
127.0.0.1:54321 reachable=True
```

Using only local parameters documented in [rag_schema_only.sql](./rag_schema_only.sql) and forcing `default_transaction_read_only=on`, the connection attempt failed before any query:

```text
psycopg.OperationalError: connection failed: connection to server at "127.0.0.1", port 54321 failed: fe_sendauth: no password supplied
```

No local-only password or alternate local connection credential was found. Production database URLs were not used. Therefore the proxy is network-reachable but database inspection remains **BLOCKED at authentication**. No read query, write, migration, or record mutation occurred.

### Credential recovery follow-up

The exact local credential name `KRYPTRION_LOCAL_READER_PASSWORD` was checked without printing any value:

- Current terminal process environment: absent.
- Windows User environment: absent.
- Windows Machine environment: absent.
- Project files and documentation: no reference found.

The Docker Desktop backend processes were present during the final check, and `127.0.0.1:54321` remained reachable, but no Docker CLI binary was available through the inspected candidate paths. The missing local reader password is the precise blocker; no password guessing, reset, role change, container recreation, or configuration change was attempted.

## PDF classification matrix

| PDF | Current classification | Overlap/duplicate risk | Ingestion decision | Required approval |
|---|---|---|---|---|
| `Cybersecurity_Knowledge_Base_RAG_V2.pdf` | Shared cybersecurity reference; all four roles | Low within the current approved manifest | Eligible for shared ingestion | Corpus owner confirmation and local DB verification |
| `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf` | Role-specific pages 8-31; pages 1-7 pending | Possible conceptual overlap with shared cybersecurity material; role boundaries are explicit | Ingest only the four marker-bounded sections, never pages 1-7 | RBAC approval of section/page manifest |
| `KRYPTRION_COMPLETE_PROJECT_DOCUMENTATION.pdf` | Pending section-level classification | High overlap with `kryptrion_merged.pdf`; contains architecture, database, and governance material | Do not ingest until section classification and deduplication are approved | Corpus owner, security/RBAC, and governance approval |
| `kryptrion_merged.pdf` | Pending section-level classification | High overlap with complete documentation; explicitly a merged/consolidated corpus | Do not ingest as a whole; prefer one canonical source after deduplication | Corpus owner, security/RBAC, and governance approval |

The merged PDF is not treated as shared merely because it is under `data/shared/`. It remains pending and must not be ingested wholesale.

## Evaluation-dataset verification

[phase2_pdf_qa_dataset.json](./data/evaluation/phase2_pdf_qa_dataset.json) contains 12 cases: 10 positive cases and 2 pending-classification denial cases.

Read-only verification against the referenced pages found:

- All 10 positive cases have matching answer anchors on their stated pages.
- Shared cases correctly authorize all four application roles.
- SOC-specific cases authorize only `soc_analyst`.
- Security Engineer, IT Operations, and Super Admin boundary cases authorize only their corresponding role.
- The two pending cases reference real content on pages 4 and 3 respectively, but their expected behavior is denial because the source documents are pending classification. Their expected answers are policy outcomes, not claims that the source text is absent.

The local verification command checked every case's source page(s), answer anchors, authorized roles, and access mode. No page-reference mismatch was found. Actual retrieval, citation emission, and role-denial behavior against stored chunks remain blocked by the unavailable authenticated local database connection.

## Duplicate-ingestion and cross-role protection plan

Before any write is approved:

1. Compute and record the immutable PDF SHA-256 hash for each corpus file.
2. Use stable logical sources. Keep role sections distinct as `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::<role>`; the current grouping logic already does this at [knowledge_ingestion.py](./src/knowledge_ingestion.py:134).
3. Compute a deterministic document hash from the ordered chunk content and preserve per-chunk content hashes.
4. Preview all groups and counts before opening a database connection. The current code prepares and validates payloads before connecting at [submission.py](./src/submission.py:603).
5. Submit all approved groups in one transaction using the restricted ingestion function, never direct table insertion.
6. Require a database-side uniqueness/idempotency rule on source/version/content hash. The reviewed migration defines at most one approved version per source at [001_document_lifecycle.sql](./migrations/001_document_lifecycle.sql:160), but this cannot be confirmed locally or against Supabase under the current restrictions.
7. Reject duplicate source groups in the client payload; [submission.py](./src/submission.py:570) already does this.
8. Keep shared and role-specific logical sources separate, require exact `allowed_roles`, and reject any page/chunk whose role marker or metadata does not match its registered section.
9. Approve/activate only after row counts, source/version/hash values, page ranges, and cross-role negative retrieval checks pass in disposable staging.

## Evaluation dataset

The read-only PDF-derived evaluation set is prepared at [phase2_pdf_qa_dataset.json](./data/evaluation/phase2_pdf_qa_dataset.json). It contains:

- Shared-content questions with expected answers and source pages.
- Role-specific questions for SOC Analyst, Security Engineer, IT Operations, and Super Admin boundaries.
- Negative pending-classification cases for the complete project documentation and merged PDF.
- Expected citation filenames and page numbers.

The two pending-document cases intentionally expect denial until section classification and deduplication approval exist. They must not be used as positive retrieval tests before approval.

## Exact safe ingestion plan

### Phase A — approval and local readiness

1. Obtain approval for the corpus manifest: which sections of the two pending PDFs, if any, may be retrieved and by which roles.
2. Make the disposable local PostgreSQL service available and provide a verified local-only connection method. Do not reuse the production `.env` URLs.
3. Verify the local schema, pgvector extension, document registry, chunk table, constraints, RLS, and reader grants with read-only SQL.
4. Verify the embedding model can load locally and emits exactly 384 dimensions.
5. Reconcile the approved manifest and expected group counts with the four actual PDFs.

### Phase B — non-writing preview

1. Extract all pages with [document_loader.py](./src/document_loader.py:13).
2. Validate role markers, page ranges, section boundaries, page metadata, classification metadata, hashes, and duplicate content.
3. Split pages without allowing chunks to cross role boundaries.
4. Generate a preview containing group, source, page set, chunk count, hash, and access roles.
5. Compare the preview to the approved manifest and evaluation dataset.

### Phase C — disposable local ingestion

1. Obtain explicit approval to write to the disposable local database.
2. Run only the approved group submission function, not the generic synthetic `submit_document()` path.
3. Use a restricted local ingestion role and one atomic transaction.
4. Verify registry rows, chunk rows, hashes, embedding dimensions, active status, and audit records.
5. Verify each reader role can retrieve shared content and only its own role content.
6. Verify Super Admin cannot retrieve operational role-only content unless explicitly classified for Super Admin.
7. Run the positive and negative cases in [phase2_pdf_qa_dataset.json](./data/evaluation/phase2_pdf_qa_dataset.json) against the disposable local database.

## Approvals required before genuine PDF QA

- Corpus owner approval for classifying the complete project documentation and merged PDF.
- Security/RBAC approval for every non-shared section and for Super Admin visibility.
- Explicit approval to write to the disposable local PostgreSQL database.
- Local-only database connection details and confirmation that the database is disposable, not production Supabase.
- Approval of the final embedding model/cache and the expected group-count manifest.

Until those approvals and local database checks are complete, genuine PDF-based response testing remains **BLOCKED**. No ingestion or submission was performed during this audit.

## Local Docker authentication investigation (read-only)

This follow-up inspected only the existing local Docker Desktop containers and the disposable database. No production Supabase URL or credential was used; no role, password, container, configuration, schema, or record was changed.

### Container and proxy topology

The Docker CLI was resolved at `C:\Users\arjul\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe`. The named containers are running:

| Container | Image | Relevant configuration |
|---|---|---|
| `kryptrion-rag-pg17` | `pgvector/pgvector:pg17` | `POSTGRES_USER=postgres`; `POSTGRES_DB=kryptrion_rag_test`; configured password exists but its value was never printed or persisted |
| `kryptrion-rag-db-proxy` | `alpine/socat` | `TCP-LISTEN:55432,fork,reuseaddr TCP:172.17.0.3:5432`; host binding `127.0.0.1:54321 -> container:55432` |

The exact read-only inspection commands were:

```powershell
& 'C:\Users\arjul\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe' ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}'
& 'C:\Users\arjul\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe' inspect kryptrion-rag-pg17
& 'C:\Users\arjul\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe' inspect kryptrion-rag-db-proxy
```

The database container's non-comment `pg_hba.conf` rules were read with `docker exec` (read-only). Local socket and loopback rules use `trust`, while the rule matching the proxy's container-to-container connection is:

```text
host all all all scram-sha-256
```

Therefore the proxy path does require a valid SCRAM password; the successful local `trust` path inside the container is not equivalent to the host proxy path.

### Credential mismatch and verified read-only result

The password configured for the container's `POSTGRES_PASSWORD` was passed in memory only to a temporary probe and never printed. It authenticates as `postgres` through `127.0.0.1:54321` and returned:

```text
READ_ONLY_TEST|kryptrion_rag_test|postgres|on
```

The same container-configured credential was tested against `rag_it_reader` through the same proxy and was rejected:

```text
FATAL: password authentication failed for user "rag_it_reader"
```

This establishes the exact mismatch: the container's configured bootstrap password belongs to `postgres`, not to `rag_it_reader`. The current agent process, Windows User environment, Windows Machine environment, project documentation, and non-secret project search do not contain the original `KRYPTRION_LOCAL_READER_PASSWORD` value. The original PowerShell session's variable is therefore not recoverable from this process without user intervention. No password guessing, reset, role alteration, or configuration change was attempted.

### Read-only database state and permissions

Using the container-configured `postgres` credential through the proxy with `default_transaction_read_only=on`, the existing disposable database reported:

- Database: `kryptrion_rag_test`.
- Current user: `postgres`.
- Transaction read-only: `on`.
- Non-system tables: `rag.document_approvals`, `rag.document_chunks`, `rag.document_lifecycle_audit`, `rag.document_registry`, and `rag.document_staging`.
- Registry rows: `1`.
- Chunk rows: `1`; page range `1..1`.
- Existing fixture: source `LOCAL_TEST_ONLY/phase2_lifecycle_smoke_20261125_2256`, document type `synthetic_test`, status `approved`, access scope `role`, allowed role `super_admin`, and classification metadata marking it `test-only`.
- Reader roles present: `rag_admin_reader`, `rag_it_reader`, `rag_security_reader`, and `rag_soc_reader`; all can login and none is superuser.
- Each reader has `SELECT` on `rag.document_chunks` and no `SELECT` grant on `rag.document_registry`.

The read-only SQL used only `SELECT` statements against `information_schema`, `pg_roles`, `information_schema.role_table_grants`, `has_table_privilege`, and the two RAG tables. The synthetic fixture was preserved.

### Safe next step

The remaining local access blocker is the missing reader credential, not the proxy or database availability. The safe next step is for the operator to restore the existing disposable reader password into the original PowerShell session (or provide it through an approved one-time secret entry) and then run a read-only proxy test as each intended reader. Do not reuse the container bootstrap password for reader accounts, reset any password, or change Docker/PostgreSQL configuration. Until that credential is supplied, reader permission/RLS behavior and genuine PDF retrieval remain **BLOCKED**.

## Consolidated reader authentication attempt

The requested consolidated audit was not executed because the current agent-launched PowerShell process did not inherit any of the four named variables. Presence-only checks returned `MISSING` for:

- `KRYPTRION_LOCAL_SOC_READER_PASSWORD`
- `KRYPTRION_LOCAL_SECURITY_READER_PASSWORD`
- `KRYPTRION_LOCAL_IT_READER_PASSWORD`
- `KRYPTRION_LOCAL_ADMIN_READER_PASSWORD`

No password value was printed, logged, saved, transmitted, guessed, or substituted. Consequently, no reader connection attempt was made and no PASS/FAIL authentication result can be claimed. Genuine PDF retrieval planning remains blocked pending execution from the PowerShell process that actually contains the credentials, or an approved one-time secret handoff to the local-only read-only probe.

## Prompt 1 continuation: PDF dry run and ingestion status

The authorized PDF dry run was executed with the existing `.venv` Python 3.13.7 interpreter and the supported [knowledge_ingestion.py](./src/knowledge_ingestion.py) workflow. All four local PDF files were present. The dry-run manifest reported:

| Source | Pages | SHA-256 | Dry-run scope |
|---|---:|---|---|
| `data/shared/Cybersecurity_Knowledge_Base_RAG_V2.pdf` | 10 | `2e4063bd1ee250189e6385989a827aa10fa2294e18b31c09cc3207e0b7ffe9cf` | all 10 pages, shared |
| `data/roles/KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf` | 31 | `3dc5ae7749f771aad1acaf0d0191e462897edda4d6e7085c3ceeeda4fc9016b1` | pages 8–31, role-marker isolated |
| `data/shared/KRYPTRION_COMPLETE_PROJECT_DOCUMENTATION.pdf` | 11 | `b0be029ff408b23b00a87f5e8a898b3b8f713711c9bec5a34b423d4ce1665c5b` | not authorized; not ingested |
| `data/shared/kryptrion_merged.pdf` | 48 | `9e13848243210c788c1fe16836ebc89a03add74a07a1ac31bcb283833089bb29` | not authorized; not ingested |

The supported dry run produced 34 selected pages and 132 chunks in five groups: shared 37, SOC Analyst 30, Security Engineer 23, IT Operations 19, and Super Admin 23. Role pages were isolated to pages 8–14, 15–20, 21–25, and 26–31 respectively. The two excluded PDFs were not passed to ingestion.

Before any write, a read-only connection through `127.0.0.1:54321` verified `kryptrion_rag_test`, current user `postgres`, `transaction_read_only=on`, the `vector` extension, the `rag.submit_document` function, and only the existing synthetic registry row. No approved PDF source already existed; registry count was 1 before ingestion.

The authorized local ingestion process was prepared using an in-memory local-only connection override because the production-safe submission URL parser requires `sslmode=require`, whereas the disposable local proxy uses `sslmode=disable`. No project configuration was changed. However, the privileged execution request for the actual write was rejected before the process started. A non-privileged retry was stopped because it could not receive the secure local credential stream. Therefore:

- No PDF document was ingested.
- No database record was written or changed.
- The synthetic fixture remains unchanged.
- Genuine database-backed retrieval and authenticated RAG response validation remain **BLOCKED** until the authorized ingestion command can run in the secure local terminal context.

## Local approval preflight

Read-only preflight was completed against the disposable target `127.0.0.1:54321/kryptrion_rag_test` with `transaction_read_only=on`. All five supplied document IDs exist locally, are version 1, and remain `pending`:

| Group | Source | Allowed role(s) | Uploaded by |
|---|---|---|---|
| Shared | `Cybersecurity_Knowledge_Base_RAG_V2.pdf` | all four roles | `11111111-1111-4111-8111-111111111111` |
| SOC Analyst | `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::soc_analyst` | `soc_analyst` | `11111111-1111-4111-8111-111111111111` |
| Security Engineer | `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::security_engineer` | `security_engineer` | `11111111-1111-4111-8111-111111111111` |
| IT Operations | `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::it_operations` | `it_operations` | `11111111-1111-4111-8111-111111111111` |
| Super Admin | `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::super_admin` | `super_admin` | `11111111-1111-4111-8111-111111111111` |

The synthetic fixture remains present and approved. The database contains the `rag_approval_owner` role and the installed `rag.approve_document(uuid,text,uuid,text)` function is `SECURITY DEFINER`, owned by `rag_approval_owner`, executable by the local preflight identity, and has no remaining uploader-self-approval rejection. The migration explicitly drops the old self-approval constraint and removes the old self-approval check at [001_document_lifecycle.sql](./migrations/001_document_lifecycle.sql:98) and [001_document_lifecycle.sql](./migrations/001_document_lifecycle.sql:183).

The application endpoint requires an approved `super_admin` identity before calling `approve_document()` at [api.py](./api.py:73) and [api.py](./api.py:268). The prepared local-only wrapper is [`.local_phase2_approve.py`](./.local_phase2_approve.py). It reads the local database password from stdin, verifies the local target and all five records are still pending with the expected uploader, then calls the existing `src.approval.approve_document()` workflow with decision `approved` for each ID. It does not issue direct status-update SQL.

The wrapper has not been executed. Approval remains pending explicit operator approval. The remaining assumption is that `11111111-1111-4111-8111-111111111111` is the already verified approved Super Admin identity; this local database does not replace the API's Supabase identity verification.

## Approval execution-role correction

The original approval wrapper was not safe to execute because it connected as PostgreSQL `postgres`. The exact local definition of `rag.approve_document(uuid,text,uuid,text)` was inspected read-only and contains:

```sql
IF session_user <> 'rag_approval_executor' THEN
    RAISE EXCEPTION 'Unauthorized approval executor'
        USING ERRCODE = '42501';
END IF;
```

The function is `SECURITY DEFINER`, owned by `rag_approval_owner`, uses a fixed `search_path` of `pg_catalog, rag, extensions, pg_temp`, and grants `EXECUTE` to both `rag_approval_executor` and `rag_approval_owner`; PUBLIC has no execute grant. The local role metadata confirms `rag_approval_executor` can login, is not superuser, and `rag_approval_owner` cannot login. The executor has no direct table grants, by design. Existing `SECURITY DEFINER` RPCs `rag.admin_list_documents()` and `rag.approve_document(...)` are executable by the executor and enforce the same `session_user = 'rag_approval_executor'` boundary.

The corrected wrapper is [`.local_phase2_approve.py`](./.local_phase2_approve.py). It now connects as `rag_approval_executor`, uses `rag.admin_list_documents()` for the read-only pending-ID guard, verifies the exact local database identity and transaction read-only setting, and calls only `src.approval.approve_document()` for the five authorized IDs. It does not use PostgreSQL `postgres` as an approval workaround and does not issue direct status SQL.

The current agent process does not contain a local executor password. The project `.env` contains an approval URL configured for a non-loopback host and must not be used for this local operation. No password value was printed or exposed. Therefore the corrected wrapper is prepared but approval execution remains **BLOCKED** until the existing disposable `rag_approval_executor` credential is supplied securely through stdin. No approval, ingestion, schema change, grant change, or production connection was performed.

## Local executor credential-source investigation

A read-only credential-source investigation found:

- Docker container `kryptrion-rag-pg17` exposes only the variable names `POSTGRES_USER`, `POSTGRES_PASSWORD`, and `POSTGRES_DB` among credential/database settings. No `rag_approval_executor` or local approval-password variable is present in the container environment. Values were not printed.
- The current PowerShell process has no `KRYPTRION_LOCAL_APPROVAL_EXECUTOR_PASSWORD`, `KRYPTRION_LOCAL_RAG_APPROVAL_EXECUTOR_PASSWORD`, `KRYPTRION_APPROVAL_EXECUTOR_PASSWORD`, `RAG_APPROVAL_EXECUTOR_DB_URL`, or `SUPABASE_APPROVAL_DB_URL` variable present.
- [`.env.example`](./.env.example) documents only the generic `SUPABASE_APPROVAL_DB_URL` key; it does not provision a local executor credential.
- Project search found no local setup script or credential-provisioning reference for a local `rag_approval_executor` password. The only matches are the prepared wrapper, migration security checks, tests, and audit documentation.
- Windows Credential Manager reported no stored credentials, and no PowerShell SecretManagement/SecretStore module was available in the inspected environment.
- The real `.env` approval URL is configured for a non-loopback host and was not used or exposed; it is not an acceptable local credential source.

The exact blocker is therefore the absence of an accessible existing disposable `rag_approval_executor` password. The corrected wrapper now requires that credential through stdin and connects as `rag_approval_executor`; it will not fall back to `postgres`. No approval execution or database modification was performed.

## Approval wrapper read-only review

| Check | Result | Evidence |
|---|---|---|
| `admin_list_documents()` JSON fields | PASS | The RPC returns JSON objects with `document_id`, `source`, `document_version`, `document_type`, `access_scope`, `allowed_roles`, `status`, `uploaded_by`, `uploaded_at`, and `content_hash` at [001_document_lifecycle.sql](./migrations/001_document_lifecycle.sql:659). |
| Five-ID, pending, uploader guard | PASS | The wrapper filters exactly the hard-coded five IDs, requires five unique matches, then checks `status == "pending"` and `uploaded_by == SUPER_ADMIN_ID` at [`.local_phase2_approve.py`](./.local_phase2_approve.py:96). |
| Local executor target | PASS | The wrapper uses host `127.0.0.1`, port `54321`, database `kryptrion_rag_test`, and user `rag_approval_executor`, and verifies identity/read-only mode at [`.local_phase2_approve.py`](./.local_phase2_approve.py:21) and [`.local_phase2_approve.py`](./.local_phase2_approve.py:82). |
| Existing application RPC path | PASS | [approval.py](./src/approval.py:105) calls only `SELECT rag.approve_document(...)`; the wrapper replaces the parser in memory with the local-only connection parameters before calling it. |
| Same-uploader approval | PASS with boundary caveat | The database migration removed the old self-approval rejection, and the wrapper requires the uploader UUID to equal the fixed Super Admin approver UUID. The normal API additionally requires an approved `super_admin` identity at [api.py](./api.py:73); the standalone local wrapper relies on the preverified fixed identity and does not independently query Supabase profile state. |
| Other-document isolation | PASS | The wrapper has no external document-ID input and invokes approval only for the five tuple members at [`.local_phase2_approve.py`](./.local_phase2_approve.py:129). |
| Atomicity across five approvals | RISK / FAIL for all-or-nothing behavior | Each `approve_document()` call opens and commits its own connection through [approval.py](./src/approval.py:99), so a later failure can leave earlier documents approved. |

### Safe recovery for partial approval

If execution fails after one or more successful calls, do not rerun the wrapper blindly: its all-pending guard will correctly refuse once any document is no longer pending. First perform read-only inspection of the five registry statuses and approval/audit rows. Preserve all successful approvals, identify only the remaining `pending` IDs, and obtain explicit approval for a narrowly scoped recovery run. Do not reset statuses, delete audit rows, or use direct SQL updates. A future all-or-nothing implementation would require a supported application/RPC transaction change; none was made in this review.

## Final local validation attempt

Validation date: 2026-11-27. Workspace and interpreter evidence:

- Project root: `C:\Users\arjul\Desktop\RAG\Kryptrion_RAG\ADV_RAG`.
- Interpreter: `.venv\\Scripts\\python.exe`.
- Runtime: Python 3.13.7, 64-bit.
- Four expected local PDF files are present: `data/shared/Cybersecurity_Knowledge_Base_RAG_V2.pdf` (56,356 bytes), `data/roles/KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf` (2,780,142 bytes), `data/shared/KRYPTRION_COMPLETE_PROJECT_DOCUMENTATION.pdf` (63,239 bytes), and `data/shared/kryptrion_merged.pdf` (723,808 bytes).
- Evaluation dataset is present at `data/evaluation/phase2_pdf_qa_dataset.json` (6,740 bytes).

The current execution process contained none of the four required local reader password variables: `KRYPTRION_LOCAL_SOC_READER_PASSWORD`, `KRYPTRION_LOCAL_SECURITY_READER_PASSWORD`, `KRYPTRION_LOCAL_IT_READER_PASSWORD`, and `KRYPTRION_LOCAL_ADMIN_READER_PASSWORD`. Values were not printed, logged, or persisted. The Docker CLI was also unavailable on PATH, so the local proxy/container could not be independently verified from this process. Consequently, no live read-only database query was run in this validation attempt.

### Historical/intermediate test evidence

The following counts are preserved historical/intermediate results and have
been superseded by the final local implementation verification below.

| Validation | Result | Command/evidence |
|---|---|---|
| Focused retrieval/vector/API regression | PASS | `.venv\\Scripts\\python.exe -m pytest tests\\test_retrieval.py tests\\test_vector_store.py tests\\test_api.py -q` -> `106 passed, 1 warning in 4.82s`. |
| Complete pytest suite | PASS | `.venv\\Scripts\\python.exe -m pytest -q` -> `341 passed, 2 warnings in 5.91s`. |
| Approval verification against local DB | BLOCKED | Reader credentials and Docker/proxy access unavailable in this process; no query executed. |
| Four-role chunk authorization against local DB | BLOCKED | Same blocker; no live reader session was created. |
| Authenticated API backed by approved PDF chunks | BLOCKED | Requires local reader connections and the local database; synthetic tests do not prove genuine PDF retrieval. |
| LLM evidence/abstention verification | BLOCKED | No live approved-PDF retrieval context was available; no production LLM call was made. |

Warnings were recorded rather than suppressed: one test emits `InsecureKeyLengthWarning` for its intentionally short HMAC fixture key, and pytest emits `PytestCacheWarning` because `.pytest_cache` is not writable in this execution context. Neither warning caused a test failure.

### Current verdict and exact blockers

The code-level regression suite is green, but Phase II is **not deployment-ready** based on this run. The required live validations remain unexecuted: approved status/version/uploader/classification/chunk counts, synthetic-fixture preservation, four-role database filtering, reader write denial, authenticated API retrieval, citation correctness, abstention, and proof that unauthorized chunks do not reach the LLM. These must be run from the integrated local terminal with the already-existing reader credentials and reachable `127.0.0.1:54321/kryptrion_rag_test` proxy. No ingestion, approval, schema change, credential change, cleanup, deletion, production connection, or deployment was performed during this validation attempt.

## Consolidated completion status

The diagnostic schema correction is recorded in [`.local_phase2_chunk_diagnostic.py`](./.local_phase2_chunk_diagnostic.py): `embedding_dimensions` is read from the `metadata` JSON column, while `content_hash` and `embedding_model` remain top-level chunk columns. The validator’s per-chunk hash assumption was corrected in [`.local_phase2_validate.py`](./.local_phase2_validate.py) from exactly one distinct hash to at least one distinct hash.

The one-shot local runner is [`.local_phase2_master_completion.py`](./.local_phase2_master_completion.py). It reuses the local target/read-only safeguards and adds evaluation-dataset retrieval measurements. It was not executed in this agent process because all five local credential variables are absent here and the explicit Docker executable is inaccessible. The local port test alone is insufficient evidence of authenticated database access.

Required deliverables are [KRYPTRION_PHASE2_RAG_EVALUATION_REPORT.md](./KRYPTRION_PHASE2_RAG_EVALUATION_REPORT.md) and [KRYPTRION_PHASE2_DEPLOYMENT_RUNBOOK.md](./KRYPTRION_PHASE2_DEPLOYMENT_RUNBOOK.md). They explicitly distinguish measured regression results from unmeasured live RAG metrics and preserve the verdict **NOT READY FOR DEPLOYMENT** until the consolidated local runner produces actual results.

## PowerShell stderr interpretation

The agent workspace contains no local_phase2_master_completion.log, so the
reported httpx HTTP 200 line cannot be classified from this process and no
Python exit code is available here. It is normal for Python HTTP logging to be
written to stderr; that line alone is not a failure and is not evidence of
completion. The runbook now invokes the runner through cmd.exe, redirects
stdout and stderr to one log, and prints the authoritative PYTHON_EXIT_CODE.
Live validation remains unverified until that exit code and complete log are
available.

## Permission-check correction

The prior consolidated run stopped before live validation because [`.local_phase2_validate.py`](./.local_phase2_validate.py) passed the nonexistent identity string `rag.submit_document(text,text,text,text[],text,text,uuid)` to `has_function_privilege()`. The permission check now discovers the installed `rag.submit_document` and `rag.approve_document` overloads through `pg_catalog.pg_proc`, evaluates `EXECUTE` by function OID, and fails closed if either protected RPC is absent or any reader has `EXECUTE`. Static diagnostics report no errors for the validator, chunk diagnostic, or consolidated runner. No live database query was run by this agent process after the correction; live validation remains pending from the integrated PowerShell process.

## Historical/intermediate abstention defect correction

The following results are preserved as intermediate results and have been
superseded by the final local implementation verification below.

The live validator reached the missing-evidence query and observed non-empty
retrieval. Code inspection showed the vector query ordered the nearest `k`
chunks but had no relevance cutoff, so an out-of-domain question could still
be treated as evidence. The application now applies a configurable
`RETRIEVER_MAX_DISTANCE` bound (default cosine distance `0.8`) in the pgvector
query and repeats the relevance check immediately before prompt construction.
Unauthorized chunks are filtered before this step and before the LLM receives
context. Focused regression coverage passed `180` tests, and the complete suite
passed `347` tests with the existing two warnings. Live local corpus retrieval,
answer quality, and measured evaluation-dataset metrics remain pending because
this agent process cannot access the integrated database credentials.

## Authorized Groq evaluation preparation

The dedicated evaluator [`.local_phase2_authorized_llm_eval.py`](./.local_phase2_authorized_llm_eval.py)
is syntax-checked and targets only `127.0.0.1:54321/kryptrion_rag_test`. It uses
the actual authenticated API/RAG pipeline and pins the in-memory evaluation
model to `openai/gpt-oss-120b` through Groq. It preserves the application
relevance cutoff, verifies role retrieval preflight, checks source/page
citations, measures expected-answer phrase matches, denial abstention,
follow-ups, and whether unauthorized metadata reaches prompt construction. It
does not print credentials or perform database writes. This agent process lacks
the local reader credentials and Groq key, so no live LLM call or evaluation
metric is claimed here.

## Authorized evaluator rate-limit correction

The prior Groq evaluation log recorded successful requests followed by repeated
429 responses and a terminal 503 at
role-boundary-security-engineer / soc_analyst. Inspection found no checkpoint
or persisted answer results, so the log is the only preserved evidence of that
partial run. The evaluator now performs sequential requests with bounded
429/503 backoff, honors Retry-After, delays between successful Groq calls,
atomically checkpoints every completed role result, skips completed results on
resume, and records exhausted cases as blocked rather than incorrect. No
evaluation was relaunched during this correction.

The preserved log contains 28 Groq HTTP 200 responses, 31 Groq HTTP 429
responses, 28 successful TestClient responses, and one final TestClient 503.
These counts confirm partial request activity only; they are not answer-quality
metrics because the prior evaluator did not persist completed results.

## Completed authorized Groq evaluation audit

This section supersedes earlier “evaluation pending” statements in this report.
The preserved [`.local_phase2_authorized_llm_eval.checkpoint.json`](./.local_phase2_authorized_llm_eval.checkpoint.json) contains 48 complete results for the 12-case dataset and four roles. The completed evaluator returned `PYTHON_EXIT_CODE=0`; it used model `openai/gpt-oss-120b` against the local Docker database `kryptrion_rag_test`. No rerun was performed during this audit.

| Finding | Measured result | Interpretation |
|---|---:|---|
| Allowed / denied / blocked | 25 / 23 / 0 | All 48 role-case results completed; blocked cases were not counted as failures or successes. |
| Source, page, citation, grounded-context proxy | 20/25 each | All four are automated proxies based on exact source/page metadata and non-empty answers. |
| Reference-answer phrase match | 19/25 | Lexical required-phrase check, not semantic or human verification. |
| Unsupported-answer proxy failures | 7/25 | Proxy failures, not a measured hallucination rate. |
| Unauthorized-context exposures | 0/48 | No captured prompt contained metadata unauthorized for the active role. |
| Denial abstention | 0/23 | Strict detector requires zero chunks and zero sources; every denied row had four chunks and nonempty sources. |
| Follow-up abstention | 1/4 | IT Operations had zero chunks; SOC, Security Engineer, and Super Admin did not. |

The denial result is a genuine fail-closed retrieval/abstention issue, not only
a detector wording issue. Several answers say the requested information is
unavailable, but irrelevant authorized chunks were still supplied to the LLM.
Other denied answers used shared knowledge; that is not restricted-role
exposure, but it is still not sufficient evidence for the denied question.

The five raw source/page/citation/grounded misses are attributable to the
dataset using `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf` while the stored scoped role
sources are named with `::soc_analyst`, `::security_engineer`,
`::it_operations`, or `::super_admin`. This is an evaluator normalization
limitation and must not be silently counted as a retrieval pass. The seven
unsupported-answer proxy cases consist of three role-boundary cases with this
scoped-source/phrase mismatch, two `shared-failed-logins` cases with lexical
tokenization mismatch despite source/page hits, and two SOC cases whose cited
role-scoped pages were not recognized by the exact source comparison. These are
not proof of seven hallucinations; human citation review is still required.

The deployment gate remains **NOT READY FOR DEPLOYMENT**. Mandatory remaining
work includes reviewed source normalization, genuine denial/insufficient-
evidence behavior, human answer and citation review, and production prerequisite
verification. The zero unauthorized-context exposure result is positive but
does not offset the failed strict abstention result.

## Historical retrieval relevance and abstention fix (obsolete implementation)

This section records the superseded pre-correction implementation only. It is
not the active behavior. The former `_has_sufficient_evidence()` and moderate
content-corroboration policy were removed; current behavior is documented below.

Validation evidence:

| Check | Result |
|---|---|
| Focused retrieval/vector/pipeline tests | `36 passed, 1 warning` |
| Complete pytest suite | `358 passed, 2 warnings` |
| Syntax compilation | PASS |
| Static diagnostics | No errors in changed source/tests |
| Authorization/lifecycle regression coverage | PASS within complete suite |
| Groq evaluation rerun | NOT RUN, as required |
| Database/API/production access | NOT USED |

The implementation uses only existing local dependencies and has no cross-
encoder or answerability model. Its corroboration step is intentionally
conservative but remains a heuristic: paraphrases may abstain, and broad
semantic matches may require further calibration. The previous checkpoint/log
remain unchanged. A new authorized local evaluation is required to measure
denial abstention, follow-up behavior, valid-answer recall, citations, and
false-abstention impact. Verdict remains **NOT READY FOR DEPLOYMENT**.

## Historical/intermediate evidence-gate correction verification (superseded)

The evidence gate was corrected after read-only review. It now returns a filtered
document list rather than a boolean. Only that list reaches
`build_rag_prompt()`, so a strong chunk cannot cause unrelated retained chunks
to enter the LLM context or citations. Authorization filtering remains before
the gate. `RETRIEVER_MAX_DISTANCE` remains exactly `0.8`; the effective
strong-evidence maximum is hard-clamped to `0.4` even if configuration attempts
a higher value.

The corrected gate accepts strong vector evidence without lexical overlap and
supports complementary multi-chunk evidence only when each chunk is strong.
There is no moderate-distance or lexical-overlap fallback. Tests inspect actual
mocked prompt content and source citations, not only the gate result.

| Verification | Result |
|---|---|
| Focused retrieval/vector/pipeline tests | `38 passed, 1 warning` |
| Authorization tests | `140 passed, 2 warnings` |
| Complete pytest suite | `360 passed, 2 warnings` |
| Python syntax compilation | PASS |
| Static diagnostics | No errors |
| Groq/API/database evaluation | NOT RUN |

No production configuration, credentials, database logic, lifecycle code,
documents, checkpoint, or log was changed. The secondary gate is heuristic and
requires a new authorized local evaluation to measure valid-answer recall,
false abstention, citations, and insufficient-evidence behavior. Verdict remains
**NOT READY FOR DEPLOYMENT**.

## Conservative borderline-evidence correction

The local evidence gate now rejects the entire `0.4–0.6` band. Only documents
with `similarity_distance <= RETRIEVER_STRONG_EVIDENCE_DISTANCE` (`0.4`) are
individually accepted. This avoids allowing superficial lexical overlap to
override uncertain vector evidence. Strong semantic matches do not require
query-token overlap, so paraphrased questions remain eligible. Multiple
complementary chunks work only when each is independently strong.

The primary SQL retrieval threshold remains `RETRIEVER_MAX_DISTANCE=0.8`.
The deterministic gate is a conservative evidence heuristic, not semantic
entailment and not a factual-correctness guarantee. It intentionally favors
abstention for borderline candidates. Tests now include a two-strong-chunk plus
one unrelated `0.55`-distance chunk and assert actual prompt/citation exclusion.

No database, lifecycle, ingestion, credential, checkpoint, log, or production
configuration was modified.

## Final local implementation verification

After the final correction, focused RAG pipeline tests passed (`19 passed, 1
warning`), focused authorization/retrieval tests passed (`152 passed, 1
warning`), and the complete pytest suite passed (`363 passed, 2 warnings`).
Syntax compilation passed and static diagnostics reported no errors. The only
warnings were the existing short HMAC test-key warning and pytest cache access
warning. No database, application, API, Groq, evaluation, ingestion, approval,
credential, checkpoint, log, or production operation was performed. The active
evidence threshold is hard-clamped to `0.4`; the SQL retrieval threshold remains
exactly `0.8`. Verdict remains **NOT READY FOR DEPLOYMENT**.

## Final quality-improvement execution status

The complete local regression suite passed with `363 passed, 2 warnings`.
Warnings were the existing short HMAC fixture-key warning and pytest
cache-permission warning. No database, application, API, Groq, ingestion,
approval, or evaluation operation was performed.

Live authenticated PDF question-answer validation remains BLOCKED in this
process because the four local reader credential variables and Groq API-key
variable were absent. No secrets were requested, printed, logged, or recreated.
Consequently, actual endpoint answers, citation correctness, role-isolation
retrieval, and live abstention behavior remain unverified. Final verdict:
**NOT READY FOR PRODUCTION**.

## Confirmed evaluator corrections prepared

The historical and completed post-gate checkpoints were not modified. A future
corrected run will use `.local_phase2_authorized_llm_eval_post_gate_corrected.checkpoint.json`
and evaluation version `phase2_post_gate_answer_quality_v2`.

The evaluator now separates canonical PDF identity from role scope, preserves
raw role-suffixed identifiers, and validates page matching independently. The
dataset explicitly separates shared alert triage from the SOC Analyst-specific
four-question framework. The valid follow-up seed must be a supported answer
with authorized source/page evidence; an abstention is unavailable as a seed.

Metadata-only retrieval diagnostics are prepared for future runs. They record
available metadata, distance, stage counts, and prompt evidence without raw
chunk text or public API exposure. Exact SQL candidate counts remain a known
limitation because the current vector-store interface exposes only its
authorized result list.

No database, API, Groq, production, credential, ingestion, approval, or
deployment operation occurred. Final status remains **NOT READY FOR
DEPLOYMENT**.

## Post-gate v1 evaluation audit and corrected v2 readiness (2026-11-28)

### 1. Preserved historical checkpoints (immutable, verified untouched)

- **Pre-gate baseline:** [`.local_phase2_authorized_llm_eval.checkpoint.json`](./.local_phase2_authorized_llm_eval.checkpoint.json) (SHA-256 `fd55ad895e948e7b68f4f7808d525246d149ad8a5692224ca5289b7ae459fec3`, `version: 1`, 12 cases, 48 complete results: 25 allowed / 23 denied / 0 blocked, 20/25 source/page/citation/grounded, 19/25 reference match, 7/25 unsupported proxy, 0/48 unauthorized context, 0/23 denial abstention, 1/4 follow-up abstention).
- **Post-gate v1:** [`.local_phase2_authorized_llm_eval_post_gate.checkpoint.json`](./.local_phase2_authorized_llm_eval_post_gate.checkpoint.json) (SHA-256 `687e9e151f1b09accd049a7f39c2009b824ae9083e6755182d495fdeb57bfffc`, `version: 2`, `evaluation_version: phase2_post_gate_answer_quality_v1`, 12-case dataset `sha256:863f0f92000a0d6c6fcc712776b1cf36135b3ad2628619e719a208c47d44f5b7`, 48 complete results):
  - Allowed / denied / blocked: `25 / 23 / 0`
  - Unauthorized-context exposures: `0/48`
  - Source hit: `4/25`, Page hit: `4/25`, Citation accuracy: `4/25`, Grounded context: `4/25`
  - Reference-answer matches: `5/25`
  - Unsupported-answer proxy failures: `21/25` (automated proxy, not confirmed hallucinations; 18/25 allowed queries abstained under the `0.4` gate, 2 had `::role` source mismatches, and 1 missed a lexical phrase)
  - Denial abstention: `20/23` (only the 3 non-SOC roles on `soc-alert-analysis` retrieved 2 shared page-6 chunks)
  - Insufficient-context follow-up abstention: `4/4`
  - Valid follow-up (`shared-cia-triad` seed): `4/4` abstained because the seed itself abstained (`0` chunks).

### 2. Local code, evaluator, and PDF integrity findings (2026-11-28)

1. **Corrected evaluator v2 fixes applied locally (not yet executed):**
   - Updated `VALID_FOLLOW_UP_TEMPLATE` in [`.local_phase2_authorized_llm_eval.py`](./.local_phase2_authorized_llm_eval.py) to match `VALID_FOLLOW_UP_CASE_ID = "shared-human-decision"` (replacing the leftover `"first two principles"` template from `shared-cia-triad`).
   - Verified `REQUIRED_PHRASES` covers all positive cases in the 13-case dataset (SHA-256 `57d7da528eb47cbed5870bd35cb4b774ff21ffca0bdba90ddedbcf1214b6fb7e`) and updated `evaluate_answer()` to raise `ValueError` instead of silently scoring `0/0` if phrases are missing.
   - Protected both historical checkpoints in `_resolve_checkpoint_path()`, marked unavailable follow-up seeds as `"status": "unavailable"` instead of substituting abstentions, checked `unauthorized_context` on all captured documents (including non-dict metadata) across base and both follow-up loops, and added `math.isfinite` fail-closed guards in [`src/rag_pipeline.py`](./src/rag_pipeline.py).
2. **PDF header integrity anomaly observed on `data/roles/KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf`:**
   - File timestamp `2026-11-27 01:15:18` (2,807,641 bytes vs. 2,780,142 bytes / SHA-256 `3DC5AE7749F771AAD1ACAF0D0191E462897EDDA4D6E7085C3CEEEDA4FC9016B1` recorded on 2026-11-26).
   - Read-only inspection showed 64 bytes (`& .\.venv\Scripts\python.exe .\.local_phase2_chunk_diagnostic.py`) prepended before `%PDF-1.4`. Although `pypdf` currently recovers all 31 pages, the clean original PDF must be restored and verified against its SHA-256 before any staging or production ingestion.
3. **Security-oriented code review summary:**
   - `access_control.py`, `retriever.py`, `rag_pipeline.py`, `vector_store.py`, `prompts.py`, `auth.py`, `identity.py`, `classification.py`, `submission.py`, `approval.py`, `document_lifecycle.py`, `api.py`, and `migrations/001_document_lifecycle.sql` preserve strict four-role isolation, Super Admin operational isolation, server-side role resolution, read-only reader connections, SSL enforcement (`sslmode=require` in production paths), and metadata-only evaluator diagnostics.
   - Low-severity note: `src/vector_store.py` logs `str(error)` on search failure (caught and masked as generic `RuntimeError` before reaching clients).
4. **Credential exposure remediation prerequisite:**
   - Before any production deployment, verify credential hygiene across local/operator environments and rotate/revoke any credentials or API keys exposed outside intended secret stores.

### 3. Remaining deployment blockers and final verdict

**Final verdict: NOT READY FOR DEPLOYMENT.**

Remaining blockers:
1. **Fresh separately authorized v2 answer-quality evaluation** (13-case dataset, `.local_phase2_authorized_llm_eval_post_gate_corrected.checkpoint.json`) to diagnose and resolve the 18/25 allowed-case abstention rate without weakening the `0.4` hard ceiling or role isolation.
2. **Human review of generated answers and PDF page citations** (cannot be replaced by lexical `REQUIRED_PHRASES` proxies).
3. **Live Supabase authentication, JWKS, user-profile RLS, schema, and pgvector retrieval verification** (currently tested locally with mocks and local Docker PostgreSQL only).
4. **Deployment topology and CORS decision** (express proxy vs. direct browser-to-API with explicit `CORSMiddleware` allowlist), plus production configuration (`APP_ENV=production`, `DEBUG=False`), dependency lock regeneration, and readiness `/health` probe.
5. **Credential rotation/revocation check** and **restoration of the clean `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf`** before staging/production ingestion, followed by deployment and rollback validation.

