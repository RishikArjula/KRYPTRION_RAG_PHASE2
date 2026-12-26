# RAG Ingestion, Schema, and Retrieval Architecture

## 1. Source Documents and Classification

Source registration and classification rules are enforced in [src/classification.py](../src/classification.py) and [src/knowledge_ingestion.py](../src/knowledge_ingestion.py):

| Source PDF | Scope | Allowed Roles | Status |
|---|---|---|---|
| `Cybersecurity_Knowledge_Base_RAG_V2.pdf` / `Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf` | `shared` | `soc_analyst`, `security_engineer`, `it_operations`, `super_admin` | `approved` |
| `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf` (pages `8–14`) | `role` | `soc_analyst` | `approved` |
| `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf` (pages `15–20`) | `role` | `security_engineer` | `approved` |
| `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf` (pages `21–25`) | `role` | `it_operations` | `approved` |
| `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf` (pages `26–31`) | `role` | `super_admin` | `approved` |
| `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf` (pages `1–7`) | `pending` | — | Excluded |
| `KRYPTRION_COMPLETE_PROJECT_DOCUMENTATION.pdf` | `pending` | — | Excluded |
| `kryptrion_merged.pdf` | `pending` | — | Excluded |

## 2. Extraction, Cleaning, and Role Section Isolation

- **PDF loading ([src/document_loader.py](../src/document_loader.py)):** Uses `pypdf.PdfReader`, rejects encrypted PDFs, skips empty pages, and sets 1-based `page_number` on each `Document`.
- **Role isolation ([src/ingest.py](../src/ingest.py)):** Extracts each role section strictly within its registered `[start_page, end_page]` bounds and validates start/end markers to reject nested or misplaced role markers before chunking.
- **Metadata validation:** `validate_document_metadata()` verifies `classification_status == "approved"`, valid `access_scope` (`shared` or `role`), and exact `allowed_roles` invariants (`4` roles for `shared`; `1` role matching `section` for `role`).

## 3. Chunking Strategy and Hashing

Configured in [src/ingest.py](../src/ingest.py) (`split_documents`) and [src/config.py](../src/config.py):

- **Splitter:** `RecursiveCharacterTextSplitter` with `CHUNK_SIZE=1000`, `CHUNK_OVERLAP=200`, separators `["\n\n", "\n", ". ", " ", ""]`.
- **Boundary preservation:** Each PDF page is split independently so chunks never cross page, source, or role boundaries.
- **Chunk fields added during splitting:** `page_number`, `chunk_index` (0-based per `(source, page_number)`), `content_hash` (64-hex SHA-256 of UTF-8 chunk content), `embedding_model`, and `embedding_dimensions` (`384`).
- **Expected manifest (`EXPECTED_GROUP_COUNTS`):** `37` Shared + `30` SOC + `23` Security Engineer + `19` IT Operations + `23` Super Admin = `132` chunks.

## 4. Embedding Details ([src/embeddings.py](../src/embeddings.py))

- **Supported models:** `gemini-embedding-2` (when `EMBEDDING_PROVIDER=gemini`) and `sentence-transformers/all-MiniLM-L6-v2` (when `EMBEDDING_PROVIDER=huggingface`), enforced by both `Settings.validate_settings` and PostgreSQL migration `004`.
- **Dimensions:** Strictly `384` (`SUPPORTED_EMBEDDING_DIMENSIONS = 384`), unit-normalized (`_validate_and_normalize`).
- **Timeout:** `GeminiEmbeddings` uses `timeout_ms=10_000` (`10s`).

## 5. Physical Schema vs. JSON Metadata (`rag.document_chunks`)

| Field | Storage Type | Constraints / Notes |
|---|---|---|
| `id` | Physical column (`uuid`) | Primary key |
| `document_id`, `document_version` | Physical columns (`uuid`, `integer`) | Foreign key to `rag.document_registry` (`>= 1`) |
| `content` | Physical column (`text`) | Chunk text |
| `embedding` | Physical column (`extensions.vector(384)`) | HNSW `vector_cosine_ops` index |
| `source` | Physical column (`text`) | Non-null source filename |
| `page_number`, `chunk_index` | Physical columns (`integer`) | `page_number >= 1`, `chunk_index >= 0` |
| `access_scope`, `allowed_roles` | Physical columns (`text`, `text[]`) | `shared` (all 4 roles) or `role` (1 role) |
| `classification_status`, `is_active` | Physical columns (`text`, `boolean`) | `classification_status = 'approved'` |
| `content_hash` | Physical column (`char(64)`) | `^[a-f0-9]{64}$` |
| `embedding_model` | Physical column (`text`) | `'gemini-embedding-2'` or `'sentence-transformers/all-MiniLM-L6-v2'` |
| `created_at` | Physical column (`timestamptz`) | Default `now()` |
| `metadata` | Physical column (`jsonb`) | Stores extra JSON fields such as `document_type`, `section`, `embedding_dimensions` |
| `date`, `category` | **Not present** | Neither `date` nor `category` exists as a physical column or ingestion-generated JSON field |

## 6. Retrieval Filters, Distance Bounds, and Role Enforcement

In [src/vector_store.py](../src/vector_store.py) and [src/rag_pipeline.py](../src/rag_pipeline.py):

- **Reader connections:** `settings.get_reader_connection(role)` maps each role to its dedicated `RAG_*_READER_DB_URL` (`sslmode=require`, `connect_timeout=5`).
- **Database RLS:** `rag_reader_isolation_policy` calls `rag.reader_can_access_chunk(...)`, verifying `is_active IS TRUE`, `classification_status = 'approved'`, `document_registry.status IN ('approved', 'published')`, and `session_user` role/scope.
- **SQL query filters (`similarity_search` & `lexical_search`):**
  - `classification_status = 'approved'`
  - `is_active = TRUE`
  - `allowed_roles @> ARRAY[role]::text[]`
  - `access_scope IN ('shared', 'role')`
  - `embedding_model = settings.EMBEDDING_MODEL`
  - Cosine distance bound: `embedding <=> vector <= RETRIEVER_MAX_DISTANCE` (`0.8`), `LIMIT RETRIEVER_K` (`10`), prompt context capped by `MAX_CONTEXT_CHUNKS` (`4`).
- **Application defense-in-depth:** `filter_authorized_documents()`, `_filter_relevant_documents()`, and `_select_sufficient_evidence()` run before `build_rag_prompt()`. Missing active corpus for the configured model raises `KnowledgeBaseNotReadyError`.

## 7. Known Limitations and Data-Quality Notes

- **Multi-chunk page splits:** Because `RecursiveCharacterTextSplitter` splits pages into `1000`-char chunks, a topic on a single page (e.g. `Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf` page `6` alert-triage definition vs. workflow steps) can span adjacent chunks (`chunk_index` `0` vs `1`), which may affect whether all sub-points are selected together.
- **Cross-model corpus coexistence:** `rag.document_chunks` supports both `sentence-transformers/all-MiniLM-L6-v2` and `gemini-embedding-2` rows for rollback safety; `embedding_model = settings.EMBEDDING_MODEL` keeps them isolated at query time.
- **Pending-term overlap:** General terms such as `"Copilot"` can appear inside approved role-specific sections even when `KRYPTRION_COMPLETE_PROJECT_DOCUMENTATION.pdf` itself remains `pending` and excluded.
