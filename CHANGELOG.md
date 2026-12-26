# Changelog

All notable verified changes to the `KRYPTRION_RAG_PHASE2` (`ADV_RAG`) backend.

## Unreleased (Local Working Tree / 2026-12-04 – 2026-12-16)

- **Migration 004 & Concurrency Hardening (local migration & tests):**
  - Added [migrations/004_harden_document_staging_validation.sql](migrations/004_harden_document_staging_validation.sql) with private `SECURITY DEFINER` helper `rag._assert_release_draft_for_staging(uuid)` (`OWNER TO rag_approval_owner`, `FOR SHARE`) and embedding-model allowlist (`sentence-transformers/all-MiniLM-L6-v2`, `gemini-embedding-2`).
  - Added static, functional, and concurrency test suites (`tests/test_migration_004_static.py`, `tests/test_migration_004_functional.py`, `tests/test_migration_004_concurrency.py`) and local PostgreSQL RLS retrieval tests (`tests/test_rag_retrieval_rls_local.py`).
- **Evaluation & Documentation:**
  - Normalized Unicode whitespace (`U+202F`, `U+00A0`) in `.local_phase2_authorized_llm_eval.py` and added regression tests in `tests/test_authorized_llm_eval.py`.
  - Updated `README.md` and added `docs/RAG_INGESTION_AND_RETRIEVAL.md`, `docs/RAG_EVALUATION.md`, and `CHANGELOG.md`.

## [2026-12-15] — RAG Timeout Remediation (`fix/rag-timeout-remediation`, `36c993c`)

- Bounded `ChatGroq` (`timeout=10.0`, `max_retries=0`) in `src/rag_pipeline.py` to prevent nested SDK retries from delaying Gemini fallback.
- Bounded `GeminiBackupLLM` (`timeout_ms=12_000`), `GeminiEmbeddings` (`timeout_ms=10_000`), and `SupabaseVectorStore` (`connect_timeout=5`).
- Added unit tests in `tests/test_rag_pipeline.py` and `tests/test_embeddings.py`.

## [2026-12-02] — Diagnostics, Gemini Backup LLM, and Cross-Model Embeddings

- **`c7f686e` (`feat/llm-provider-diagnostics`):** Added sanitized `format_safe_llm_event()` logging for Groq primary and Gemini fallback invocations without exposing secrets, prompts, or chunk content.
- **`b65fdc9` / `10e482f` (`feature/gemini-llm-backup`):** Added `GeminiBackupLLM` (`gemini-3.5-flash-lite`) fallback on eligible Groq failures.
- **`86c8673` / `992676e` (`fix/query-anchor-framing`):** Improved query-anchor framing normalization and evidence-sufficiency selection.
- **`0326fdb` (`feature/gemini-embedding-migration`):** Added `gemini-embedding-2` (`384`-d) support alongside `sentence-transformers/all-MiniLM-L6-v2` and migration `003_gemini_cross_model_migration.sql`.
