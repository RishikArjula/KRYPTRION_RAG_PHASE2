# RAG Evaluation & Verification Evidence

> **Important:** Automated lexical-phrase and citation checks (`REQUIRED_PHRASES`, `citation_accuracy`) are **proxies** and do not substitute for human semantic verification. Mocked unit tests do not prove live database or production behavior.

## 1. Evaluation Dataset ([data/evaluation/phase2_pdf_qa_dataset.json](../data/evaluation/phase2_pdf_qa_dataset.json))

- **Cases:** `13` total (`6` shared-knowledge across all 4 roles, `5` role-specific across `soc_analyst` / `security_engineer` / `it_operations` / `super_admin`, `2` pending-classification negative cases).
- **Fields:** `id`, `query`, `authorized_roles`, `source`, `source_scope`, `expected_pages`, `expected_answer`, `expected_citation`.

## 2. Historical Local Evaluation (2026-11-27)

Recorded in [KRYPTRION_PHASE2_RAG_EVALUATION_REPORT.md](../KRYPTRION_PHASE2_RAG_EVALUATION_REPORT.md) and `.local_phase2_authorized_llm_eval.checkpoint.json` (12-case dataset, local Docker `kryptrion_rag_test`, `openai/gpt-oss-120b`):

- **Allowed executions:** `25` | **Denied executions:** `23` | **Blocked:** `0` (`48` total)
- **Source / Page / Citation accuracy:** `20 / 25` (`80%`) — 5 raw misses were caused by `::role` source suffix normalization mismatch.
- **Reference phrase match (lexical proxy):** `19 / 25` (`76%`)
- **Unauthorized-context exposures:** `0 / 48`
- **Strict denial abstention (pre-gate fix):** `0 / 23` (unrelated authorized chunks reached the prompt) and `1 / 4` follow-up abstention.
- **Rate-limit interruption note:** An earlier uncheckpointed run recorded `28` Groq HTTP `200`, `31` Groq HTTP `429`, and `1` final HTTP `503` before stopping at `role-boundary-security-engineer` / `soc_analyst`; checkpoint/resume + `Retry-After` backoff were added afterward.
- *(Following this historical run, `_select_sufficient_evidence()` was implemented and verified in [KRYPTRION_PHASE2_RAG_EVALUATION_REPORT.md](../KRYPTRION_PHASE2_RAG_EVALUATION_REPORT.md).)*

## 3. Local PostgreSQL + RLS & Migration 004 Integration Tests (2026-12-04)

Executed against isolated disposable local container `kryptrion-pg004-test` (`public.ecr.aws/supabase/postgres:17.6.1.156`, `127.0.0.1:55434/kryptrion_004_test`), with all test rows rolled back/cleaned up:

- [tests/test_migration_004_static.py](../tests/test_migration_004_static.py): `1 passed`
- [tests/test_migration_004_functional.py](../tests/test_migration_004_functional.py): `8 passed` (`sentence-transformers/all-MiniLM-L6-v2`, `gemini-embedding-2`, `22023` unsupported model, `P0002` missing release, `22023` non-draft release, valid `draft` release, `NULL` standalone staging, `23505` duplicate + `22023` chunk dimension)
- [tests/test_migration_004_concurrency.py](../tests/test_migration_004_concurrency.py): `4 passed` (`55P03` lock contention, `22023` concurrent draft-to-validated transition, `0` `40P01` deadlocks across 4 race iterations, `23505` concurrent duplicate detection)
- [tests/test_rag_retrieval_rls_local.py](../tests/test_rag_retrieval_rls_local.py) *(deterministic `384`-d vectors + stubbed LLM, no live AI API calls)*: `4 passed` across all 4 reader roles (`rag_soc_reader`, `rag_security_reader`, `rag_it_reader`, `rag_admin_reader`).

## 4. Bounded Live Production Read-Only Evaluation (2026-12-04)

Executed read-only (`SET TRANSACTION READ ONLY`, `sslmode=require`) via the four dedicated production reader connections (`RAG_*_READER_DB_URL`), real `gemini-embedding-2` (`384`-d), and `groq` (`openai/gpt-oss-120b`), saved to scratch report `prod_live_eval_20261203T200141Z.json`:

- **Total executions:** `52` across `13` cases (`29` authorized, `15` cross-role negative, `8` pending negative)
- **Authorized retrieval & citation accuracy:** `29 / 29` (`100%`)
- **Cross-role isolation:** `15 / 15` abstained (`retrieved_chunks = 0`, `llm_called = false`, `0` cross-role leaks)
- **Pending-classification negative cases:** `7 / 8` abstained; `1` case (`pending-project-documentation` under `security_engineer`) retrieved `2` approved `KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#security_engineer` chunks because `"Copilot"` appears in approved Security Engineer text (no pending document leaked; dataset negative-case query improvement proposed).
- **LLM provider & fallback:** `30 / 30` calls succeeded on primary `groq`; Gemini fallback was not triggered; `0` rate limits or API errors.
- **Lexical phrase proxy (pre-NBSP fix):** `19 / 29` (`65.5%`). Subsequent inspection confirmed `3` misses were narrow non-breaking spaces (`U+202F`), `3` were `shared-alert-triage-workflow` retrieving page `6` chunk `0` without chunk `1`, and `4` require full-text human review (`shared-failed-logins` / `shared-alert-triage-workflow`).

## 5. Current Offline Repository Test Suite (2026-12-16)

- **Syntax compilation:** `.venv\Scripts\python.exe -m compileall -q src tests api.py main.py` → exit code `0`
- **Pytest suite:** `.venv\Scripts\python.exe -m pytest -q` → **`524 passed, 16 skipped, 1 warning in 16.17s`**
  - The `16` skipped tests are the opt-in local PostgreSQL integration/concurrency tests (`test_migration_004_functional.py`, `test_migration_004_concurrency.py`, `test_rag_retrieval_rls_local.py`).
  - The `1` warning is the pre-existing `InsecureKeyLengthWarning` in `tests/test_auth.py::test_hs256_token_is_rejected`.
