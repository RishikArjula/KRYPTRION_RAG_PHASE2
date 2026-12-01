# KRYPTRION Phase II — Gemini Embedding 2 Migration Runbook

## 1. Existing MiniLM Production Baseline
- **Active corpus:** `132` active chunks across `5` groups (`shared`: 37, `soc_analyst`: 30, `security_engineer`: 23, `it_operations`: 19, `super_admin`: 23), plus `1` active and `1` inactive approval-workflow test record (`134` total rows in `rag.document_chunks`).
- **Active embedding model:** `sentence-transformers/all-MiniLM-L6-v2` (`384` dimensions).
- **Staging history:** `135` rows retained in `rag.document_staging` (`132` from the Phase II release + `3` prior/test rows).
- **Source PDFs:**
  - `data/shared/Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf`
  - `data/roles/KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf`

---

## 2. Required SQL Migration
Apply `migrations/003_gemini_cross_model_migration.sql` as `rag_approval_owner` / privileged migration owner in Supabase SQL Editor.
- Updates `rag.check_duplicate_document()` and `rag.stage_document_draft()` to scope duplicate `file_sha256` / `content_hash` checks by `embedding_model` (allowing one `gemini-embedding-2` version while still blocking duplicate uploads for the same model).
- Updates `rag._validate_staged_document_internal()` and `rag.validate_release()` to enforce uniform `384`-d `embedding_model` across all chunks and all 5 release groups.
- Preserves all existing MiniLM data, RLS policies, grants, and `SECURITY DEFINER` controls.

---

## 3. Local Gemini Ingestion Procedure (Draft Staging Only)
With `EMBEDDING_PROVIDER=gemini`, `EMBEDDING_MODEL=gemini-embedding-2`, and `GEMINI_API_KEY` set locally:
1. Read `data/shared/Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf` and `data/roles/KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf`.
2. Call `src.pdf_upload.prepare_five_group_release_from_combined_pdfs(...)`.
3. Call `src.submission.stage_five_group_release(release_name="kryptrion-phase2-gemini-v1", release_type="five_group_release", created_by=<super_admin_uuid>, items=...)`.
4. Record the returned `release_id`. All 132 MiniLM chunks in `rag.document_chunks` remain `is_active = true` and untouched.

---

## 4. Draft Release Verification
Inspect the staged draft via `src.document_lifecycle.get_release(release_id)` (`SUPABASE_APPROVAL_DB_URL`):
- Confirm `status == "draft"` and `5` items (`shared`, `soc_analyst`, `security_engineer`, `it_operations`, `super_admin`).
- Confirm all 5 items have `embedding_model == "gemini-embedding-2"` and expected chunk counts (`37`, `30`, `23`, `19`, `23`).

---

## 5. Five-Group Validation
Execute `src.document_lifecycle.validate_release(release_id, actor_id=<super_admin_uuid>)`.
- Confirms every staged chunk has 384 finite dimensions and all 5 groups use `gemini-embedding-2`.
- Transitions the release and its 5 `document_registry` entries to `'validated'` without modifying `rag.document_chunks`.

---

## 6. Read-Only Pre-Publication SQL Verification Queries
Run via `rag_approval_executor` (or read-only SQL Editor) before cutover:

```sql
-- 1. Confirm validated Gemini release and 5 groups
SELECT id, release_name, status, validated_at
FROM rag.document_releases
WHERE id = '<GEMINI_RELEASE_ID>';

-- 2. Confirm staged chunk count, dimensions, and model uniformity
SELECT r.source, s.embedding_model, COUNT(*) AS chunks,
       MIN(vector_dims(s.embedding)) AS min_dim, MAX(vector_dims(s.embedding)) AS max_dim
FROM rag.document_release_items i
JOIN rag.document_registry r ON r.id = i.document_id
JOIN rag.document_staging s ON s.document_id = r.id AND s.document_version = r.document_version
WHERE i.release_id = '<GEMINI_RELEASE_ID>'
GROUP BY r.source, s.embedding_model
ORDER BY r.source;

-- 3. Confirm MiniLM production corpus is still 100% active
SELECT embedding_model, is_active, COUNT(*)
FROM rag.document_chunks
GROUP BY embedding_model, is_active
ORDER BY embedding_model, is_active;
```

---

## 7. Coordinated API / Database Cutover Procedure
**Important:** Render configuration updates/redeployments and Supabase `publish_release()` are **separate operations** and are **not** globally atomic across systems.

To avoid serving mismatched queries during cutover:
- Both `SupabaseVectorStore.similarity_search()` (`AND embedding_model = %s`) and `/health/ready` (`EXISTS (... embedding_model = %s)`) enforce model consistency: if the API's `EMBEDDING_PROVIDER` does not match active `rag.document_chunks`, `/health/ready` fails closed (`503`) rather than serving mixed-model distances.
- **Cutover steps:**
  1. Push the approved `feature/gemini-embedding-migration` branch (merged to `main` when ready) and configure Render env vars:
     - `EMBEDDING_PROVIDER=gemini`
     - `EMBEDDING_MODEL=gemini-embedding-2`
     - `GEMINI_API_KEY=<secret>`
  2. During the brief cutover window as Render deploys the Gemini build, execute `publish_release('<GEMINI_RELEASE_ID>', '<SUPER_ADMIN_UUID>', 'Cutover to gemini-embedding-2')` in Supabase.
  3. Wait for `/health/ready` on Render to return `200 OK` (`"database": "ok"`, `"embedding": "ok"`).

---

## 8. Post-Publication Verification
1. Verify `rag.document_releases`: Gemini release is `'published'`, prior MiniLM release is `'superseded'`.
2. Verify `rag.document_chunks`: `132` active `gemini-embedding-2` chunks (`is_active = true`), `132` preserved MiniLM chunks (`is_active = false`).
3. Run live authenticated `POST /api/v1/chat` smoke checks across all 4 roles (`soc_analyst`, `security_engineer`, `it_operations`, `super_admin`) plus Shared and cross-role isolation queries.

---

## 9. Rollback Procedure
Because `publish_release()` retains all MiniLM chunks as `is_active = false` (`superseded`), rollback is non-destructive:
1. In Render, set `EMBEDDING_PROVIDER=huggingface` and `EMBEDDING_MODEL=sentence-transformers/all-MiniLM-L6-v2` (on a ≥1–2 GB RAM instance for PyTorch MiniLM) and redeploy/restart.
2. In Supabase (`rag_approval_executor`), restore each of the **5** superseded MiniLM `document_id`s sequentially (note: `rag.restore_document()` operates on one `document_id` at a time and is **not** a single atomic 5-document RPC):
   ```sql
   SELECT rag.restore_document('<MINILM_SHARED_DOC_ID>', '<SUPER_ADMIN_UUID>');
   SELECT rag.restore_document('<MINILM_SOC_DOC_ID>', '<SUPER_ADMIN_UUID>');
   SELECT rag.restore_document('<MINILM_SECURITY_DOC_ID>', '<SUPER_ADMIN_UUID>');
   SELECT rag.restore_document('<MINILM_IT_DOC_ID>', '<SUPER_ADMIN_UUID>');
   SELECT rag.restore_document('<MINILM_ADMIN_DOC_ID>', '<SUPER_ADMIN_UUID>');
   ```
3. Verify `/health/ready` returns `200 OK` and `rag.document_chunks` shows `132` active `sentence-transformers/all-MiniLM-L6-v2` rows.

---

## 10. Final MiniLM Cleanup Requirements (Only After Gemini Stability Is Proven)
1. Confirm Gemini production stability over an agreed soak period.
2. Only then remove `torch`, `sentence-transformers`, and `langchain-huggingface` (plus unused `faiss-cpu`, `python-docx`, `langchain`, `langchain-community`) from `requirements.txt`.
3. Optionally archive/purge superseded MiniLM chunks per retention policy (never before rollback is no longer needed).
