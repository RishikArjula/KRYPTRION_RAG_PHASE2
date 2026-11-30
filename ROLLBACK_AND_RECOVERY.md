# KRYPTRION Phase II — Rollback and Recovery Procedures

This document covers safe version restoration, corpus release rollback, application rollback, and emergency schema recovery without data loss.

---

## 1. Non-Destructive Content Rollback (Recommended First Action)

Because KRYPTRION Phase II preserves all historical `rag.document_chunks` rows across `superseded`, `archived`, `retired`, and `deactivated` statuses, reverting bad content requires **zero re-embedding** and **zero database schema changes**.

### A. Archive a Broken Published Document

Call `POST /api/v1/admin/documents/{document_id}/deactivate` as `super_admin`:
- Transitions `published -> archived` (or legacy `approved -> deactivated`).
- Sets `rag.document_chunks.is_active = false` for that document version.
- Audits `'archived'` in `rag.document_lifecycle_audit`.

### B. Restore a Prior Superseded / Archived Version

Call `POST /api/v1/admin/documents/{document_id}/restore` targeting the prior known-good `document_id`:
- Deactivates any currently active version for the same `source` (transitioning `published -> superseded` or `approved -> deactivated`).
- Restores retained chunks (`is_active = true`) for the target document version.
- Restores `'published'` if `published_at IS NOT NULL OR status = 'archived'`, or `'approved'` for legacy dual-control records that had been superseded (`published_at IS NULL`).
- Preserves original `published_by` (`COALESCE(published_by, p_actor_id)`) and records `'restored'` in `rag.document_lifecycle_audit`.

### C. Rolling Back an Entire 5-Group Release

When rolling back an entire five-group release cutover cleanly:
1. If reverting back to an earlier release's 5 documents, call `POST /api/v1/admin/documents/{doc_id}/restore` for each of the 5 prior document IDs (`shared`, `soc_analyst`, `security_engineer`, `it_operations`, `super_admin`) within the maintenance window; OR
2. Stage a new corrected 5-group release via `POST /api/v1/admin/releases/upload`, validate it, and run `POST /api/v1/admin/releases/{release_id}/publish` (atomically cutting over all 5 groups and superseding all prior release chunks in one transaction).

---

## 2. Application Rollback (FastAPI Tier)

If an application bug requires reverting Python code while leaving migration `002` applied in PostgreSQL:
1. Redeploy the previous container/release tag of `api.py` and `src/*`.
2. **Compatibility Guarantee:** `rag.reader_can_access_chunk()` in [002_lifecycle_release_and_pdf_upload.sql](file:///c:/Users/arjul/Desktop/RAG/Kryptrion_RAG/ADV_RAG/migrations/002_lifecycle_release_and_pdf_upload.sql) serves both `'approved'` and `'published'` documents cleanly, and `rag.submit_document()`, `rag.approve_document()` (dual-control), `rag.deactivate_document()`, and `rag.restore_document()` remain backward compatible with Phase I callers.

---

## 3. Emergency Database Recovery & Migration Teardown

If database-level recovery is ever required after a failed change window:

1. **Preferred Method:** Restore PostgreSQL from the pre-deployment Supabase point-in-time recovery (PITR) snapshot taken immediately prior to running [002_lifecycle_release_and_pdf_upload.sql](file:///c:/Users/arjul/Desktop/RAG/Kryptrion_RAG/ADV_RAG/migrations/002_lifecycle_release_and_pdf_upload.sql).
2. **In-Place Data Preservation Check Before Any Schema Down-Migration:** Never drop `rag.document_releases` or revert constraints if `'published'`, `'draft'`, `'validated'`, `'archived'`, or `'superseded'` rows already exist in `rag.document_registry`. Convert any non-legacy statuses cleanly inside an explicit approved maintenance transaction first (`draft`/`validated` -> `pending` or `rejected`; `published` -> `approved`; `archived`/`superseded` -> `deactivated`/`retired`), re-apply Phase I DDL (`001`), and verify `SELECT source, COUNT(*) FROM rag.document_registry WHERE status = 'approved' GROUP BY source HAVING COUNT(*) > 1` returns 0 rows.

---

## 4. Cleaning Up the Local Isolated Test Container

When done reviewing local SQL test artifacts (`kryptrion-sql-verify` is strictly local and disposable):

```powershell
docker rm -f kryptrion-sql-verify
```

Do **not** stop or delete `kryptrion-rag-pg17` (`kryptrion_rag_test`) unless resetting local evaluation fixtures intentionally.
