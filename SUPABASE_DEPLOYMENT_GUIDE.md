# KRYPTRION Phase II — Supabase Production Deployment Guide

> [!CAUTION]
> **Current Production Baseline:** Production Supabase currently has **neither `001_document_lifecycle.sql` nor `002_lifecycle_release_and_pdf_upload.sql` installed**.  
> **Mandatory Deployment Order:** Verify read-only pre-flight checks -> take database backup -> execute `001_document_lifecycle.sql` -> run inter-migration check -> execute `002_lifecycle_release_and_pdf_upload.sql` -> run post-migration verification -> deploy FastAPI app.  
> **Explicit Human Approval Required:** Never run DDL, ingestion, or publishing against production Supabase without explicit human authorization and a consistent database backup/PITR snapshot.

---

## 1. Reconciliation: Original Schema -> `001` -> `002`

Because production does not have `001_document_lifecycle.sql` installed yet, `002_lifecycle_release_and_pdf_upload.sql` **must follow `001_document_lifecycle.sql`** (`002` extends `rag.document_lifecycle_audit` and builds on baseline lifecycle grants/triggers from `001`).

### Dual-Control Self-Approval Preservation Across the Entire Sequence
Both migrations were hardened so **neither `001` nor `002` weakens existing dual-control protections at any point**:
- **`001_document_lifecycle.sql`:**
  - **NEVER drops** `approval_no_self_approval` (asserts it exists and aborts if missing).
  - **NEVER weakens** `rag_approval_audit_insert` (`WITH CHECK (approver_id <> uploader_id)` remains untouched).
  - **NEVER strips or modifies** `rag.approve_document()` (`regexp_replace` removal eliminated).
- **`002_lifecycle_release_and_pdf_upload.sql`:**
  - **NEVER drops** existing `approval_no_self_approval` or `rag_approval_audit_insert` (`DO $migration$` only adds if absent via `IF NOT EXISTS`).
  - Replaces `rag.approve_document()` while **retaining** `IF p_approver_id = v_doc.uploaded_by THEN RAISE EXCEPTION 'Uploader cannot approve own document'` (adding `'published'` alongside `'approved'` for concurrent-version conflict checks).
  - Implements single-Super-Admin publishing through dedicated `rag.validate_document()`, `rag.publish_document()`, `rag.validate_release()`, and `rag.publish_release()` RPCs instead of weakening `rag.approve_document()`.

### Object, Ownership, Grant, and Historical Data Matrix

| Object / Privilege | Original Production (Pre-`001`) | After `001` | After `002` (Final Production Target) |
| --- | --- | --- | --- |
| `rag.document_registry` status check | `pending, approved, rejected, retired` | Adds `deactivated` | Adds `draft, validated, published, superseded, archived` (all legacy statuses remain valid) |
| `rag.document_registry` columns | Base columns (`id`, `source`, `document_version`, `document_type`, `access_scope`, `allowed_roles`, `content_hash`, `classification_metadata`, `status`, `uploaded_by`, `uploaded_at`) | Unchanged | Adds `file_sha256`, `release_id`, `validated_by`, `validated_at`, `validation_report`, `published_by`, `published_at` |
| Unique active version index | Absent (or pre-existing) | `document_registry_one_approved_version_per_source` (`WHERE status = 'approved'`) | Recreated for `WHERE status IN ('approved', 'published')` |
| `rag.document_approvals` | `approval_no_self_approval`, `rag_approval_audit_insert` (`approver_id <> uploader_id`) | **Unchanged & enforced (`NOT` dropped/weakened)** | **Unchanged & enforced** (`NOT` dropped; historical rows preserved) |
| `rag.approve_document(...)` | Owned by `rag_approval_owner`, `SECURITY DEFINER`, self-approval blocked | **Unchanged & enforced** | Kept self-approval blocked (`Uploader cannot approve own document`); guards against newer `'approved'` or `'published'` versions |
| `rag.document_lifecycle_audit` | Does not exist yet | Created (`document_id NOT NULL`, 5 actions), owner `rag_approval_owner`, `FORCE RLS` | Alters `document_id`/`document_version` nullable, adds `release_id` FK (`ON DELETE RESTRICT`), extends `action` check to 15 actions |
| `rag.document_releases` & `rag.document_release_items` | Do not exist yet | Do not exist yet | Created by `002`, owner `rag_approval_owner`, `FORCE RLS`, `rag_submission_owner` allowed `SELECT`/`INSERT` drafts |
| `rag.reader_can_access_chunk(...)` | Checks `r.status = 'approved'` & reader `session_user` | Unchanged | Checks `r.status IN ('approved', 'published')` & preserves 4-role + `shared` RLS boundaries and existing owner/grants |
| `rag.document_chunks` | Existing active chunks (`is_active = true`, `status = 'approved'`) | `GRANT SELECT, INSERT, UPDATE TO rag_approval_owner` | Existing chunks preserved and continue serving untouched; `rag_approval_chunks_insert` updated for `approved`/`published` |
| Table grants to `rag_approval_owner` | Baseline grants | `GRANT SELECT, UPDATE` on `document_registry`; `SELECT` on `document_staging`; `SELECT, INSERT, UPDATE` on `document_chunks`; `INSERT` on `document_approvals` | Preserved + `SELECT, INSERT, UPDATE` on `document_releases` and `SELECT, INSERT` on `document_release_items` |

---

## 2. Phase 0 — Backup & Maintenance Window (Mandatory Before Any SQL)

1. Take a consistent **Supabase database backup / point-in-time recovery (PITR) snapshot** and record its timestamp/ID.
2. Put FastAPI into **maintenance mode** during DDL execution so schema alterations occur with zero concurrent writes.

---

## 3. Phase 1 — Read-Only Pre-Flight Verification SQL (NO WRITES)

Run these read-only queries against production Supabase **before** running `001_document_lifecycle.sql`. **Abort and remediate before migrating if any prerequisite fails.**

```sql
-- 1. Confirm neither 001 nor 002 objects already exist unexpectedly
SELECT table_schema, table_name
FROM information_schema.tables
WHERE table_schema = 'rag'
  AND table_name IN (
      'document_registry',
      'document_staging',
      'document_approvals',
      'document_chunks',
      'document_lifecycle_audit',
      'document_releases',
      'document_release_items'
  )
ORDER BY table_name;

-- 2. Verify required columns on rag.document_registry (including uploaded_at used by 001 & 002)
SELECT column_name, data_type, is_nullable
FROM information_schema.columns
WHERE table_schema = 'rag'
  AND table_name = 'document_registry'
ORDER BY ordinal_position;

-- 3. Verify exact constraint and policy names required by 001
SELECT conrelid::regclass AS table_name, conname, contype, pg_get_constraintdef(oid) AS definition
FROM pg_constraint
WHERE conrelid IN ('rag.document_registry'::regclass, 'rag.document_approvals'::regclass)
ORDER BY conrelid::regclass::text, conname;

SELECT schemaname, tablename, policyname, cmd, roles, qual, with_check
FROM pg_policies
WHERE schemaname = 'rag'
  AND tablename IN ('document_registry', 'document_staging', 'document_approvals', 'document_chunks')
ORDER BY tablename, policyname;

-- 4. Verify existing data satisfies unique active-version invariant (MUST return 0 rows)
SELECT source, COUNT(*)
FROM rag.document_registry
WHERE status IN ('approved', 'published')
GROUP BY source
HAVING COUNT(*) > 1;

-- 5. Record baseline historical row counts (to verify zero data loss post-migration)
SELECT 'document_registry' AS tbl, COUNT(*) FROM rag.document_registry
UNION ALL SELECT 'document_staging', COUNT(*) FROM rag.document_staging
UNION ALL SELECT 'document_approvals', COUNT(*) FROM rag.document_approvals
UNION ALL SELECT 'document_chunks', COUNT(*) FROM rag.document_chunks;

-- 6. Verify rag.approve_document() owner and self-approval check
SELECT pg_get_userbyid(proowner) AS current_owner,
       pg_get_functiondef('rag.approve_document(uuid,text,uuid,text)'::regprocedure) ~
       'Uploader cannot approve own document' AS has_self_approval_guard
FROM pg_proc
WHERE oid = 'rag.approve_document(uuid,text,uuid,text)'::regprocedure;

-- 7. Verify required database roles and extensions schema usage
SELECT rolname, rolcanlogin, rolbypassrls
FROM pg_roles
WHERE rolname IN (
    'rag_ingest', 'rag_submission_owner', 'rag_approval_executor', 'rag_approval_owner',
    'rag_soc_reader', 'rag_security_reader', 'rag_it_reader', 'rag_admin_reader',
    'anon', 'authenticated', 'service_role'
)
ORDER BY rolname;

SELECT has_schema_privilege('rag_submission_owner', 'extensions', 'USAGE') AS submission_owner_extensions_usage,
       has_schema_privilege('rag_approval_owner', 'extensions', 'USAGE') AS approval_owner_extensions_usage;

-- 8. Record existing rag.reader_can_access_chunk owner and EXECUTE privileges
SELECT p.proname,
       pg_get_userbyid(p.proowner) AS owner,
       p.prosecdef AS security_definer,
       p.proacl AS privileges
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'rag'
  AND p.proname = 'reader_can_access_chunk';
```

**Pre-Flight Go/No-Go Blockers:**
- Query #4 must return **0 rows**.
- Query #2 must confirm `uploaded_at` and `classification_metadata` exist on `rag.document_registry`.
- Query #3 must confirm `document_registry_status_check`, `approval_no_self_approval`, `rag_approval_audit_insert`, `rag_approval_registry_update`, plus baseline `SELECT` RLS policies allowing `rag_approval_owner`/`rag_submission_owner` on `document_registry` and `document_staging`, and `SELECT`/`UPDATE` on `document_chunks` for `rag_approval_owner`.
- Query #6 must return `has_self_approval_guard = true`.
- Query #7 must show all 8 `rag_*` roles + 3 Supabase roles present and `USAGE` on `extensions`.

---

## 4. Phase 2 — Ordered Migration Execution (Separate Steps & Checks)

### Step 2A — Execute Hardened Migration `001`
Run [001_document_lifecycle.sql](file:///c:/Users/arjul/Desktop/RAG/Kryptrion_RAG/ADV_RAG/migrations/001_document_lifecycle.sql) (`BEGIN; ... COMMIT;`). Notice `001` aborts immediately if `approval_no_self_approval` is absent and never drops or alters dual-control protections.

### Step 2B — Read-Only Inter-Migration Verification SQL
Confirm `001` objects exist and dual-control remains intact before applying `002`:

```sql
SELECT table_name
FROM information_schema.tables
WHERE table_schema = 'rag'
  AND table_name = 'document_lifecycle_audit';

SELECT conname, contype, pg_get_constraintdef(oid)
FROM pg_constraint
WHERE conrelid = 'rag.document_approvals'::regclass
  AND conname = 'approval_no_self_approval';

SELECT policyname, with_check
FROM pg_policies
WHERE schemaname = 'rag'
  AND tablename = 'document_approvals'
  AND policyname = 'rag_approval_audit_insert';

SELECT pg_get_functiondef('rag.approve_document(uuid,text,uuid,text)'::regprocedure) ~
       'Uploader cannot approve own document' AS self_approval_guard_intact_after_001;
```

### Step 2C — Execute Migration `002`
Run [002_lifecycle_release_and_pdf_upload.sql](file:///c:/Users/arjul/Desktop/RAG/Kryptrion_RAG/ADV_RAG/migrations/002_lifecycle_release_and_pdf_upload.sql) (`BEGIN; ... COMMIT;`).

---

## 5. Phase 3 — Post-Migration Read-Only Verification SQL (NO WRITES)

```sql
-- 1. Verify historical record counts did NOT decrease
SELECT 'document_registry' AS tbl, COUNT(*) FROM rag.document_registry
UNION ALL SELECT 'document_staging', COUNT(*) FROM rag.document_staging
UNION ALL SELECT 'document_approvals', COUNT(*) FROM rag.document_approvals
UNION ALL SELECT 'document_chunks', COUNT(*) FROM rag.document_chunks
UNION ALL SELECT 'document_chunks_active', COUNT(*) FROM rag.document_chunks WHERE is_active IS TRUE;

-- 2. Verify approval_no_self_approval CHECK & rag_approval_audit_insert RLS remain enforced
SELECT conname, contype, convalidated, pg_get_constraintdef(oid) AS definition
FROM pg_constraint
WHERE conrelid = 'rag.document_approvals'::regclass
  AND conname = 'approval_no_self_approval';

SELECT policyname, cmd, roles, with_check
FROM pg_policies
WHERE schemaname = 'rag'
  AND tablename = 'document_approvals'
  AND policyname = 'rag_approval_audit_insert';

-- 3. Verify rag.approve_document() retains self-approval protection
SELECT pg_get_functiondef('rag.approve_document(uuid,text,uuid,text)'::regprocedure) ~
       'Uploader cannot approve own document' AS self_approval_guard_intact_after_002;

-- 4. Verify all new release tables and unique active index
SELECT table_name
FROM information_schema.tables
WHERE table_schema = 'rag'
  AND table_name IN ('document_releases', 'document_release_items', 'document_lifecycle_audit')
ORDER BY table_name;

SELECT indexname, indexdef
FROM pg_indexes
WHERE schemaname = 'rag'
  AND indexname = 'document_registry_one_approved_version_per_source';

-- 5. Verify function ownership, SECURITY DEFINER, search_path, and privilege boundaries
SELECT p.proname,
       pg_get_userbyid(p.proowner) AS owner,
       p.prosecdef AS security_definer,
       p.proconfig AS function_config,
       p.proacl AS privileges
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'rag'
  AND p.proname IN (
      'approve_document', 'reader_can_access_chunk', 'audit_document_submission',
      'audit_document_decision', 'check_duplicate_document', 'stage_document_draft',
      'create_release_with_groups', 'validate_document', 'publish_document',
      'validate_release', 'publish_release', 'deactivate_document', 'restore_document',
      'admin_list_documents', 'admin_document_versions', 'admin_document_audit',
      'admin_list_releases', 'admin_get_release'
  )
ORDER BY p.proname;

-- 6. Verify anon/authenticated/service_role have NO privileges on rag tables and reader_can_access_chunk is locked to 4 readers only
SELECT grantee, table_name, privilege_type
FROM information_schema.role_table_grants
WHERE table_schema = 'rag'
  AND grantee IN ('PUBLIC', 'anon', 'authenticated', 'service_role');

SELECT p.oid::regprocedure AS fn,
       pg_get_userbyid(p.proowner) AS owner,
       p.proacl AS acl
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'rag'
  AND p.proname = 'reader_can_access_chunk';
```

---

## 6. Phase 4 — Application Rollout & Read-Only Smoke Checks

1. Deploy `api.py`, `src/pdf_upload.py`, `src/submission.py`, and `src/document_lifecycle.py`.
2. Confirm `SUPABASE_DB_URL` connects as `rag_ingest` (`sslmode=require`) and `SUPABASE_APPROVAL_DB_URL` connects as `rag_approval_executor` (`sslmode=require`).
3. Verify `/health/live` -> `200`, `/health/ready` -> `200`, unauthenticated `/api/v1/admin/releases` -> `401`, non-admin -> `403`, and approved `super_admin` `GET /api/v1/admin/releases` -> `200` before resuming traffic.
