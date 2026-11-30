BEGIN;

-- ============================================================
-- KRYPTRION PHASE II — LIFECYCLE, ATOMIC RELEASES & PDF UPLOAD
-- Review-only migration. DO NOT execute against production Supabase.
-- Preserves dual-control on approve_document() while enabling
-- single-Super-Admin Draft -> Validated -> Published -> Archived/Superseded
-- workflows via publish_document() and publish_release().
-- ============================================================

-- 1. Create atomic release tables owned by rag_approval_owner.

CREATE TABLE IF NOT EXISTS rag.document_releases (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    release_name text NOT NULL
        CHECK (length(btrim(release_name)) BETWEEN 1 AND 255),
    release_type text NOT NULL
        CHECK (release_type IN ('single_group', 'five_group_release')),
    status text NOT NULL DEFAULT 'draft'
        CHECK (
            status IN (
                'draft',
                'validated',
                'published',
                'failed',
                'superseded',
                'archived'
            )
        ),
    created_by uuid NOT NULL,
    validated_by uuid,
    validated_at timestamptz,
    published_by uuid,
    published_at timestamptz,
    remarks text,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS rag.document_release_items (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    release_id uuid NOT NULL
        REFERENCES rag.document_releases(id)
        ON DELETE RESTRICT,
    document_id uuid NOT NULL
        REFERENCES rag.document_registry(id)
        ON DELETE RESTRICT,
    group_key text NOT NULL
        CHECK (
            group_key IN (
                'shared',
                'soc_analyst',
                'security_engineer',
                'it_operations',
                'super_admin'
            )
        ),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (release_id, group_key),
    UNIQUE (release_id, document_id)
);

CREATE INDEX IF NOT EXISTS document_releases_status_idx
    ON rag.document_releases (status, created_at DESC);

CREATE INDEX IF NOT EXISTS document_release_items_release_idx
    ON rag.document_release_items (release_id);

ALTER TABLE rag.document_releases
    ENABLE ROW LEVEL SECURITY;
ALTER TABLE rag.document_releases
    FORCE ROW LEVEL SECURITY;
ALTER TABLE rag.document_releases
    OWNER TO rag_approval_owner;

ALTER TABLE rag.document_release_items
    ENABLE ROW LEVEL SECURITY;
ALTER TABLE rag.document_release_items
    FORCE ROW LEVEL SECURITY;
ALTER TABLE rag.document_release_items
    OWNER TO rag_approval_owner;

REVOKE ALL ON rag.document_releases FROM PUBLIC;
REVOKE ALL ON rag.document_release_items FROM PUBLIC;

DO $$
DECLARE
    v_role text;
BEGIN
    FOREACH v_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE rag.document_releases FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON TABLE rag.document_release_items FROM %I', v_role);
        END IF;
    END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE
    ON TABLE rag.document_releases
    TO rag_approval_owner;
GRANT SELECT, INSERT
    ON TABLE rag.document_releases
    TO rag_submission_owner;

GRANT SELECT, INSERT
    ON TABLE rag.document_release_items
    TO rag_approval_owner;
GRANT SELECT, INSERT
    ON TABLE rag.document_release_items
    TO rag_submission_owner;

DROP POLICY IF EXISTS release_owner_all ON rag.document_releases;
CREATE POLICY release_owner_all
    ON rag.document_releases
    FOR ALL
    TO rag_approval_owner
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS release_submission_select ON rag.document_releases;
CREATE POLICY release_submission_select
    ON rag.document_releases
    FOR SELECT
    TO rag_submission_owner
    USING (true);

DROP POLICY IF EXISTS release_submission_insert ON rag.document_releases;
CREATE POLICY release_submission_insert
    ON rag.document_releases
    FOR INSERT
    TO rag_submission_owner
    WITH CHECK (status = 'draft');

DROP POLICY IF EXISTS release_items_owner_all ON rag.document_release_items;
CREATE POLICY release_items_owner_all
    ON rag.document_release_items
    FOR ALL
    TO rag_approval_owner
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS release_items_submission_select ON rag.document_release_items;
CREATE POLICY release_items_submission_select
    ON rag.document_release_items
    FOR SELECT
    TO rag_submission_owner
    USING (true);

DROP POLICY IF EXISTS release_items_submission_insert ON rag.document_release_items;
CREATE POLICY release_items_submission_insert
    ON rag.document_release_items
    FOR INSERT
    TO rag_submission_owner
    WITH CHECK (
        EXISTS (
            SELECT 1
            FROM rag.document_releases rel
            WHERE rel.id = document_release_items.release_id
              AND rel.status = 'draft'
        )
    );


-- 2. Extend document_registry for full lifecycle states, PDF hashes, and releases.

ALTER TABLE rag.document_registry
    ADD COLUMN IF NOT EXISTS file_sha256 character(64),
    ADD COLUMN IF NOT EXISTS release_id uuid
        REFERENCES rag.document_releases(id)
        ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS validated_by uuid,
    ADD COLUMN IF NOT EXISTS validated_at timestamptz,
    ADD COLUMN IF NOT EXISTS validation_report jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS published_by uuid,
    ADD COLUMN IF NOT EXISTS published_at timestamptz;

ALTER TABLE rag.document_registry
    DROP CONSTRAINT IF EXISTS document_registry_file_sha256_check;
ALTER TABLE rag.document_registry
    ADD CONSTRAINT document_registry_file_sha256_check
    CHECK (file_sha256 IS NULL OR file_sha256 ~ '^[a-f0-9]{64}$');

CREATE INDEX IF NOT EXISTS document_registry_file_sha256_idx
    ON rag.document_registry (file_sha256)
    WHERE file_sha256 IS NOT NULL;

CREATE INDEX IF NOT EXISTS document_registry_release_idx
    ON rag.document_registry (release_id)
    WHERE release_id IS NOT NULL;

ALTER TABLE rag.document_registry
    DROP CONSTRAINT IF EXISTS document_registry_status_check;

ALTER TABLE rag.document_registry
    ADD CONSTRAINT document_registry_status_check
    CHECK (
        status = ANY (
            ARRAY[
                'pending',
                'draft',
                'validated',
                'published',
                'approved',
                'rejected',
                'superseded',
                'retired',
                'archived',
                'deactivated'
            ]::text[]
        )
    );

DO $migration$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM rag.document_registry
        WHERE status IN ('approved', 'published')
        GROUP BY source
        HAVING COUNT(*) > 1
    ) THEN
        RAISE EXCEPTION
            'Multiple active versions exist for at least one source. Resolve data consistency before migration.';
    END IF;
END;
$migration$;

DROP INDEX IF EXISTS rag.document_registry_one_approved_version_per_source;

CREATE UNIQUE INDEX document_registry_one_approved_version_per_source
    ON rag.document_registry (source)
    WHERE status IN ('approved', 'published');

DROP POLICY IF EXISTS rag_submission_owner_registry_insert
    ON rag.document_registry;
CREATE POLICY rag_submission_owner_registry_insert
    ON rag.document_registry
    FOR INSERT
    TO rag_submission_owner
    WITH CHECK (status IN ('pending', 'draft'));

DROP POLICY IF EXISTS rag_owner_staging_insert
    ON rag.document_staging;
DROP POLICY IF EXISTS rag_submission_owner_staging_insert
    ON rag.document_staging;
CREATE POLICY rag_submission_owner_staging_insert
    ON rag.document_staging
    FOR INSERT
    TO rag_submission_owner
    WITH CHECK (
        EXISTS (
            SELECT 1
            FROM rag.document_registry r
            WHERE r.id = document_staging.document_id
              AND r.document_version = document_staging.document_version
              AND r.status IN ('pending', 'draft')
        )
    );

DROP POLICY IF EXISTS rag_approval_registry_update
    ON rag.document_registry;
CREATE POLICY rag_approval_registry_update
    ON rag.document_registry
    FOR UPDATE
    TO rag_approval_owner
    USING (
        status IN (
            'pending',
            'draft',
            'validated',
            'published',
            'approved',
            'superseded',
            'retired',
            'archived',
            'deactivated'
        )
    )
    WITH CHECK (
        status IN (
            'validated',
            'published',
            'approved',
            'rejected',
            'superseded',
            'retired',
            'archived',
            'deactivated'
        )
    );

DROP POLICY IF EXISTS rag_approval_chunks_insert
    ON rag.document_chunks;
CREATE POLICY rag_approval_chunks_insert
    ON rag.document_chunks
    FOR INSERT
    TO rag_approval_owner
    WITH CHECK (
        classification_status = 'approved'
        AND is_active IS TRUE
        AND EXISTS (
            SELECT 1
            FROM rag.document_registry r
            WHERE r.id = document_chunks.document_id
              AND r.document_version = document_chunks.document_version
              AND r.source = document_chunks.source
              AND r.status IN ('approved', 'published')
              AND r.access_scope = document_chunks.access_scope
              AND r.allowed_roles = document_chunks.allowed_roles
        )
    );


-- 3. Preserve dual-control self-approval protections on document_approvals
-- and rag.approve_document() without dropping constraints or historical records.

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conrelid = 'rag.document_approvals'::regclass
          AND conname = 'approval_no_self_approval'
    ) THEN
        ALTER TABLE rag.document_approvals
            ADD CONSTRAINT approval_no_self_approval
            CHECK (approver_id <> uploader_id) NOT VALID;
    END IF;
END;
$migration$;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policies
        WHERE schemaname = 'rag'
          AND tablename = 'document_approvals'
          AND policyname = 'rag_approval_audit_insert'
    ) THEN
        CREATE POLICY rag_approval_audit_insert
            ON rag.document_approvals
            FOR INSERT
            TO rag_approval_owner
            WITH CHECK (approver_id <> uploader_id);
    END IF;
END;
$migration$;

CREATE OR REPLACE FUNCTION rag.approve_document(
    p_document_id uuid,
    p_decision text,
    p_approver_id uuid,
    p_remarks text DEFAULT NULL::text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_source TEXT;
    v_doc rag.document_registry%ROWTYPE;
    v_staging_count BIGINT;
    v_promoted_count BIGINT;
    v_retired_count BIGINT;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized approval executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_document_id IS NULL
       OR p_approver_id IS NULL
       OR p_decision IS NULL
       OR p_decision NOT IN ('approved', 'rejected') THEN
        RAISE EXCEPTION 'Invalid approval request';
    END IF;

    IF p_remarks IS NOT NULL
       AND length(p_remarks) > 2000 THEN
        RAISE EXCEPTION 'Remarks exceed maximum length';
    END IF;

    SELECT source
    INTO v_source
    FROM rag.document_registry
    WHERE id = p_document_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Document not found';
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtextextended(v_source, 0)
    );

    SELECT *
    INTO v_doc
    FROM rag.document_registry
    WHERE id = p_document_id
    FOR UPDATE;

    IF NOT FOUND OR v_doc.status <> 'pending' THEN
        RAISE EXCEPTION 'Document is not pending approval';
    END IF;

    IF p_approver_id = v_doc.uploaded_by THEN
        RAISE EXCEPTION 'Uploader cannot approve own document'
            USING ERRCODE = '42501';
    END IF;

    SELECT count(*)
    INTO v_staging_count
    FROM rag.document_staging
    WHERE document_id = v_doc.id
      AND document_version = v_doc.document_version;

    IF p_decision = 'approved'
       AND v_staging_count = 0 THEN
        RAISE EXCEPTION 'No staging chunks available';
    END IF;

    IF p_decision = 'approved' AND EXISTS (
        SELECT 1
        FROM rag.document_registry r
        WHERE r.source = v_doc.source
          AND r.status IN ('approved', 'published')
          AND r.document_version > v_doc.document_version
    ) THEN
        RAISE EXCEPTION
            'A newer approved version already exists';
    END IF;

    IF p_decision = 'rejected' THEN
        UPDATE rag.document_registry
        SET status = 'rejected'
        WHERE id = v_doc.id
          AND status = 'pending';

        INSERT INTO rag.document_approvals (
            document_id,
            decision,
            approver_id,
            uploader_id,
            classification_snapshot,
            remarks
        )
        VALUES (
            v_doc.id,
            'rejected',
            p_approver_id,
            v_doc.uploaded_by,
            jsonb_build_object(
                'source', v_doc.source,
                'document_version', v_doc.document_version,
                'document_type', v_doc.document_type,
                'access_scope', v_doc.access_scope,
                'allowed_roles', to_jsonb(v_doc.allowed_roles),
                'content_hash', v_doc.content_hash,
                'classification_metadata',
                    v_doc.classification_metadata
            ),
            NULLIF(btrim(p_remarks), '')
        );

        RETURN jsonb_build_object(
            'document_id', v_doc.id,
            'document_version', v_doc.document_version,
            'decision', 'rejected',
            'chunks_activated', 0
        );
    END IF;

    UPDATE rag.document_chunks
    SET is_active = false
    WHERE source = v_doc.source
      AND is_active IS TRUE
      AND document_id <> v_doc.id;

    UPDATE rag.document_registry
    SET status = 'retired'
    WHERE source = v_doc.source
      AND status IN ('approved', 'published')
      AND id <> v_doc.id;

    GET DIAGNOSTICS v_retired_count = ROW_COUNT;

    UPDATE rag.document_registry
    SET status = 'approved'
    WHERE id = v_doc.id
      AND status = 'pending';

    INSERT INTO rag.document_chunks (
        content,
        embedding,
        source,
        page_number,
        chunk_index,
        access_scope,
        allowed_roles,
        classification_status,
        content_hash,
        embedding_model,
        metadata,
        document_id,
        document_version,
        is_active
    )
    SELECT
        s.content,
        s.embedding,
        v_doc.source,
        s.page_number,
        s.chunk_index,
        v_doc.access_scope,
        v_doc.allowed_roles,
        'approved',
        s.content_hash,
        s.embedding_model,
        s.metadata || jsonb_build_object(
            'document_type', v_doc.document_type,
            'classification_metadata',
                v_doc.classification_metadata
        ),
        v_doc.id,
        v_doc.document_version,
        true
    FROM rag.document_staging s
    WHERE s.document_id = v_doc.id
      AND s.document_version = v_doc.document_version
    ORDER BY s.page_number, s.chunk_index;

    GET DIAGNOSTICS v_promoted_count = ROW_COUNT;

    IF v_promoted_count <> v_staging_count THEN
        RAISE EXCEPTION 'Chunk promotion count mismatch';
    END IF;

    INSERT INTO rag.document_approvals (
        document_id,
        decision,
        approver_id,
        uploader_id,
        classification_snapshot,
        remarks
    )
    VALUES (
        v_doc.id,
        'approved',
        p_approver_id,
        v_doc.uploaded_by,
        jsonb_build_object(
            'source', v_doc.source,
            'document_version', v_doc.document_version,
            'document_type', v_doc.document_type,
            'access_scope', v_doc.access_scope,
            'allowed_roles', to_jsonb(v_doc.allowed_roles),
            'content_hash', v_doc.content_hash,
            'classification_metadata',
                v_doc.classification_metadata
        ),
        NULLIF(btrim(p_remarks), '')
    );

    RETURN jsonb_build_object(
        'document_id', v_doc.id,
        'document_version', v_doc.document_version,
        'decision', 'approved',
        'chunks_activated', v_promoted_count,
        'previous_versions_retired', v_retired_count
    );
END;
$function$;

ALTER FUNCTION rag.approve_document(uuid, text, uuid, text)
    OWNER TO rag_approval_owner;


-- 4. Update reader_can_access_chunk() to allow both legacy 'approved' and new 'published'
-- registry statuses while preserving strict four-role + shared RLS boundaries.

CREATE OR REPLACE FUNCTION rag.reader_can_access_chunk(
    p_document_id uuid,
    p_document_version integer,
    p_source text,
    p_access_scope text,
    p_allowed_roles text[],
    p_classification_status text,
    p_is_active boolean
)
RETURNS boolean
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'pg_temp'
AS $function$
    SELECT
        p_is_active IS TRUE
        AND p_classification_status = 'approved'
        AND EXISTS (
            SELECT 1
            FROM rag.document_registry r
            WHERE r.id = p_document_id
              AND r.document_version = p_document_version
              AND r.source = p_source
              AND r.status IN ('approved', 'published')
              AND r.access_scope = p_access_scope
              AND r.allowed_roles @> p_allowed_roles
              AND p_allowed_roles @> r.allowed_roles
              AND (
                  (
                      session_user = 'rag_soc_reader'
                      AND (
                          (
                              p_access_scope = 'shared'
                              AND cardinality(p_allowed_roles) = 4
                              AND p_allowed_roles @>
                                  ARRAY[
                                      'soc_analyst',
                                      'security_engineer',
                                      'it_operations',
                                      'super_admin'
                                  ]::TEXT[]
                          )
                          OR
                          (
                              p_access_scope = 'role'
                              AND p_allowed_roles =
                                  ARRAY['soc_analyst']::TEXT[]
                          )
                      )
                  )
                  OR
                  (
                      session_user = 'rag_security_reader'
                      AND (
                          (
                              p_access_scope = 'shared'
                              AND cardinality(p_allowed_roles) = 4
                              AND p_allowed_roles @>
                                  ARRAY[
                                      'soc_analyst',
                                      'security_engineer',
                                      'it_operations',
                                      'super_admin'
                                  ]::TEXT[]
                          )
                          OR
                          (
                              p_access_scope = 'role'
                              AND p_allowed_roles =
                                  ARRAY['security_engineer']::TEXT[]
                          )
                      )
                  )
                  OR
                  (
                      session_user = 'rag_it_reader'
                      AND (
                          (
                              p_access_scope = 'shared'
                              AND cardinality(p_allowed_roles) = 4
                              AND p_allowed_roles @>
                                  ARRAY[
                                      'soc_analyst',
                                      'security_engineer',
                                      'it_operations',
                                      'super_admin'
                                  ]::TEXT[]
                          )
                          OR
                          (
                              p_access_scope = 'role'
                              AND p_allowed_roles =
                                  ARRAY['it_operations']::TEXT[]
                          )
                      )
                  )
                  OR
                  (
                      session_user = 'rag_admin_reader'
                      AND (
                          (
                              p_access_scope = 'shared'
                              AND cardinality(p_allowed_roles) = 4
                              AND p_allowed_roles @>
                                  ARRAY[
                                      'soc_analyst',
                                      'security_engineer',
                                      'it_operations',
                                      'super_admin'
                                  ]::TEXT[]
                          )
                          OR
                          (
                              p_access_scope = 'role'
                              AND p_allowed_roles =
                                  ARRAY['super_admin']::TEXT[]
                          )
                      )
                  )
              )
        );
$function$;


-- 5. Extend lifecycle audit schema & trigger support.

ALTER TABLE rag.document_lifecycle_audit
    ALTER COLUMN document_id DROP NOT NULL,
    ALTER COLUMN document_version DROP NOT NULL,
    ADD COLUMN IF NOT EXISTS release_id uuid
        REFERENCES rag.document_releases(id)
        ON DELETE RESTRICT;

ALTER TABLE rag.document_lifecycle_audit
    DROP CONSTRAINT IF EXISTS document_lifecycle_audit_target_check;
ALTER TABLE rag.document_lifecycle_audit
    ADD CONSTRAINT document_lifecycle_audit_target_check
    CHECK (document_id IS NOT NULL OR release_id IS NOT NULL);

ALTER TABLE rag.document_lifecycle_audit
    DROP CONSTRAINT IF EXISTS document_lifecycle_audit_action_check;
ALTER TABLE rag.document_lifecycle_audit
    ADD CONSTRAINT document_lifecycle_audit_action_check
    CHECK (
        action IN (
            'submitted',
            'drafted',
            'validated',
            'validation_failed',
            'published',
            'approved',
            'rejected',
            'superseded',
            'deactivated',
            'archived',
            'restored',
            'release_created',
            'release_validated',
            'release_published',
            'release_failed'
        )
    );

CREATE OR REPLACE FUNCTION rag.audit_document_submission()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
BEGIN
    INSERT INTO rag.document_lifecycle_audit (
        document_id,
        document_version,
        release_id,
        action,
        actor_id,
        details
    )
    VALUES (
        NEW.id,
        NEW.document_version,
        NEW.release_id,
        CASE WHEN NEW.status = 'draft' THEN 'drafted' ELSE 'submitted' END,
        NEW.uploaded_by,
        jsonb_build_object(
            'source', NEW.source,
            'status', NEW.status,
            'content_hash', NEW.content_hash,
            'file_sha256', NEW.file_sha256
        )
    );

    RETURN NEW;
END;
$function$;

ALTER FUNCTION rag.audit_document_submission()
    OWNER TO rag_approval_owner;


-- 6. Restricted ingestion RPCs for duplicate checks, PDF drafts, and releases.

CREATE OR REPLACE FUNCTION rag.check_duplicate_document(
    p_file_sha256 text DEFAULT NULL,
    p_content_hash text DEFAULT NULL,
    p_source text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_existing rag.document_registry%ROWTYPE;
BEGIN
    IF session_user NOT IN ('rag_ingest', 'rag_approval_executor') THEN
        RAISE EXCEPTION 'Unauthorized duplicate check caller'
            USING ERRCODE = '42501';
    END IF;

    IF p_file_sha256 IS NOT NULL AND p_file_sha256 !~ '^[a-f0-9]{64}$' THEN
        RAISE EXCEPTION 'Invalid file_sha256 format'
            USING ERRCODE = '22023';
    END IF;

    IF p_content_hash IS NOT NULL AND p_content_hash !~ '^[a-f0-9]{64}$' THEN
        RAISE EXCEPTION 'Invalid content_hash format'
            USING ERRCODE = '22023';
    END IF;

    IF p_file_sha256 IS NOT NULL THEN
        SELECT *
        INTO v_existing
        FROM rag.document_registry r
        WHERE r.file_sha256 = p_file_sha256
          AND r.status <> 'rejected'
        ORDER BY r.document_version DESC
        LIMIT 1;

        IF FOUND THEN
            RETURN jsonb_build_object(
                'duplicate', true,
                'reason', 'duplicate_file_sha256',
                'document_id', v_existing.id,
                'source', v_existing.source,
                'document_version', v_existing.document_version,
                'status', v_existing.status
            );
        END IF;
    END IF;

    IF p_content_hash IS NOT NULL AND p_source IS NOT NULL THEN
        SELECT *
        INTO v_existing
        FROM rag.document_registry r
        WHERE r.source = p_source
          AND r.content_hash = p_content_hash
          AND r.status IN ('draft', 'pending', 'validated', 'approved', 'published')
        ORDER BY r.document_version DESC
        LIMIT 1;

        IF FOUND THEN
            RETURN jsonb_build_object(
                'duplicate', true,
                'reason', 'duplicate_content_hash',
                'document_id', v_existing.id,
                'source', v_existing.source,
                'document_version', v_existing.document_version,
                'status', v_existing.status
            );
        END IF;
    END IF;

    RETURN jsonb_build_object('duplicate', false);
END;
$function$;

ALTER FUNCTION rag.check_duplicate_document(text, text, text)
    OWNER TO rag_submission_owner;


CREATE OR REPLACE FUNCTION rag.stage_document_draft(
    p_source text,
    p_document_type text,
    p_access_scope text,
    p_allowed_roles text[],
    p_content_hash text,
    p_file_sha256 text,
    p_uploaded_by uuid,
    p_classification_metadata jsonb,
    p_chunks jsonb,
    p_release_id uuid DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_document_id uuid;
    v_document_version integer;
    v_chunk jsonb;
    v_embedding vector(384);
    v_page_number integer;
    v_chunk_index integer;
    v_chunk_count integer := 0;
    v_role_count integer;
    v_duplicate rag.document_registry%ROWTYPE;
BEGIN
    IF session_user <> 'rag_ingest' THEN
        RAISE EXCEPTION 'Unauthorized submission caller'
            USING ERRCODE = '42501';
    END IF;

    IF p_source IS NULL OR length(trim(p_source)) = 0 OR length(p_source) > 255 THEN
        RAISE EXCEPTION 'Document source is invalid'
            USING ERRCODE = '22023';
    END IF;

    IF p_document_type IS NULL OR length(trim(p_document_type)) = 0 THEN
        RAISE EXCEPTION 'Document type is required'
            USING ERRCODE = '22023';
    END IF;

    IF p_uploaded_by IS NULL THEN
        RAISE EXCEPTION 'Verified uploader ID is required'
            USING ERRCODE = '22023';
    END IF;

    IF p_content_hash IS NULL OR p_content_hash !~ '^[a-f0-9]{64}$' THEN
        RAISE EXCEPTION 'Invalid document content hash'
            USING ERRCODE = '22023';
    END IF;

    IF p_file_sha256 IS NOT NULL AND p_file_sha256 !~ '^[a-f0-9]{64}$' THEN
        RAISE EXCEPTION 'Invalid document file hash'
            USING ERRCODE = '22023';
    END IF;

    IF jsonb_typeof(p_classification_metadata) <> 'object'
       OR p_classification_metadata IS NULL THEN
        RAISE EXCEPTION 'Classification metadata must be a JSON object'
            USING ERRCODE = '22023';
    END IF;

    IF p_allowed_roles IS NULL
       OR cardinality(p_allowed_roles) = 0
       OR array_position(p_allowed_roles, NULL) IS NOT NULL THEN
        RAISE EXCEPTION 'A valid role list is required'
            USING ERRCODE = '22023';
    END IF;

    IF NOT (
        p_allowed_roles <@
        ARRAY[
            'soc_analyst',
            'security_engineer',
            'it_operations',
            'super_admin'
        ]::text[]
    ) THEN
        RAISE EXCEPTION 'Invalid role in allowed_roles'
            USING ERRCODE = '22023';
    END IF;

    SELECT count(DISTINCT role_name)
    INTO v_role_count
    FROM unnest(p_allowed_roles) AS roles(role_name);

    IF v_role_count <> cardinality(p_allowed_roles) THEN
        RAISE EXCEPTION 'Duplicate roles are not allowed'
            USING ERRCODE = '22023';
    END IF;

    IF p_access_scope = 'shared' THEN
        IF cardinality(p_allowed_roles) <> 4 THEN
            RAISE EXCEPTION 'Shared documents must allow all four roles'
                USING ERRCODE = '22023';
        END IF;
    ELSIF p_access_scope = 'role' THEN
        IF cardinality(p_allowed_roles) <> 1 THEN
            RAISE EXCEPTION 'Role documents must allow exactly one role'
                USING ERRCODE = '22023';
        END IF;
    ELSE
        RAISE EXCEPTION 'Invalid access scope'
            USING ERRCODE = '22023';
    END IF;

    IF p_chunks IS NULL OR jsonb_typeof(p_chunks) <> 'array' THEN
        RAISE EXCEPTION 'Chunks must be a JSON array'
            USING ERRCODE = '22023';
    END IF;

    v_chunk_count := jsonb_array_length(p_chunks);
    IF v_chunk_count < 1 OR v_chunk_count > 2000 THEN
        RAISE EXCEPTION 'Chunk count must be between 1 and 2000'
            USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtextextended(p_source, 0)
    );

    -- Prevent duplicate non-rejected PDF uploads or identical content re-staging.
    IF p_file_sha256 IS NOT NULL THEN
        SELECT *
        INTO v_duplicate
        FROM rag.document_registry r
        WHERE r.file_sha256 = p_file_sha256
          AND r.status <> 'rejected'
        LIMIT 1;

        IF FOUND THEN
            RAISE EXCEPTION 'Duplicate PDF file hash already staged or published (source: %)', v_duplicate.source
                USING ERRCODE = '23505';
        END IF;
    END IF;

    SELECT *
    INTO v_duplicate
    FROM rag.document_registry r
    WHERE r.source = p_source
      AND r.content_hash = p_content_hash
      AND r.status IN ('draft', 'pending', 'validated', 'approved', 'published')
    LIMIT 1;

    IF FOUND THEN
        RAISE EXCEPTION 'Duplicate content hash already exists in active/pending/draft version for source %', p_source
            USING ERRCODE = '23505';
    END IF;

    SELECT COALESCE(MAX(document_version), 0) + 1
    INTO v_document_version
    FROM rag.document_registry
    WHERE source = p_source;

    INSERT INTO rag.document_registry (
        source,
        document_version,
        document_type,
        access_scope,
        allowed_roles,
        content_hash,
        file_sha256,
        release_id,
        status,
        uploaded_by,
        classification_metadata
    )
    VALUES (
        p_source,
        v_document_version,
        p_document_type,
        p_access_scope,
        p_allowed_roles,
        p_content_hash,
        p_file_sha256,
        p_release_id,
        'draft',
        p_uploaded_by,
        p_classification_metadata
    )
    RETURNING id INTO v_document_id;

    FOR v_chunk IN
        SELECT value
        FROM jsonb_array_elements(p_chunks)
    LOOP
        IF jsonb_typeof(v_chunk) <> 'object' THEN
            RAISE EXCEPTION 'Each chunk must be a JSON object'
                USING ERRCODE = '22023';
        END IF;

        IF jsonb_typeof(v_chunk->'content') <> 'string'
           OR length(trim(v_chunk->>'content')) = 0
           OR length(v_chunk->>'content') > 20000 THEN
            RAISE EXCEPTION 'Invalid chunk content'
                USING ERRCODE = '22023';
        END IF;

        IF jsonb_typeof(v_chunk->'page_number') <> 'number'
           OR (v_chunk->>'page_number') !~ '^[0-9]+$' THEN
            RAISE EXCEPTION 'Invalid chunk page number'
                USING ERRCODE = '22023';
        END IF;

        IF jsonb_typeof(v_chunk->'chunk_index') <> 'number'
           OR (v_chunk->>'chunk_index') !~ '^[0-9]+$' THEN
            RAISE EXCEPTION 'Invalid chunk index'
                USING ERRCODE = '22023';
        END IF;

        v_page_number := (v_chunk->>'page_number')::integer;
        v_chunk_index := (v_chunk->>'chunk_index')::integer;

        IF v_page_number < 1 OR v_chunk_index < 0 THEN
            RAISE EXCEPTION 'Invalid page number or chunk index'
                USING ERRCODE = '22023';
        END IF;

        IF v_chunk->>'content_hash' IS NULL
           OR v_chunk->>'content_hash' !~ '^[a-f0-9]{64}$' THEN
            RAISE EXCEPTION 'Invalid chunk content hash'
                USING ERRCODE = '22023';
        END IF;

        IF jsonb_typeof(v_chunk->'embedding') <> 'array'
           OR jsonb_array_length(v_chunk->'embedding') <> 384 THEN
            RAISE EXCEPTION 'Each embedding must contain exactly 384 values'
                USING ERRCODE = '22023';
        END IF;

        IF v_chunk->>'embedding_model' IS NULL
           OR length(trim(v_chunk->>'embedding_model')) = 0 THEN
            RAISE EXCEPTION 'Embedding model is required'
                USING ERRCODE = '22023';
        END IF;

        IF v_chunk->'metadata' IS NOT NULL
           AND jsonb_typeof(v_chunk->'metadata') <> 'object' THEN
            RAISE EXCEPTION 'Chunk metadata must be a JSON object'
                USING ERRCODE = '22023';
        END IF;

        v_embedding := (v_chunk->'embedding')::text::vector(384);

        IF vector_dims(v_embedding) <> 384 THEN
            RAISE EXCEPTION 'Embedding dimension mismatch'
                USING ERRCODE = '22023';
        END IF;

        INSERT INTO rag.document_staging (
            document_id,
            document_version,
            content,
            embedding,
            page_number,
            chunk_index,
            content_hash,
            embedding_model,
            metadata
        )
        VALUES (
            v_document_id,
            v_document_version,
            v_chunk->>'content',
            v_embedding,
            v_page_number,
            v_chunk_index,
            v_chunk->>'content_hash',
            v_chunk->>'embedding_model',
            COALESCE(v_chunk->'metadata', '{}'::jsonb)
        );
    END LOOP;

    RETURN jsonb_build_object(
        'document_id', v_document_id,
        'document_version', v_document_version,
        'source', p_source,
        'status', 'draft',
        'release_id', p_release_id,
        'chunks_staged', v_chunk_count
    );
END;
$function$;

ALTER FUNCTION rag.stage_document_draft(text, text, text, text[], text, text, uuid, jsonb, jsonb, uuid)
    OWNER TO rag_submission_owner;


CREATE OR REPLACE FUNCTION rag.create_release_with_groups(
    p_release_name text,
    p_release_type text,
    p_created_by uuid,
    p_items jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_release_id uuid;
    v_item jsonb;
    v_group_key text;
    v_access_scope text;
    v_allowed_roles text[];
    v_seen_groups text[] := ARRAY[]::text[];
    v_seen_sources text[] := ARRAY[]::text[];
    v_item_source text;
    v_stage_result jsonb;
    v_item_results jsonb := '[]'::jsonb;
    v_expected_groups text[] := ARRAY[
        'shared',
        'soc_analyst',
        'security_engineer',
        'it_operations',
        'super_admin'
    ]::text[];
BEGIN
    IF session_user <> 'rag_ingest' THEN
        RAISE EXCEPTION 'Unauthorized release submission caller'
            USING ERRCODE = '42501';
    END IF;

    IF p_release_name IS NULL OR length(btrim(p_release_name)) = 0
       OR length(p_release_name) > 255 THEN
        RAISE EXCEPTION 'Invalid release name'
            USING ERRCODE = '22023';
    END IF;

    IF p_release_type NOT IN ('single_group', 'five_group_release') THEN
        RAISE EXCEPTION 'Invalid release type'
            USING ERRCODE = '22023';
    END IF;

    IF p_created_by IS NULL THEN
        RAISE EXCEPTION 'Verified creator UUID is required'
            USING ERRCODE = '22023';
    END IF;

    IF p_items IS NULL OR jsonb_typeof(p_items) <> 'array' THEN
        RAISE EXCEPTION 'Release items must be a JSON array'
            USING ERRCODE = '22023';
    END IF;

    IF p_release_type = 'five_group_release'
       AND jsonb_array_length(p_items) <> 5 THEN
        RAISE EXCEPTION 'A five-group release must contain all five knowledge groups'
            USING ERRCODE = '22023';
    END IF;

    IF p_release_type = 'single_group'
       AND jsonb_array_length(p_items) <> 1 THEN
        RAISE EXCEPTION 'A single-group release must contain exactly one group'
            USING ERRCODE = '22023';
    END IF;

    INSERT INTO rag.document_releases (
        release_name,
        release_type,
        status,
        created_by
    )
    VALUES (
        btrim(p_release_name),
        p_release_type,
        'draft',
        p_created_by
    )
    RETURNING id INTO v_release_id;

    FOR v_item IN
        SELECT value
        FROM jsonb_array_elements(p_items) AS item(value)
        ORDER BY COALESCE(item.value->>'source', ''), COALESCE(item.value->>'group_key', '')
    LOOP
        v_group_key := v_item->>'group_key';
        v_access_scope := v_item->>'access_scope';
        SELECT COALESCE(array_agg(r), ARRAY[]::text[])
        INTO v_allowed_roles
        FROM jsonb_array_elements_text(v_item->'allowed_roles') AS r;

        IF v_group_key IS NULL OR NOT (v_group_key = ANY (v_expected_groups)) THEN
            RAISE EXCEPTION 'Invalid release group_key'
                USING ERRCODE = '22023';
        END IF;

        IF v_group_key = ANY (v_seen_groups) THEN
            RAISE EXCEPTION 'Duplicate release group_key: %', v_group_key
                USING ERRCODE = '22023';
        END IF;
        v_seen_groups := array_append(v_seen_groups, v_group_key);

        v_item_source := btrim(COALESCE(v_item->>'source', ''));
        IF v_item_source = '' THEN
            RAISE EXCEPTION 'Release item source is required'
                USING ERRCODE = '22023';
        END IF;
        IF v_item_source = ANY (v_seen_sources) THEN
            RAISE EXCEPTION 'Duplicate release source: %', v_item_source
                USING ERRCODE = '22023';
        END IF;
        v_seen_sources := array_append(v_seen_sources, v_item_source);

        IF v_group_key = 'shared' THEN
            IF v_access_scope <> 'shared' OR cardinality(v_allowed_roles) <> 4 THEN
                RAISE EXCEPTION 'Shared group classification mismatch'
                    USING ERRCODE = '22023';
            END IF;
        ELSE
            IF v_access_scope <> 'role' OR v_allowed_roles <> ARRAY[v_group_key]::text[] THEN
                RAISE EXCEPTION 'Role group classification mismatch for %', v_group_key
                    USING ERRCODE = '22023';
            END IF;
        END IF;

        v_stage_result := rag.stage_document_draft(
            v_item->>'source',
            v_item->>'document_type',
            v_access_scope,
            v_allowed_roles,
            v_item->>'content_hash',
            v_item->>'file_sha256',
            p_created_by,
            v_item->'classification',
            v_item->'chunks',
            v_release_id
        );

        INSERT INTO rag.document_release_items (
            release_id,
            document_id,
            group_key
        )
        VALUES (
            v_release_id,
            (v_stage_result->>'document_id')::uuid,
            v_group_key
        );

        v_item_results := v_item_results || jsonb_build_array(
            v_stage_result || jsonb_build_object('group_key', v_group_key)
        );
    END LOOP;

    IF p_release_type = 'five_group_release'
       AND NOT (v_seen_groups @> v_expected_groups AND v_expected_groups @> v_seen_groups) THEN
        RAISE EXCEPTION 'Five-group release completeness check failed'
            USING ERRCODE = '22023';
    END IF;

    RETURN jsonb_build_object(
        'release_id', v_release_id,
        'release_name', btrim(p_release_name),
        'release_type', p_release_type,
        'status', 'draft',
        'items', v_item_results
    );
END;
$function$;

ALTER FUNCTION rag.create_release_with_groups(text, text, uuid, jsonb)
    OWNER TO rag_submission_owner;


-- 7. Lifecycle validation, single-Super-Admin publish, and atomic 5-group release publish.

CREATE OR REPLACE FUNCTION rag._validate_staged_document_internal(
    p_doc rag.document_registry,
    p_actor_id uuid,
    p_validation_report jsonb DEFAULT '{}'::jsonb
)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_staging_count bigint;
    v_invalid_count bigint;
BEGIN
    IF p_doc.status <> 'draft' THEN
        RAISE EXCEPTION 'Only draft documents can be validated (current status: %)', p_doc.status;
    END IF;

    SELECT
        COUNT(*),
        COUNT(*) FILTER (
            WHERE length(btrim(content)) = 0
               OR page_number < 1
               OR chunk_index < 0
               OR content_hash !~ '^[a-f0-9]{64}$'
               OR vector_dims(embedding) <> 384
        )
    INTO v_staging_count, v_invalid_count
    FROM rag.document_staging
    WHERE document_id = p_doc.id
      AND document_version = p_doc.document_version;

    IF v_staging_count < 1 THEN
        RAISE EXCEPTION 'No staging chunks exist for document %', p_doc.id;
    END IF;

    IF v_invalid_count > 0 THEN
        RAISE EXCEPTION 'Staging chunk validation failed for document %', p_doc.id;
    END IF;

    UPDATE rag.document_registry
    SET status = 'validated',
        validated_by = p_actor_id,
        validated_at = now(),
        validation_report = COALESCE(p_validation_report, '{}'::jsonb)
    WHERE id = p_doc.id
      AND status = 'draft';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Document status changed unexpectedly during validation';
    END IF;

    INSERT INTO rag.document_lifecycle_audit (
        document_id,
        document_version,
        release_id,
        action,
        actor_id,
        details
    )
    VALUES (
        p_doc.id,
        p_doc.document_version,
        p_doc.release_id,
        'validated',
        p_actor_id,
        jsonb_build_object(
            'source', p_doc.source,
            'chunks_validated', v_staging_count,
            'validation_report', COALESCE(p_validation_report, '{}'::jsonb)
        )
    );

    RETURN v_staging_count;
END;
$function$;

ALTER FUNCTION rag._validate_staged_document_internal(rag.document_registry, uuid, jsonb)
    OWNER TO rag_approval_owner;


CREATE OR REPLACE FUNCTION rag._promote_validated_document_internal(
    p_doc rag.document_registry,
    p_actor_id uuid,
    p_remarks text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_staging_count bigint;
    v_promoted_count bigint;
    v_prev rag.document_registry%ROWTYPE;
    v_prev_deactivated bigint := 0;
    v_superseded_count bigint := 0;
BEGIN
    IF p_doc.status <> 'validated' THEN
        RAISE EXCEPTION 'Only validated documents can be published (current status: %)', p_doc.status;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM rag.document_registry r
        WHERE r.source = p_doc.source
          AND r.status IN ('approved', 'published')
          AND r.document_version > p_doc.document_version
    ) THEN
        RAISE EXCEPTION 'A newer active version already exists for source %', p_doc.source;
    END IF;

    SELECT COUNT(*)
    INTO v_staging_count
    FROM rag.document_staging
    WHERE document_id = p_doc.id
      AND document_version = p_doc.document_version;

    IF v_staging_count < 1 THEN
        RAISE EXCEPTION 'No staging chunks available for publication';
    END IF;

    FOR v_prev IN
        SELECT *
        FROM rag.document_registry r
        WHERE r.source = p_doc.source
          AND r.status IN ('approved', 'published')
          AND r.id <> p_doc.id
        ORDER BY r.document_version DESC
        FOR UPDATE
    LOOP
        UPDATE rag.document_chunks
        SET is_active = false
        WHERE document_id = v_prev.id
          AND document_version = v_prev.document_version
          AND is_active IS TRUE;

        GET DIAGNOSTICS v_prev_deactivated = ROW_COUNT;

        UPDATE rag.document_registry
        SET status = 'superseded'
        WHERE id = v_prev.id
          AND status IN ('approved', 'published');

        v_superseded_count := v_superseded_count + 1;

        INSERT INTO rag.document_lifecycle_audit (
            document_id,
            document_version,
            release_id,
            action,
            actor_id,
            details
        )
        VALUES (
            v_prev.id,
            v_prev.document_version,
            v_prev.release_id,
            'superseded',
            p_actor_id,
            jsonb_build_object(
                'source', v_prev.source,
                'superseded_by_document_id', p_doc.id,
                'superseded_by_version', p_doc.document_version,
                'chunks_deactivated', v_prev_deactivated
            )
        );
    END LOOP;

    UPDATE rag.document_registry
    SET status = 'published',
        published_by = p_actor_id,
        published_at = now()
    WHERE id = p_doc.id
      AND status = 'validated';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Document status changed unexpectedly during publication';
    END IF;

    INSERT INTO rag.document_chunks (
        content,
        embedding,
        source,
        page_number,
        chunk_index,
        access_scope,
        allowed_roles,
        classification_status,
        content_hash,
        embedding_model,
        metadata,
        document_id,
        document_version,
        is_active
    )
    SELECT
        s.content,
        s.embedding,
        p_doc.source,
        s.page_number,
        s.chunk_index,
        p_doc.access_scope,
        p_doc.allowed_roles,
        'approved',
        s.content_hash,
        s.embedding_model,
        s.metadata || jsonb_build_object(
            'document_type', p_doc.document_type,
            'classification_metadata', p_doc.classification_metadata
        ),
        p_doc.id,
        p_doc.document_version,
        true
    FROM rag.document_staging s
    WHERE s.document_id = p_doc.id
      AND s.document_version = p_doc.document_version
    ORDER BY s.page_number, s.chunk_index;

    GET DIAGNOSTICS v_promoted_count = ROW_COUNT;

    IF v_promoted_count <> v_staging_count THEN
        RAISE EXCEPTION 'Chunk promotion count mismatch';
    END IF;

    INSERT INTO rag.document_lifecycle_audit (
        document_id,
        document_version,
        release_id,
        action,
        actor_id,
        details
    )
    VALUES (
        p_doc.id,
        p_doc.document_version,
        p_doc.release_id,
        'published',
        p_actor_id,
        jsonb_build_object(
            'source', p_doc.source,
            'access_scope', p_doc.access_scope,
            'allowed_roles', to_jsonb(p_doc.allowed_roles),
            'chunks_activated', v_promoted_count,
            'previous_versions_superseded', v_superseded_count,
            'remarks', NULLIF(btrim(p_remarks), '')
        )
    );

    RETURN jsonb_build_object(
        'document_id', p_doc.id,
        'document_version', p_doc.document_version,
        'source', p_doc.source,
        'status', 'published',
        'chunks_activated', v_promoted_count,
        'previous_versions_superseded', v_superseded_count
    );
END;
$function$;

ALTER FUNCTION rag._promote_validated_document_internal(rag.document_registry, uuid, text)
    OWNER TO rag_approval_owner;


CREATE OR REPLACE FUNCTION rag.validate_document(
    p_document_id uuid,
    p_actor_id uuid,
    p_validation_report jsonb DEFAULT '{}'::jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_doc rag.document_registry%ROWTYPE;
    v_validated_chunks bigint;
    v_rel_type text;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_document_id IS NULL OR p_actor_id IS NULL THEN
        RAISE EXCEPTION 'Invalid validation request'
            USING ERRCODE = '22023';
    END IF;

    SELECT *
    INTO v_doc
    FROM rag.document_registry
    WHERE id = p_document_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Document not found'
            USING ERRCODE = 'P0002';
    END IF;

    IF v_doc.release_id IS NOT NULL THEN
        SELECT release_type
        INTO v_rel_type
        FROM rag.document_releases
        WHERE id = v_doc.release_id;

        IF v_rel_type = 'five_group_release' THEN
            RAISE EXCEPTION 'Documents belonging to a five-group release must be validated atomically via validate_release()'
                USING ERRCODE = '22023';
        END IF;
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(v_doc.source, 0));

    SELECT *
    INTO v_doc
    FROM rag.document_registry
    WHERE id = p_document_id
    FOR UPDATE;

    v_validated_chunks := rag._validate_staged_document_internal(
        v_doc,
        p_actor_id,
        p_validation_report
    );

    RETURN jsonb_build_object(
        'document_id', v_doc.id,
        'document_version', v_doc.document_version,
        'source', v_doc.source,
        'status', 'validated',
        'chunks_validated', v_validated_chunks
    );
END;
$function$;

ALTER FUNCTION rag.validate_document(uuid, uuid, jsonb)
    OWNER TO rag_approval_owner;


CREATE OR REPLACE FUNCTION rag.publish_document(
    p_document_id uuid,
    p_actor_id uuid,
    p_remarks text DEFAULT NULL::text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_doc rag.document_registry%ROWTYPE;
    v_rel_type text;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_document_id IS NULL OR p_actor_id IS NULL THEN
        RAISE EXCEPTION 'Invalid publish request';
    END IF;

    IF p_remarks IS NOT NULL AND length(p_remarks) > 2000 THEN
        RAISE EXCEPTION 'Remarks exceed maximum length';
    END IF;

    SELECT *
    INTO v_doc
    FROM rag.document_registry
    WHERE id = p_document_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Document not found';
    END IF;

    IF v_doc.release_id IS NOT NULL THEN
        SELECT release_type
        INTO v_rel_type
        FROM rag.document_releases
        WHERE id = v_doc.release_id;

        IF v_rel_type = 'five_group_release' THEN
            RAISE EXCEPTION 'Documents belonging to a five-group release must be published atomically via publish_release()';
        END IF;
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(v_doc.source, 0));

    SELECT *
    INTO v_doc
    FROM rag.document_registry
    WHERE id = p_document_id
    FOR UPDATE;

    RETURN rag._promote_validated_document_internal(v_doc, p_actor_id, p_remarks);
END;
$function$;

ALTER FUNCTION rag.publish_document(uuid, uuid, text)
    OWNER TO rag_approval_owner;


CREATE OR REPLACE FUNCTION rag.validate_release(
    p_release_id uuid,
    p_actor_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_release rag.document_releases%ROWTYPE;
    v_doc rag.document_registry%ROWTYPE;
    v_group_count integer := 0;
    v_seen_groups text[] := ARRAY[]::text[];
    v_seen_sources text[] := ARRAY[]::text[];
    v_item_source text;
    v_expected_groups text[] := ARRAY[
        'shared',
        'soc_analyst',
        'security_engineer',
        'it_operations',
        'super_admin'
    ]::text[];
    v_item_rec RECORD;
    v_chunks bigint;
    v_validated_items jsonb := '[]'::jsonb;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_release_id IS NULL OR p_actor_id IS NULL THEN
        RAISE EXCEPTION 'Invalid release validation request';
    END IF;

    SELECT *
    INTO v_release
    FROM rag.document_releases
    WHERE id = p_release_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Release not found';
    END IF;

    IF v_release.status <> 'draft' THEN
        RAISE EXCEPTION 'Only draft releases can be validated (current status: %)', v_release.status;
    END IF;

    FOR v_item_rec IN
        SELECT i.group_key, r.*
        FROM rag.document_release_items i
        JOIN rag.document_registry r ON r.id = i.document_id
        WHERE i.release_id = v_release.id
        ORDER BY r.source, r.id
    LOOP
        PERFORM pg_advisory_xact_lock(hashtextextended(v_item_rec.source, 0));
    END LOOP;

    FOR v_item_rec IN
        SELECT i.group_key, i.document_id
        FROM rag.document_release_items i
        JOIN rag.document_registry r ON r.id = i.document_id
        WHERE i.release_id = v_release.id
        ORDER BY r.id
    LOOP
        SELECT *
        INTO v_doc
        FROM rag.document_registry
        WHERE id = v_item_rec.document_id
        FOR UPDATE;

        IF v_item_rec.group_key = 'shared' THEN
            IF v_doc.access_scope <> 'shared' OR cardinality(v_doc.allowed_roles) <> 4 THEN
                RAISE EXCEPTION 'Shared release group classification mismatch';
            END IF;
        ELSE
            IF v_doc.access_scope <> 'role' OR v_doc.allowed_roles <> ARRAY[v_item_rec.group_key]::text[] THEN
                RAISE EXCEPTION 'Role release group classification mismatch for %', v_item_rec.group_key;
            END IF;
        END IF;

        v_chunks := rag._validate_staged_document_internal(
            v_doc,
            p_actor_id,
            jsonb_build_object('release_id', v_release.id, 'group_key', v_item_rec.group_key)
        );

        v_group_count := v_group_count + 1;
        v_seen_groups := array_append(v_seen_groups, v_item_rec.group_key);
        v_validated_items := v_validated_items || jsonb_build_array(
            jsonb_build_object(
                'group_key', v_item_rec.group_key,
                'document_id', v_doc.id,
                'document_version', v_doc.document_version,
                'chunks_validated', v_chunks
            )
        );
    END LOOP;

    IF v_release.release_type = 'five_group_release' THEN
        IF v_group_count <> 5
           OR NOT (v_seen_groups @> v_expected_groups AND v_expected_groups @> v_seen_groups) THEN
            RAISE EXCEPTION 'Five-group release completeness verification failed';
        END IF;
    ELSIF v_group_count <> 1 THEN
        RAISE EXCEPTION 'Single-group release must reference exactly one document';
    END IF;

    UPDATE rag.document_releases
    SET status = 'validated',
        validated_by = p_actor_id,
        validated_at = now()
    WHERE id = v_release.id
      AND status = 'draft';

    INSERT INTO rag.document_lifecycle_audit (
        release_id,
        action,
        actor_id,
        details
    )
    VALUES (
        v_release.id,
        'release_validated',
        p_actor_id,
        jsonb_build_object(
            'release_name', v_release.release_name,
            'release_type', v_release.release_type,
            'group_count', v_group_count
        )
    );

    RETURN jsonb_build_object(
        'release_id', v_release.id,
        'release_name', v_release.release_name,
        'release_type', v_release.release_type,
        'status', 'validated',
        'group_count', v_group_count,
        'items', v_validated_items
    );
END;
$function$;

ALTER FUNCTION rag.validate_release(uuid, uuid)
    OWNER TO rag_approval_owner;


CREATE OR REPLACE FUNCTION rag.publish_release(
    p_release_id uuid,
    p_actor_id uuid,
    p_remarks text DEFAULT NULL::text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_release rag.document_releases%ROWTYPE;
    v_doc rag.document_registry%ROWTYPE;
    v_group_count integer := 0;
    v_seen_groups text[] := ARRAY[]::text[];
    v_seen_sources text[] := ARRAY[]::text[];
    v_item_source text;
    v_expected_groups text[] := ARRAY[
        'shared',
        'soc_analyst',
        'security_engineer',
        'it_operations',
        'super_admin'
    ]::text[];
    v_item_rec RECORD;
    v_prior_doc rag.document_registry%ROWTYPE;
    v_prior_deactivated bigint;
    v_prior_next_status text;
    v_pub_result jsonb;
    v_published_items jsonb := '[]'::jsonb;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_release_id IS NULL OR p_actor_id IS NULL THEN
        RAISE EXCEPTION 'Invalid release publication request'
            USING ERRCODE = '22023';
    END IF;

    IF p_remarks IS NOT NULL AND length(p_remarks) > 2000 THEN
        RAISE EXCEPTION 'Remarks exceed maximum length'
            USING ERRCODE = '22023';
    END IF;

    SELECT *
    INTO v_release
    FROM rag.document_releases
    WHERE id = p_release_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Release not found'
            USING ERRCODE = 'P0002';
    END IF;

    IF v_release.status <> 'validated' THEN
        RAISE EXCEPTION 'Only validated releases can be published (current status: %)', v_release.status
            USING ERRCODE = '22023';
    END IF;

    -- Lock all affected source names (current release and prior published 5-group releases)
    -- deterministically before mutating any group.
    FOR v_item_rec IN
        SELECT DISTINCT r.source
        FROM rag.document_registry r
        LEFT JOIN rag.document_release_items i ON i.document_id = r.id
        WHERE i.release_id = v_release.id
           OR (
               v_release.release_type = 'five_group_release'
               AND r.release_id IN (
                   SELECT pr.id
                   FROM rag.document_releases pr
                   WHERE pr.release_type = 'five_group_release'
                     AND pr.status = 'published'
                     AND pr.id <> v_release.id
               )
               AND r.status IN ('approved', 'published')
           )
        ORDER BY r.source
    LOOP
        PERFORM pg_advisory_xact_lock(hashtextextended(v_item_rec.source, 0));
    END LOOP;

    -- Verify release completeness and group classifications before promoting any chunks.
    FOR v_item_rec IN
        SELECT i.group_key, i.document_id
        FROM rag.document_release_items i
        JOIN rag.document_registry r ON r.id = i.document_id
        WHERE i.release_id = v_release.id
        ORDER BY r.id
    LOOP
        SELECT *
        INTO v_doc
        FROM rag.document_registry
        WHERE id = v_item_rec.document_id
        FOR UPDATE;

        IF v_doc.status <> 'validated' THEN
            RAISE EXCEPTION 'All release documents must be validated before publishing (% is %)', v_doc.source, v_doc.status;
        END IF;

        IF v_item_rec.group_key = 'shared' THEN
            IF v_doc.access_scope <> 'shared' OR cardinality(v_doc.allowed_roles) <> 4 THEN
                RAISE EXCEPTION 'Shared release group classification mismatch';
            END IF;
        ELSE
            IF v_doc.access_scope <> 'role' OR v_doc.allowed_roles <> ARRAY[v_item_rec.group_key]::text[] THEN
                RAISE EXCEPTION 'Role release group classification mismatch for %', v_item_rec.group_key;
            END IF;
        END IF;

        v_group_count := v_group_count + 1;
        v_seen_groups := array_append(v_seen_groups, v_item_rec.group_key);
    END LOOP;

    IF v_release.release_type = 'five_group_release' THEN
        IF v_group_count <> 5
           OR NOT (v_seen_groups @> v_expected_groups AND v_expected_groups @> v_seen_groups) THEN
            RAISE EXCEPTION 'Five-group release completeness check failed';
        END IF;
    ELSIF v_group_count <> 1 THEN
        RAISE EXCEPTION 'Single-group release must reference exactly one document';
    END IF;

    -- Promote all release groups atomically; any failure rolls back the entire transaction.
    FOR v_item_rec IN
        SELECT i.group_key, i.document_id
        FROM rag.document_release_items i
        JOIN rag.document_registry r ON r.id = i.document_id
        WHERE i.release_id = v_release.id
        ORDER BY i.group_key
    LOOP
        SELECT *
        INTO v_doc
        FROM rag.document_registry
        WHERE id = v_item_rec.document_id;

        v_pub_result := rag._promote_validated_document_internal(
            v_doc,
            p_actor_id,
            p_remarks
        );
        v_published_items := v_published_items || jsonb_build_array(
            v_pub_result || jsonb_build_object('group_key', v_item_rec.group_key)
        );
    END LOOP;

    IF v_release.release_type = 'five_group_release' THEN
        FOR v_prior_doc IN
            SELECT r.*
            FROM rag.document_registry r
            JOIN rag.document_releases pr ON pr.id = r.release_id
            WHERE pr.release_type = 'five_group_release'
              AND pr.status = 'published'
              AND pr.id <> v_release.id
              AND r.status IN ('approved', 'published')
            ORDER BY r.source, r.id
            FOR UPDATE OF r
        LOOP
            v_prior_next_status := CASE
                WHEN v_prior_doc.status = 'published' THEN 'superseded'
                ELSE 'deactivated'
            END;

            UPDATE rag.document_chunks
            SET is_active = false
            WHERE document_id = v_prior_doc.id
              AND document_version = v_prior_doc.document_version
              AND is_active IS TRUE;

            GET DIAGNOSTICS v_prior_deactivated = ROW_COUNT;

            UPDATE rag.document_registry
            SET status = v_prior_next_status
            WHERE id = v_prior_doc.id
              AND status IN ('approved', 'published');

            INSERT INTO rag.document_lifecycle_audit (
                document_id,
                document_version,
                release_id,
                action,
                actor_id,
                details
            )
            VALUES (
                v_prior_doc.id,
                v_prior_doc.document_version,
                v_prior_doc.release_id,
                v_prior_next_status,
                p_actor_id,
                jsonb_build_object(
                    'reason', 'Superseded by atomic five-group release cutover',
                    'replacing_release_id', v_release.id,
                    'chunks_deactivated', v_prior_deactivated
                )
            );
        END LOOP;

        UPDATE rag.document_releases
        SET status = 'superseded'
        WHERE release_type = 'five_group_release'
          AND status = 'published'
          AND id <> v_release.id;
    END IF;

    UPDATE rag.document_releases
    SET status = 'published',
        published_by = p_actor_id,
        published_at = now(),
        remarks = NULLIF(btrim(p_remarks), '')
    WHERE id = v_release.id
      AND status = 'validated';

    INSERT INTO rag.document_lifecycle_audit (
        release_id,
        action,
        actor_id,
        details
    )
    VALUES (
        v_release.id,
        'release_published',
        p_actor_id,
        jsonb_build_object(
            'release_name', v_release.release_name,
            'release_type', v_release.release_type,
            'group_count', v_group_count,
            'remarks', NULLIF(btrim(p_remarks), '')
        )
    );

    RETURN jsonb_build_object(
        'release_id', v_release.id,
        'release_name', v_release.release_name,
        'release_type', v_release.release_type,
        'status', 'published',
        'group_count', v_group_count,
        'items', v_published_items
    );
END;
$function$;

ALTER FUNCTION rag.publish_release(uuid, uuid, text)
    OWNER TO rag_approval_owner;


-- 8. Update deactivate_document() and restore_document() for Published / Archived / Superseded
-- states while preserving historical chunks and existing 'approved'/'retired'/'deactivated' behavior.

CREATE OR REPLACE FUNCTION rag.deactivate_document(
    p_document_id uuid,
    p_actor_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_doc rag.document_registry%ROWTYPE;
    v_chunk_count bigint;
    v_total_chunks bigint;
    v_active_chunks bigint;
    v_next_status text;
    v_audit_action text;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_document_id IS NULL OR p_actor_id IS NULL THEN
        RAISE EXCEPTION 'Invalid lifecycle request';
    END IF;

    SELECT *
    INTO v_doc
    FROM rag.document_registry
    WHERE id = p_document_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Document not found';
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtextextended(v_doc.source, 0)
    );

    SELECT *
    INTO v_doc
    FROM rag.document_registry
    WHERE id = p_document_id
    FOR UPDATE;

    IF v_doc.status NOT IN ('approved', 'published') THEN
        RAISE EXCEPTION
            'Only an approved or published version can be deactivated';
    END IF;

    v_next_status := CASE
        WHEN v_doc.status = 'published' THEN 'archived'
        ELSE 'deactivated'
    END;
    v_audit_action := v_next_status;

    SELECT
        COUNT(*),
        COUNT(*) FILTER (WHERE is_active IS TRUE)
    INTO
        v_total_chunks,
        v_active_chunks
    FROM rag.document_chunks
    WHERE document_id = v_doc.id
      AND document_version = v_doc.document_version;

    IF v_total_chunks = 0
       OR v_active_chunks <> v_total_chunks THEN
        RAISE EXCEPTION
            'Document chunk state is inconsistent; deactivation aborted';
    END IF;

    UPDATE rag.document_chunks
    SET is_active = false
    WHERE document_id = v_doc.id
      AND document_version = v_doc.document_version
      AND is_active IS TRUE;

    GET DIAGNOSTICS v_chunk_count = ROW_COUNT;

    IF v_chunk_count <> v_total_chunks THEN
        RAISE EXCEPTION
            'Chunk deactivation count mismatch';
    END IF;

    UPDATE rag.document_registry
    SET status = v_next_status
    WHERE id = v_doc.id
      AND status IN ('approved', 'published');

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Document status changed unexpectedly';
    END IF;

    INSERT INTO rag.document_lifecycle_audit (
        document_id,
        document_version,
        release_id,
        action,
        actor_id,
        details
    )
    VALUES (
        v_doc.id,
        v_doc.document_version,
        v_doc.release_id,
        v_audit_action,
        p_actor_id,
        jsonb_build_object(
            'source', v_doc.source,
            'previous_status', v_doc.status,
            'chunks_deactivated', v_chunk_count
        )
    );

    RETURN jsonb_build_object(
        'document_id', v_doc.id,
        'document_version', v_doc.document_version,
        'status', v_next_status,
        'chunks_deactivated', v_chunk_count
    );
END;
$function$;

ALTER FUNCTION rag.deactivate_document(uuid, uuid)
    OWNER TO rag_approval_owner;


CREATE OR REPLACE FUNCTION rag.restore_document(
    p_document_id uuid,
    p_actor_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_target rag.document_registry%ROWTYPE;
    v_current rag.document_registry%ROWTYPE;

    v_current_id uuid;
    v_current_version integer;

    v_target_chunks bigint;
    v_activated_chunks bigint;

    v_approved_count bigint;
    v_current_total_chunks bigint;
    v_current_active_chunks bigint;
    v_deactivated_chunks bigint;
    v_restored_status text;
    v_prior_next_status text;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_document_id IS NULL OR p_actor_id IS NULL THEN
        RAISE EXCEPTION 'Invalid lifecycle request';
    END IF;

    SELECT *
    INTO v_target
    FROM rag.document_registry
    WHERE id = p_document_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Document not found';
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtextextended(v_target.source, 0)
    );

    SELECT *
    INTO v_target
    FROM rag.document_registry
    WHERE id = p_document_id
    FOR UPDATE;

    IF v_target.status NOT IN ('retired', 'deactivated', 'archived', 'superseded') THEN
        RAISE EXCEPTION
            'Only retired, deactivated, archived, or superseded versions can be restored';
    END IF;

    v_restored_status := CASE
        WHEN v_target.published_at IS NOT NULL
             OR v_target.status = 'archived' THEN 'published'
        ELSE 'approved'
    END;

    SELECT COUNT(*)
    INTO v_target_chunks
    FROM rag.document_chunks
    WHERE document_id = v_target.id
      AND document_version = v_target.document_version;

    IF v_target_chunks = 0 THEN
        RAISE EXCEPTION
            'No retained chunks are available for restoration';
    END IF;

    SELECT COUNT(*)
    INTO v_approved_count
    FROM rag.document_registry
    WHERE source = v_target.source
      AND status IN ('approved', 'published')
      AND id <> v_target.id;

    IF v_approved_count > 1 THEN
        RAISE EXCEPTION
            'Multiple active versions exist; restoration aborted';
    END IF;

    SELECT *
    INTO v_current
    FROM rag.document_registry
    WHERE source = v_target.source
      AND status IN ('approved', 'published')
      AND id <> v_target.id
    FOR UPDATE;

    IF FOUND THEN
        v_current_id := v_current.id;
        v_current_version := v_current.document_version;
        v_prior_next_status := CASE
            WHEN v_current.status = 'published' THEN 'superseded'
            ELSE 'deactivated'
        END;

        SELECT
            COUNT(*),
            COUNT(*) FILTER (WHERE is_active IS TRUE)
        INTO
            v_current_total_chunks,
            v_current_active_chunks
        FROM rag.document_chunks
        WHERE document_id = v_current.id
          AND document_version = v_current.document_version;

        IF v_current_total_chunks = 0
           OR v_current_active_chunks <> v_current_total_chunks THEN
            RAISE EXCEPTION
                'Currently active document has inconsistent chunk state';
        END IF;

        UPDATE rag.document_chunks
        SET is_active = false
        WHERE document_id = v_current.id
          AND document_version = v_current.document_version
          AND is_active IS TRUE;

        GET DIAGNOSTICS v_deactivated_chunks = ROW_COUNT;

        IF v_deactivated_chunks <> v_current_total_chunks THEN
            RAISE EXCEPTION
                'Current document deactivation count mismatch';
        END IF;

        UPDATE rag.document_registry
        SET status = v_prior_next_status
        WHERE id = v_current.id
          AND status IN ('approved', 'published');

        IF NOT FOUND THEN
            RAISE EXCEPTION
                'Current document status changed unexpectedly';
        END IF;

        INSERT INTO rag.document_lifecycle_audit (
            document_id,
            document_version,
            release_id,
            action,
            actor_id,
            details
        )
        VALUES (
            v_current.id,
            v_current.document_version,
            v_current.release_id,
            v_prior_next_status,
            p_actor_id,
            jsonb_build_object(
                'reason', 'Replaced by restored version',
                'restored_document_id', v_target.id,
                'restored_version', v_target.document_version,
                'chunks_deactivated', v_deactivated_chunks
            )
        );
    END IF;

    UPDATE rag.document_registry
    SET status = v_restored_status,
        published_by = CASE
            WHEN v_restored_status = 'published' THEN COALESCE(published_by, p_actor_id)
            ELSE published_by
        END,
        published_at = CASE
            WHEN v_restored_status = 'published' THEN COALESCE(published_at, now())
            ELSE published_at
        END
    WHERE id = v_target.id
      AND status IN ('retired', 'deactivated', 'archived', 'superseded');

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Target document status changed unexpectedly';
    END IF;

    UPDATE rag.document_chunks
    SET is_active = true
    WHERE document_id = v_target.id
      AND document_version = v_target.document_version
      AND is_active IS FALSE;

    GET DIAGNOSTICS v_activated_chunks = ROW_COUNT;

    IF v_activated_chunks <> v_target_chunks THEN
        RAISE EXCEPTION
            'Restoration chunk count mismatch';
    END IF;

    INSERT INTO rag.document_lifecycle_audit (
        document_id,
        document_version,
        release_id,
        action,
        actor_id,
        details
    )
    VALUES (
        v_target.id,
        v_target.document_version,
        v_target.release_id,
        'restored',
        p_actor_id,
        jsonb_build_object(
            'source', v_target.source,
            'previous_active_document_id', v_current_id,
            'previous_active_version', v_current_version,
            'restored_status', v_restored_status,
            'chunks_activated', v_activated_chunks
        )
    );

    RETURN jsonb_build_object(
        'document_id', v_target.id,
        'document_version', v_target.document_version,
        'status', v_restored_status,
        'chunks_activated', v_activated_chunks,
        'previous_active_document_id', v_current_id
    );
END;
$function$;

ALTER FUNCTION rag.restore_document(uuid, uuid)
    OWNER TO rag_approval_owner;


-- 9. Administrative release inspection RPCs and updated document listing.

CREATE OR REPLACE FUNCTION rag.admin_list_documents()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_result jsonb;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    SELECT COALESCE(
        jsonb_agg(
            jsonb_build_object(
                'document_id', r.id,
                'source', r.source,
                'document_version', r.document_version,
                'document_type', r.document_type,
                'access_scope', r.access_scope,
                'allowed_roles', r.allowed_roles,
                'status', r.status,
                'uploaded_by', r.uploaded_by,
                'uploaded_at', r.uploaded_at,
                'content_hash', r.content_hash,
                'file_sha256', r.file_sha256,
                'release_id', r.release_id,
                'validated_by', r.validated_by,
                'validated_at', r.validated_at,
                'published_by', r.published_by,
                'published_at', r.published_at
            )
            ORDER BY r.source, r.document_version DESC
        ),
        '[]'::jsonb
    )
    INTO v_result
    FROM rag.document_registry r;

    RETURN v_result;
END;
$function$;

ALTER FUNCTION rag.admin_list_documents()
    OWNER TO rag_approval_owner;


CREATE OR REPLACE FUNCTION rag.admin_list_releases()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_result jsonb;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    SELECT COALESCE(
        jsonb_agg(
            jsonb_build_object(
                'release_id', rel.id,
                'release_name', rel.release_name,
                'release_type', rel.release_type,
                'status', rel.status,
                'created_by', rel.created_by,
                'validated_by', rel.validated_by,
                'validated_at', rel.validated_at,
                'published_by', rel.published_by,
                'published_at', rel.published_at,
                'created_at', rel.created_at,
                'group_count', (
                    SELECT count(*)
                    FROM rag.document_release_items i
                    WHERE i.release_id = rel.id
                )
            )
            ORDER BY rel.created_at DESC
        ),
        '[]'::jsonb
    )
    INTO v_result
    FROM rag.document_releases rel;

    RETURN v_result;
END;
$function$;

ALTER FUNCTION rag.admin_list_releases()
    OWNER TO rag_approval_owner;


CREATE OR REPLACE FUNCTION rag.admin_get_release(p_release_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_release rag.document_releases%ROWTYPE;
    v_items jsonb;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_release_id IS NULL THEN
        RAISE EXCEPTION 'Release ID is required';
    END IF;

    SELECT *
    INTO v_release
    FROM rag.document_releases
    WHERE id = p_release_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Release not found';
    END IF;

    SELECT COALESCE(
        jsonb_agg(
            jsonb_build_object(
                'group_key', i.group_key,
                'document_id', r.id,
                'source', r.source,
                'document_version', r.document_version,
                'access_scope', r.access_scope,
                'allowed_roles', r.allowed_roles,
                'status', r.status,
                'content_hash', r.content_hash,
                'file_sha256', r.file_sha256
            )
            ORDER BY i.group_key
        ),
        '[]'::jsonb
    )
    INTO v_items
    FROM rag.document_release_items i
    JOIN rag.document_registry r ON r.id = i.document_id
    WHERE i.release_id = v_release.id;

    RETURN jsonb_build_object(
        'release_id', v_release.id,
        'release_name', v_release.release_name,
        'release_type', v_release.release_type,
        'status', v_release.status,
        'created_by', v_release.created_by,
        'validated_by', v_release.validated_by,
        'validated_at', v_release.validated_at,
        'published_by', v_release.published_by,
        'published_at', v_release.published_at,
        'remarks', v_release.remarks,
        'created_at', v_release.created_at,
        'items', v_items
    );
END;
$function$;

ALTER FUNCTION rag.admin_get_release(uuid)
    OWNER TO rag_approval_owner;


-- 10. Lock down function execute privileges strictly.

REVOKE ALL ON FUNCTION rag.reader_can_access_chunk(uuid, integer, text, text, text[], text, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.check_duplicate_document(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.stage_document_draft(text, text, text, text[], text, text, uuid, jsonb, jsonb, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.create_release_with_groups(text, text, uuid, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag._validate_staged_document_internal(rag.document_registry, uuid, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag._promote_validated_document_internal(rag.document_registry, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.validate_document(uuid, uuid, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.publish_document(uuid, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.validate_release(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.publish_release(uuid, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.admin_list_releases() FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.admin_get_release(uuid) FROM PUBLIC;

DO $$
DECLARE
    v_role text;
BEGIN
    FOREACH v_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('REVOKE ALL ON FUNCTION rag.reader_can_access_chunk(uuid, integer, text, text, text[], text, boolean) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.check_duplicate_document(text, text, text) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.stage_document_draft(text, text, text, text[], text, text, uuid, jsonb, jsonb, uuid) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.create_release_with_groups(text, text, uuid, jsonb) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag._validate_staged_document_internal(rag.document_registry, uuid, jsonb) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag._promote_validated_document_internal(rag.document_registry, uuid, text) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.validate_document(uuid, uuid, jsonb) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.publish_document(uuid, uuid, text) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.validate_release(uuid, uuid) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.publish_release(uuid, uuid, text) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.admin_list_releases() FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.admin_get_release(uuid) FROM %I', v_role);
        END IF;
    END LOOP;
END $$;

GRANT EXECUTE ON FUNCTION rag.reader_can_access_chunk(uuid, integer, text, text, text[], text, boolean)
    TO rag_soc_reader, rag_security_reader, rag_it_reader, rag_admin_reader;
GRANT EXECUTE ON FUNCTION rag.check_duplicate_document(text, text, text)
    TO rag_ingest, rag_approval_executor;
GRANT EXECUTE ON FUNCTION rag.stage_document_draft(text, text, text, text[], text, text, uuid, jsonb, jsonb, uuid)
    TO rag_ingest;
GRANT EXECUTE ON FUNCTION rag.create_release_with_groups(text, text, uuid, jsonb)
    TO rag_ingest;

GRANT EXECUTE ON FUNCTION rag.validate_document(uuid, uuid, jsonb)
    TO rag_approval_executor;
GRANT EXECUTE ON FUNCTION rag.publish_document(uuid, uuid, text)
    TO rag_approval_executor;
GRANT EXECUTE ON FUNCTION rag.validate_release(uuid, uuid)
    TO rag_approval_executor;
GRANT EXECUTE ON FUNCTION rag.publish_release(uuid, uuid, text)
    TO rag_approval_executor;
GRANT EXECUTE ON FUNCTION rag.admin_list_releases()
    TO rag_approval_executor;
GRANT EXECUTE ON FUNCTION rag.admin_get_release(uuid)
    TO rag_approval_executor;

COMMIT;
