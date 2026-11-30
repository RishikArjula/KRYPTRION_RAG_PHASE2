
BEGIN;

-- ============================================================
-- KRYPTRION PHASE II — DOCUMENT LIFECYCLE MIGRATION
-- Review-only migration. DO NOT execute against Supabase yet.
-- ============================================================

-- 1. Extend the existing lifecycle status model.

ALTER TABLE rag.document_registry
    DROP CONSTRAINT document_registry_status_check;

ALTER TABLE rag.document_registry
    ADD CONSTRAINT document_registry_status_check
    CHECK (
        status = ANY (
            ARRAY[
                'pending',
                'approved',
                'rejected',
                'retired',
                'deactivated'
            ]::text[]
        )
    );


-- 2. Create lifecycle audit storage.

CREATE TABLE rag.document_lifecycle_audit (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),

    document_id uuid NOT NULL
        REFERENCES rag.document_registry(id)
        ON DELETE RESTRICT,

    document_version integer NOT NULL,

    action text NOT NULL
        CHECK (
            action IN (
                'submitted',
                'approved',
                'rejected',
                'deactivated',
                'restored'
            )
        ),

    actor_id uuid NOT NULL,

    details jsonb NOT NULL DEFAULT '{}'::jsonb,

    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX document_lifecycle_audit_document_idx
    ON rag.document_lifecycle_audit
       (document_id, created_at DESC);

CREATE INDEX document_lifecycle_audit_created_idx
    ON rag.document_lifecycle_audit
       (created_at DESC);

ALTER TABLE rag.document_lifecycle_audit
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE rag.document_lifecycle_audit
    FORCE ROW LEVEL SECURITY;

ALTER TABLE rag.document_lifecycle_audit
    OWNER TO rag_approval_owner;

REVOKE ALL ON rag.document_lifecycle_audit
    FROM PUBLIC;

REVOKE ALL ON rag.document_lifecycle_audit
    FROM anon, authenticated, service_role;

GRANT SELECT, INSERT
    ON rag.document_lifecycle_audit
    TO rag_approval_owner;

CREATE POLICY lifecycle_audit_owner_select
    ON rag.document_lifecycle_audit
    FOR SELECT
    TO rag_approval_owner
    USING (true);

CREATE POLICY lifecycle_audit_owner_insert
    ON rag.document_lifecycle_audit
    FOR INSERT
    TO rag_approval_owner
    WITH CHECK (true);


-- 3. Preserve existing dual-control self-approval protections on document_approvals.
-- Never drop approval_no_self_approval or weaken rag_approval_audit_insert.

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conrelid = 'rag.document_approvals'::regclass
          AND conname = 'approval_no_self_approval'
    ) THEN
        RAISE EXCEPTION
            'Expected dual-control constraint approval_no_self_approval is missing. Migration aborted.';
    END IF;
END;
$migration$;


-- 4. Allow lifecycle status transitions.

DROP POLICY rag_approval_registry_update
    ON rag.document_registry;

CREATE POLICY rag_approval_registry_update
    ON rag.document_registry
    FOR UPDATE
    TO rag_approval_owner
    USING (
        status IN (
            'pending',
            'approved',
            'retired',
            'deactivated'
        )
    )
    WITH CHECK (
        status IN (
            'approved',
            'rejected',
            'retired',
            'deactivated'
        )
    );


-- 4A. Narrow table privileges for the lifecycle function owner.
-- These grants are NOT given to API login roles or reader roles.

GRANT SELECT, UPDATE
    ON TABLE rag.document_registry
    TO rag_approval_owner;

GRANT SELECT
    ON TABLE rag.document_staging
    TO rag_approval_owner;

GRANT SELECT, INSERT, UPDATE
    ON TABLE rag.document_chunks
    TO rag_approval_owner;

GRANT INSERT
    ON TABLE rag.document_approvals
    TO rag_approval_owner;


-- 4B. Enforce at most one approved version per source.
-- Abort if existing records already violate this invariant.

DO $migration$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM rag.document_registry
        WHERE status = 'approved'
        GROUP BY source
        HAVING COUNT(*) > 1
    ) THEN
        RAISE EXCEPTION
            'Multiple approved versions exist for at least one source. Resolve the data inconsistency before applying this migration.';
    END IF;
END;
$migration$;

CREATE UNIQUE INDEX document_registry_one_approved_version_per_source
    ON rag.document_registry (source)
    WHERE status = 'approved';


-- 5. Preserve original dual-control self-approval protection in rag.approve_document().
-- Do NOT alter or weaken rag.approve_document(); single-Super-Admin publishing
-- is implemented through separate rag.publish_document() and rag.publish_release() RPCs.


-- 6. Automatically audit document submissions.

CREATE OR REPLACE FUNCTION rag.audit_document_submission()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'pg_temp'
AS $function$
BEGIN
    INSERT INTO rag.document_lifecycle_audit (
        document_id,
        document_version,
        action,
        actor_id,
        details
    )
    VALUES (
        NEW.id,
        NEW.document_version,
        'submitted',
        NEW.uploaded_by,
        jsonb_build_object(
            'source', NEW.source,
            'status', NEW.status,
            'content_hash', NEW.content_hash
        )
    );

    RETURN NEW;
END;
$function$;

ALTER FUNCTION rag.audit_document_submission()
    OWNER TO rag_approval_owner;

REVOKE ALL ON FUNCTION rag.audit_document_submission()
    FROM PUBLIC, anon, authenticated, service_role;

DROP TRIGGER IF EXISTS document_registry_submission_audit
    ON rag.document_registry;

CREATE TRIGGER document_registry_submission_audit
AFTER INSERT ON rag.document_registry
FOR EACH ROW
EXECUTE FUNCTION rag.audit_document_submission();


-- 7. Automatically audit approval and rejection decisions.

CREATE OR REPLACE FUNCTION rag.audit_document_decision()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'pg_temp'
AS $function$
DECLARE
    v_version integer;
    v_source text;
BEGIN
    SELECT document_version, source
    INTO v_version, v_source
    FROM rag.document_registry
    WHERE id = NEW.document_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Audit document was not found';
    END IF;

    INSERT INTO rag.document_lifecycle_audit (
        document_id,
        document_version,
        action,
        actor_id,
        details
    )
    VALUES (
        NEW.document_id,
        v_version,
        NEW.decision,
        NEW.approver_id,
        jsonb_build_object(
            'source', v_source,
            'uploader_id', NEW.uploader_id,
            'remarks', NEW.remarks,
            'classification_snapshot',
                NEW.classification_snapshot
        )
    );

    RETURN NEW;
END;
$function$;

ALTER FUNCTION rag.audit_document_decision()
    OWNER TO rag_approval_owner;

REVOKE ALL ON FUNCTION rag.audit_document_decision()
    FROM PUBLIC, anon, authenticated, service_role;

DROP TRIGGER IF EXISTS document_approval_decision_audit
    ON rag.document_approvals;

CREATE TRIGGER document_approval_decision_audit
AFTER INSERT ON rag.document_approvals
FOR EACH ROW
EXECUTE FUNCTION rag.audit_document_decision();


-- 8. Deactivate an approved document version.
-- Validate chunk state before changing the registry status.

CREATE OR REPLACE FUNCTION rag.deactivate_document(
    p_document_id uuid,
    p_actor_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'pg_temp'
AS $function$
DECLARE
    v_doc rag.document_registry%ROWTYPE;
    v_chunk_count bigint;
    v_total_chunks bigint;
    v_active_chunks bigint;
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

    IF v_doc.status <> 'approved' THEN
        RAISE EXCEPTION
            'Only an approved version can be deactivated';
    END IF;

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
    SET status = 'deactivated'
    WHERE id = v_doc.id
      AND status = 'approved';

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Document status changed unexpectedly';
    END IF;

    INSERT INTO rag.document_lifecycle_audit (
        document_id,
        document_version,
        action,
        actor_id,
        details
    )
    VALUES (
        v_doc.id,
        v_doc.document_version,
        'deactivated',
        p_actor_id,
        jsonb_build_object(
            'source', v_doc.source,
            'chunks_deactivated', v_chunk_count
        )
    );

    RETURN jsonb_build_object(
        'document_id', v_doc.id,
        'document_version', v_doc.document_version,
        'status', 'deactivated',
        'chunks_deactivated', v_chunk_count
    );
END;
$function$;

ALTER FUNCTION rag.deactivate_document(uuid, uuid)
    OWNER TO rag_approval_owner;


-- 9. Restore a previous retired or deactivated version.
-- Reject inconsistent approval or chunk states.

CREATE OR REPLACE FUNCTION rag.restore_document(
    p_document_id uuid,
    p_actor_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'pg_temp'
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

    IF v_target.status NOT IN ('retired', 'deactivated') THEN
        RAISE EXCEPTION
            'Only retired or deactivated versions can be restored';
    END IF;

    SELECT COUNT(*)
    INTO v_target_chunks
    FROM rag.document_chunks
    WHERE document_id = v_target.id
      AND document_version = v_target.document_version;

    IF v_target_chunks = 0 THEN
        RAISE EXCEPTION
            'No retained chunks are available for restoration';
    END IF;

    -- Reject multiple existing approved versions.

    SELECT COUNT(*)
    INTO v_approved_count
    FROM rag.document_registry
    WHERE source = v_target.source
      AND status = 'approved'
      AND id <> v_target.id;

    IF v_approved_count > 1 THEN
        RAISE EXCEPTION
            'Multiple approved versions exist; restoration aborted';
    END IF;

    SELECT *
    INTO v_current
    FROM rag.document_registry
    WHERE source = v_target.source
      AND status = 'approved'
      AND id <> v_target.id
    FOR UPDATE;

    IF FOUND THEN
        v_current_id := v_current.id;
        v_current_version := v_current.document_version;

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
                'Currently approved document has inconsistent chunk state';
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
        SET status = 'deactivated'
        WHERE id = v_current.id
          AND status = 'approved';

        IF NOT FOUND THEN
            RAISE EXCEPTION
                'Current document status changed unexpectedly';
        END IF;

        INSERT INTO rag.document_lifecycle_audit (
            document_id,
            document_version,
            action,
            actor_id,
            details
        )
        VALUES (
            v_current.id,
            v_current.document_version,
            'deactivated',
            p_actor_id,
            jsonb_build_object(
                'reason', 'Replaced by restored version',
                'restored_document_id', v_target.id,
                'chunks_deactivated', v_deactivated_chunks
            )
        );
    END IF;

    -- Activate the target version.

    UPDATE rag.document_registry
    SET status = 'approved'
    WHERE id = v_target.id
      AND status IN ('retired', 'deactivated');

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
        action,
        actor_id,
        details
    )
    VALUES (
        v_target.id,
        v_target.document_version,
        'restored',
        p_actor_id,
        jsonb_build_object(
            'source', v_target.source,
            'previous_active_document_id', v_current_id,
            'previous_active_version', v_current_version,
            'chunks_activated', v_activated_chunks
        )
    );

    RETURN jsonb_build_object(
        'document_id', v_target.id,
        'document_version', v_target.document_version,
        'status', 'approved',
        'chunks_activated', v_activated_chunks,
        'previous_active_document_id', v_current_id
    );
END;
$function$;

ALTER FUNCTION rag.restore_document(uuid, uuid)
    OWNER TO rag_approval_owner;


-- 10. Administrative document listing.

CREATE OR REPLACE FUNCTION rag.admin_list_documents()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'pg_temp'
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
                'content_hash', r.content_hash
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


-- 11. Retrieve version history for a document source.

CREATE OR REPLACE FUNCTION rag.admin_document_versions(
    p_document_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'pg_temp'
AS $function$
DECLARE
    v_source text;
    v_result jsonb;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_document_id IS NULL THEN
        RAISE EXCEPTION 'Document ID is required';
    END IF;

    SELECT source
    INTO v_source
    FROM rag.document_registry
    WHERE id = p_document_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Document not found';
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
                'content_hash', r.content_hash
            )
            ORDER BY r.document_version DESC
        ),
        '[]'::jsonb
    )
    INTO v_result
    FROM rag.document_registry r
    WHERE r.source = v_source;

    RETURN v_result;
END;
$function$;

ALTER FUNCTION rag.admin_document_versions(uuid)
    OWNER TO rag_approval_owner;


-- 12. Retrieve recent lifecycle audit history.

CREATE OR REPLACE FUNCTION rag.admin_document_audit(
    p_limit integer DEFAULT 100
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'pg_temp'
AS $function$
DECLARE
    v_result jsonb;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 500 THEN
        RAISE EXCEPTION 'Invalid audit limit';
    END IF;

    SELECT COALESCE(
        jsonb_agg(to_jsonb(a) ORDER BY a.created_at DESC),
        '[]'::jsonb
    )
    INTO v_result
    FROM (
        SELECT *
        FROM rag.document_lifecycle_audit
        ORDER BY created_at DESC
        LIMIT p_limit
    ) a;

    RETURN v_result;
END;
$function$;

ALTER FUNCTION rag.admin_document_audit(integer)
    OWNER TO rag_approval_owner;


-- 13. Restrict lifecycle RPC execution.

REVOKE ALL ON FUNCTION rag.deactivate_document(uuid, uuid)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION rag.restore_document(uuid, uuid)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION rag.admin_list_documents()
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION rag.admin_document_versions(uuid)
    FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION rag.admin_document_audit(integer)
    FROM PUBLIC, anon, authenticated, service_role;

GRANT EXECUTE ON FUNCTION rag.deactivate_document(uuid, uuid)
    TO rag_approval_executor;

GRANT EXECUTE ON FUNCTION rag.restore_document(uuid, uuid)
    TO rag_approval_executor;

GRANT EXECUTE ON FUNCTION rag.admin_list_documents()
    TO rag_approval_executor;

GRANT EXECUTE ON FUNCTION rag.admin_document_versions(uuid)
    TO rag_approval_executor;

GRANT EXECUTE ON FUNCTION rag.admin_document_audit(integer)
    TO rag_approval_executor;


COMMIT;
