BEGIN;

-- ============================================================
-- KRYPTRION PHASE II — SUPER ADMIN KB MANAGEMENT READ RPCS
-- Additive, read-only SQL functions for document listing,
-- audit history, summary metrics, and detailed KB health.
-- Review-only migration. DO NOT execute without approval.
-- ============================================================

-- 1. Paginated and filtered document listing with active state and chunk counts.

CREATE OR REPLACE FUNCTION rag.admin_list_documents_paginated(
    p_limit integer DEFAULT 50,
    p_offset integer DEFAULT 0,
    p_status text DEFAULT NULL,
    p_group_key text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_total_count integer;
    v_documents jsonb;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 200 THEN
        RAISE EXCEPTION 'Invalid document listing limit'
            USING ERRCODE = '22023';
    END IF;

    IF p_offset IS NULL OR p_offset < 0 THEN
        RAISE EXCEPTION 'Invalid document listing offset'
            USING ERRCODE = '22023';
    END IF;

    IF p_status IS NOT NULL AND p_status NOT IN (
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
    ) THEN
        RAISE EXCEPTION 'Invalid document status filter'
            USING ERRCODE = '22023';
    END IF;

    IF p_group_key IS NOT NULL AND p_group_key NOT IN (
        'shared',
        'soc_analyst',
        'security_engineer',
        'it_operations',
        'super_admin'
    ) THEN
        RAISE EXCEPTION 'Invalid document group_key filter'
            USING ERRCODE = '22023';
    END IF;

    SELECT COUNT(*)::integer
    INTO v_total_count
    FROM rag.document_registry r
    WHERE (p_status IS NULL OR r.status = p_status)
      AND (
          p_group_key IS NULL
          OR (p_group_key = 'shared' AND r.access_scope = 'shared')
          OR (
              p_group_key <> 'shared'
              AND r.access_scope = 'role'
              AND r.allowed_roles = ARRAY[p_group_key]
          )
      );

    SELECT COALESCE(
        jsonb_agg(
            jsonb_build_object(
                'document_id', doc.id,
                'source', doc.source,
                'document_version', doc.document_version,
                'document_type', doc.document_type,
                'access_scope', doc.access_scope,
                'allowed_roles', doc.allowed_roles,
                'group_key', CASE
                    WHEN doc.access_scope = 'shared' THEN 'shared'
                    ELSE doc.allowed_roles[1]
                END,
                'status', doc.status,
                'is_active', (
                    doc.status IN ('published', 'approved')
                    AND EXISTS (
                        SELECT 1
                        FROM rag.document_chunks c
                        WHERE c.document_id = doc.id
                          AND c.is_active = TRUE
                    )
                ),
                'chunk_count', CASE
                    WHEN doc.status IN ('published', 'approved') THEN (
                        SELECT COUNT(*)::integer
                        FROM rag.document_chunks c
                        WHERE c.document_id = doc.id
                          AND c.is_active = TRUE
                    )
                    WHEN doc.status IN ('draft', 'pending', 'validated') THEN (
                        SELECT COUNT(*)::integer
                        FROM rag.document_staging s
                        WHERE s.document_id = doc.id
                    )
                    ELSE (
                        SELECT COUNT(*)::integer
                        FROM rag.document_chunks c
                        WHERE c.document_id = doc.id
                    )
                END,
                'uploaded_by', doc.uploaded_by,
                'uploaded_at', doc.uploaded_at,
                'content_hash', doc.content_hash,
                'file_sha256', doc.file_sha256,
                'release_id', doc.release_id,
                'validated_by', doc.validated_by,
                'validated_at', doc.validated_at,
                'published_by', doc.published_by,
                'published_at', doc.published_at
            )
            ORDER BY doc.uploaded_at DESC, doc.source ASC, doc.document_version DESC
        ),
        '[]'::jsonb
    )
    INTO v_documents
    FROM (
        SELECT r.*
        FROM rag.document_registry r
        WHERE (p_status IS NULL OR r.status = p_status)
          AND (
              p_group_key IS NULL
              OR (p_group_key = 'shared' AND r.access_scope = 'shared')
              OR (
                  p_group_key <> 'shared'
                  AND r.access_scope = 'role'
                  AND r.allowed_roles = ARRAY[p_group_key]
              )
          )
        ORDER BY r.uploaded_at DESC, r.source ASC, r.document_version DESC
        LIMIT p_limit
        OFFSET p_offset
    ) doc;

    RETURN jsonb_build_object(
        'documents', v_documents,
        'total_count', v_total_count,
        'limit', p_limit,
        'offset', p_offset
    );
END;
$function$;

ALTER FUNCTION rag.admin_list_documents_paginated(integer, integer, text, text)
    OWNER TO rag_approval_owner;


-- 2. Paginated and filtered lifecycle audit history enriched with source filename.

CREATE OR REPLACE FUNCTION rag.admin_document_audit_paginated(
    p_limit integer DEFAULT 100,
    p_offset integer DEFAULT 0,
    p_action text DEFAULT NULL,
    p_document_id uuid DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_total_count integer;
    v_events jsonb;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 500 THEN
        RAISE EXCEPTION 'Invalid audit limit'
            USING ERRCODE = '22023';
    END IF;

    IF p_offset IS NULL OR p_offset < 0 THEN
        RAISE EXCEPTION 'Invalid audit offset'
            USING ERRCODE = '22023';
    END IF;

    IF p_action IS NOT NULL AND p_action NOT IN (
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
    ) THEN
        RAISE EXCEPTION 'Invalid audit action filter'
            USING ERRCODE = '22023';
    END IF;

    SELECT COUNT(*)::integer
    INTO v_total_count
    FROM rag.document_lifecycle_audit a
    WHERE (p_action IS NULL OR a.action = p_action)
      AND (p_document_id IS NULL OR a.document_id = p_document_id);

    SELECT COALESCE(
        jsonb_agg(
            jsonb_build_object(
                'id', ev.id,
                'document_id', ev.document_id,
                'source', ev.source,
                'document_version', ev.document_version,
                'action', ev.action,
                'actor_id', ev.actor_id,
                'details', ev.details,
                'release_id', ev.release_id,
                'created_at', ev.created_at
            )
            ORDER BY ev.created_at DESC, ev.id DESC
        ),
        '[]'::jsonb
    )
    INTO v_events
    FROM (
        SELECT
            a.id,
            a.document_id,
            r.source,
            a.document_version,
            a.action,
            a.actor_id,
            a.details,
            a.release_id,
            a.created_at
        FROM rag.document_lifecycle_audit a
        LEFT JOIN rag.document_registry r
            ON r.id = a.document_id
        WHERE (p_action IS NULL OR a.action = p_action)
          AND (p_document_id IS NULL OR a.document_id = p_document_id)
        ORDER BY a.created_at DESC, a.id DESC
        LIMIT p_limit
        OFFSET p_offset
    ) ev;

    RETURN jsonb_build_object(
        'events', v_events,
        'total_count', v_total_count,
        'limit', p_limit,
        'offset', p_offset
    );
END;
$function$;

ALTER FUNCTION rag.admin_document_audit_paginated(integer, integer, text, uuid)
    OWNER TO rag_approval_owner;


-- 3. Knowledge-base summary metrics across registry and lifecycle audit.

CREATE OR REPLACE FUNCTION rag.admin_kb_summary()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_total_documents integer := 0;
    v_published_active_documents integer := 0;
    v_draft_pending_documents integer := 0;
    v_validated_documents integer := 0;
    v_superseded_documents integer := 0;
    v_last_published_at timestamptz;
    v_cat_shared integer := 0;
    v_cat_soc integer := 0;
    v_cat_sec integer := 0;
    v_cat_it integer := 0;
    v_cat_admin integer := 0;
    v_failed_validations integer := 0;
    v_failed_releases integer := 0;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    SELECT
        COUNT(*)::integer,
        COUNT(*) FILTER (
            WHERE r.status IN ('published', 'approved')
              AND EXISTS (
                  SELECT 1
                  FROM rag.document_chunks c
                  WHERE c.document_id = r.id
                    AND c.is_active = TRUE
              )
        )::integer,
        COUNT(*) FILTER (WHERE r.status IN ('draft', 'pending'))::integer,
        COUNT(*) FILTER (WHERE r.status = 'validated')::integer,
        COUNT(*) FILTER (WHERE r.status = 'superseded')::integer,
        MAX(r.published_at) FILTER (WHERE r.status IN ('published', 'approved')),
        COUNT(*) FILTER (WHERE r.access_scope = 'shared')::integer,
        COUNT(*) FILTER (WHERE r.access_scope = 'role' AND r.allowed_roles = ARRAY['soc_analyst'])::integer,
        COUNT(*) FILTER (WHERE r.access_scope = 'role' AND r.allowed_roles = ARRAY['security_engineer'])::integer,
        COUNT(*) FILTER (WHERE r.access_scope = 'role' AND r.allowed_roles = ARRAY['it_operations'])::integer,
        COUNT(*) FILTER (WHERE r.access_scope = 'role' AND r.allowed_roles = ARRAY['super_admin'])::integer
    INTO
        v_total_documents,
        v_published_active_documents,
        v_draft_pending_documents,
        v_validated_documents,
        v_superseded_documents,
        v_last_published_at,
        v_cat_shared,
        v_cat_soc,
        v_cat_sec,
        v_cat_it,
        v_cat_admin
    FROM rag.document_registry r;

    SELECT
        COUNT(*) FILTER (WHERE action = 'validation_failed')::integer,
        COUNT(*) FILTER (WHERE action = 'release_failed')::integer
    INTO
        v_failed_validations,
        v_failed_releases
    FROM rag.document_lifecycle_audit;

    RETURN jsonb_build_object(
        'total_documents', COALESCE(v_total_documents, 0),
        'published_active_documents', COALESCE(v_published_active_documents, 0),
        'draft_pending_documents', COALESCE(v_draft_pending_documents, 0),
        'validated_documents', COALESCE(v_validated_documents, 0),
        'superseded_documents', COALESCE(v_superseded_documents, 0),
        'failed_validations', COALESCE(v_failed_validations, 0),
        'failed_releases', COALESCE(v_failed_releases, 0),
        'categories', jsonb_build_object(
            'shared', COALESCE(v_cat_shared, 0),
            'soc_analyst', COALESCE(v_cat_soc, 0),
            'security_engineer', COALESCE(v_cat_sec, 0),
            'it_operations', COALESCE(v_cat_it, 0),
            'super_admin', COALESCE(v_cat_admin, 0)
        ),
        'last_published_at', v_last_published_at
    );
END;
$function$;

ALTER FUNCTION rag.admin_kb_summary()
    OWNER TO rag_approval_owner;


-- 4. Detailed knowledge-base content health (bounded checks; no chunk text or embeddings).

CREATE OR REPLACE FUNCTION rag.admin_kb_detailed_health(
    p_expected_model text,
    p_expected_dims integer DEFAULT 384
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_tables jsonb;
    v_total_active_chunks integer := 0;
    v_matching_model_chunks integer := 0;
    v_chunks_shared integer := 0;
    v_chunks_soc integer := 0;
    v_chunks_sec integer := 0;
    v_chunks_it integer := 0;
    v_chunks_admin integer := 0;
    v_model_mismatch_exists boolean := false;
    v_dim_mismatch_exists boolean := false;
    v_recent_failures_24h integer := 0;
    v_recent_failures_7d integer := 0;
    v_all_tables_ready boolean := false;
    v_content_ready boolean := false;
BEGIN
    IF session_user <> 'rag_approval_executor' THEN
        RAISE EXCEPTION 'Unauthorized lifecycle executor'
            USING ERRCODE = '42501';
    END IF;

    IF p_expected_model IS NULL OR length(btrim(p_expected_model)) = 0 THEN
        RAISE EXCEPTION 'Expected embedding model is required'
            USING ERRCODE = '22023';
    END IF;

    IF p_expected_dims IS NULL OR p_expected_dims <= 0 THEN
        RAISE EXCEPTION 'Expected embedding dimensions must be positive'
            USING ERRCODE = '22023';
    END IF;

    v_tables := jsonb_build_object(
        'document_registry', to_regclass('rag.document_registry') IS NOT NULL,
        'document_staging', to_regclass('rag.document_staging') IS NOT NULL,
        'document_chunks', to_regclass('rag.document_chunks') IS NOT NULL,
        'document_approvals', to_regclass('rag.document_approvals') IS NOT NULL,
        'document_lifecycle_audit', to_regclass('rag.document_lifecycle_audit') IS NOT NULL,
        'document_releases', to_regclass('rag.document_releases') IS NOT NULL,
        'document_release_items', to_regclass('rag.document_release_items') IS NOT NULL
    );

    v_all_tables_ready := (
        (v_tables->>'document_registry')::boolean
        AND (v_tables->>'document_staging')::boolean
        AND (v_tables->>'document_chunks')::boolean
        AND (v_tables->>'document_approvals')::boolean
        AND (v_tables->>'document_lifecycle_audit')::boolean
        AND (v_tables->>'document_releases')::boolean
        AND (v_tables->>'document_release_items')::boolean
    );

    IF (v_tables->>'document_chunks')::boolean THEN
        SELECT
            COUNT(*)::integer,
            COUNT(*) FILTER (WHERE NOT (embedding_model IS DISTINCT FROM p_expected_model))::integer,
            COUNT(*) FILTER (WHERE access_scope = 'shared')::integer,
            COUNT(*) FILTER (WHERE access_scope = 'role' AND allowed_roles = ARRAY['soc_analyst'])::integer,
            COUNT(*) FILTER (WHERE access_scope = 'role' AND allowed_roles = ARRAY['security_engineer'])::integer,
            COUNT(*) FILTER (WHERE access_scope = 'role' AND allowed_roles = ARRAY['it_operations'])::integer,
            COUNT(*) FILTER (WHERE access_scope = 'role' AND allowed_roles = ARRAY['super_admin'])::integer
        INTO
            v_total_active_chunks,
            v_matching_model_chunks,
            v_chunks_shared,
            v_chunks_soc,
            v_chunks_sec,
            v_chunks_it,
            v_chunks_admin
        FROM rag.document_chunks
        WHERE classification_status = 'approved'
          AND is_active = TRUE;

        SELECT EXISTS (
            SELECT 1
            FROM rag.document_chunks
            WHERE classification_status = 'approved'
              AND is_active = TRUE
              AND embedding_model IS DISTINCT FROM p_expected_model
        )
        INTO v_model_mismatch_exists;

        SELECT EXISTS (
            SELECT 1
            FROM rag.document_chunks
            WHERE classification_status = 'approved'
              AND is_active = TRUE
              AND (
                  embedding IS NULL
                  OR extensions.vector_dims(embedding) IS DISTINCT FROM p_expected_dims
              )
        )
        INTO v_dim_mismatch_exists;
    END IF;

    IF (v_tables->>'document_lifecycle_audit')::boolean THEN
        SELECT
            COUNT(*) FILTER (
                WHERE action IN ('validation_failed', 'release_failed')
                  AND created_at >= now() - interval '24 hours'
            )::integer,
            COUNT(*) FILTER (
                WHERE action IN ('validation_failed', 'release_failed')
                  AND created_at >= now() - interval '7 days'
            )::integer
        INTO
            v_recent_failures_24h,
            v_recent_failures_7d
        FROM rag.document_lifecycle_audit;
    END IF;

    v_content_ready := (
        v_all_tables_ready
        AND COALESCE(v_matching_model_chunks, 0) > 0
        AND NOT COALESCE(v_model_mismatch_exists, false)
        AND NOT COALESCE(v_dim_mismatch_exists, false)
    );

    RETURN jsonb_build_object(
        'tables_ready', v_all_tables_ready,
        'required_tables', v_tables,
        'total_active_chunks', COALESCE(v_total_active_chunks, 0),
        'matching_model_chunks', COALESCE(v_matching_model_chunks, 0),
        'active_chunks_by_category', jsonb_build_object(
            'shared', COALESCE(v_chunks_shared, 0),
            'soc_analyst', COALESCE(v_chunks_soc, 0),
            'security_engineer', COALESCE(v_chunks_sec, 0),
            'it_operations', COALESCE(v_chunks_it, 0),
            'super_admin', COALESCE(v_chunks_admin, 0)
        ),
        'embedding_model_consistent', NOT COALESCE(v_model_mismatch_exists, false),
        'vector_dimensions_consistent', NOT COALESCE(v_dim_mismatch_exists, false),
        'recent_ingestion_failures', jsonb_build_object(
            'last_24h', COALESCE(v_recent_failures_24h, 0),
            'last_7d', COALESCE(v_recent_failures_7d, 0)
        ),
        'content_ready', v_content_ready
    );
END;
$function$;

ALTER FUNCTION rag.admin_kb_detailed_health(text, integer)
    OWNER TO rag_approval_owner;


-- 5. Restrict execution strictly to rag_approval_executor.

REVOKE ALL ON FUNCTION rag.admin_list_documents_paginated(integer, integer, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.admin_document_audit_paginated(integer, integer, text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.admin_kb_summary() FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.admin_kb_detailed_health(text, integer) FROM PUBLIC;

DO $$
DECLARE
    v_role text;
BEGIN
    FOREACH v_role IN ARRAY ARRAY[
        'anon',
        'authenticated',
        'service_role',
        'rag_ingest',
        'rag_soc_reader',
        'rag_security_reader',
        'rag_it_reader',
        'rag_admin_reader'
    ] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('REVOKE ALL ON FUNCTION rag.admin_list_documents_paginated(integer, integer, text, text) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.admin_document_audit_paginated(integer, integer, text, uuid) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.admin_kb_summary() FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.admin_kb_detailed_health(text, integer) FROM %I', v_role);
        END IF;
    END LOOP;
END $$;

GRANT EXECUTE ON FUNCTION rag.admin_list_documents_paginated(integer, integer, text, text)
    TO rag_approval_executor;
GRANT EXECUTE ON FUNCTION rag.admin_document_audit_paginated(integer, integer, text, uuid)
    TO rag_approval_executor;
GRANT EXECUTE ON FUNCTION rag.admin_kb_summary()
    TO rag_approval_executor;
GRANT EXECUTE ON FUNCTION rag.admin_kb_detailed_health(text, integer)
    TO rag_approval_executor;

COMMIT;
