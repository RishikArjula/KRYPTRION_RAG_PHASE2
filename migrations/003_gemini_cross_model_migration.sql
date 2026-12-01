BEGIN;

-- ============================================================
-- KRYPTRION PHASE II — CROSS-MODEL GEMINI MIGRATION SUPPORT
-- Additive migration. Preserves all existing MiniLM records,
-- dual-control approval, RLS policies, and function security.
-- ============================================================

-- 1. Update rag.check_duplicate_document() with optional p_embedding_model
--    so cross-model re-ingestion (e.g. MiniLM -> gemini-embedding-2) is
--    permitted while same-model duplicate uploads remain rejected.

DROP FUNCTION IF EXISTS rag.check_duplicate_document(text, text, text);

CREATE OR REPLACE FUNCTION rag.check_duplicate_document(
    p_file_sha256 text DEFAULT NULL,
    p_content_hash text DEFAULT NULL,
    p_source text DEFAULT NULL,
    p_embedding_model text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'
AS $function$
DECLARE
    v_existing rag.document_registry%ROWTYPE;
    v_model text := NULLIF(btrim(p_embedding_model), '');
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
          AND (
              v_model IS NULL
              OR EXISTS (
                  SELECT 1
                  FROM rag.document_staging s
                  WHERE s.document_id = r.id
                    AND s.document_version = r.document_version
                    AND s.embedding_model = v_model
              )
              OR (
                  NOT EXISTS (
                      SELECT 1
                      FROM rag.document_staging s2
                      WHERE s2.document_id = r.id
                        AND s2.document_version = r.document_version
                  )
                  AND EXISTS (
                      SELECT 1
                      FROM rag.document_chunks c
                      WHERE c.document_id = r.id
                        AND c.document_version = r.document_version
                        AND c.embedding_model = v_model
                  )
              )
          )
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
          AND (
              v_model IS NULL
              OR EXISTS (
                  SELECT 1
                  FROM rag.document_staging s
                  WHERE s.document_id = r.id
                    AND s.document_version = r.document_version
                    AND s.embedding_model = v_model
              )
              OR (
                  NOT EXISTS (
                      SELECT 1
                      FROM rag.document_staging s2
                      WHERE s2.document_id = r.id
                        AND s2.document_version = r.document_version
                  )
                  AND EXISTS (
                      SELECT 1
                      FROM rag.document_chunks c
                      WHERE c.document_id = r.id
                        AND c.document_version = r.document_version
                        AND c.embedding_model = v_model
                  )
              )
          )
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

ALTER FUNCTION rag.check_duplicate_document(text, text, text, text)
    OWNER TO rag_submission_owner;


-- 2. Update rag.stage_document_draft() (exact 10-arg signature preserved)
--    to enforce single embedding_model per document and scope duplicate
--    file_sha256 / content_hash checks by that embedding_model.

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
    v_doc_embedding_model text;
    v_chunk_model text;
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

    -- Enforce uniform non-empty embedding_model across all chunks in this document.
    v_doc_embedding_model := NULLIF(btrim(p_chunks->0->>'embedding_model'), '');
    IF v_doc_embedding_model IS NULL THEN
        RAISE EXCEPTION 'Embedding model is required'
            USING ERRCODE = '22023';
    END IF;

    FOR v_chunk IN
        SELECT value
        FROM jsonb_array_elements(p_chunks)
    LOOP
        IF jsonb_typeof(v_chunk) <> 'object' THEN
            RAISE EXCEPTION 'Each chunk must be a JSON object'
                USING ERRCODE = '22023';
        END IF;
        v_chunk_model := NULLIF(btrim(v_chunk->>'embedding_model'), '');
        IF v_chunk_model IS NULL OR v_chunk_model <> v_doc_embedding_model THEN
            RAISE EXCEPTION 'All chunks within a document must share the same embedding model'
                USING ERRCODE = '22023';
        END IF;
    END LOOP;

    PERFORM pg_advisory_xact_lock(
        hashtextextended(p_source, 0)
    );

    -- Prevent duplicate non-rejected PDF uploads or identical content re-staging
    -- for the same embedding_model, while allowing a new embedding_model version.
    IF p_file_sha256 IS NOT NULL THEN
        SELECT *
        INTO v_duplicate
        FROM rag.document_registry r
        WHERE r.file_sha256 = p_file_sha256
          AND r.status <> 'rejected'
          AND (
              EXISTS (
                  SELECT 1
                  FROM rag.document_staging s
                  WHERE s.document_id = r.id
                    AND s.document_version = r.document_version
                    AND s.embedding_model = v_doc_embedding_model
              )
              OR (
                  NOT EXISTS (
                      SELECT 1
                      FROM rag.document_staging s2
                      WHERE s2.document_id = r.id
                        AND s2.document_version = r.document_version
                  )
                  AND EXISTS (
                      SELECT 1
                      FROM rag.document_chunks c
                      WHERE c.document_id = r.id
                        AND c.document_version = r.document_version
                        AND c.embedding_model = v_doc_embedding_model
                  )
              )
          )
        LIMIT 1;

        IF FOUND THEN
            RAISE EXCEPTION 'Duplicate PDF file hash already staged or published for model % (source: %)', v_doc_embedding_model, v_duplicate.source
                USING ERRCODE = '23505';
        END IF;
    END IF;

    SELECT *
    INTO v_duplicate
    FROM rag.document_registry r
    WHERE r.source = p_source
      AND r.content_hash = p_content_hash
      AND r.status IN ('draft', 'pending', 'validated', 'approved', 'published')
      AND (
          EXISTS (
              SELECT 1
              FROM rag.document_staging s
              WHERE s.document_id = r.id
                AND s.document_version = r.document_version
                AND s.embedding_model = v_doc_embedding_model
          )
          OR (
              NOT EXISTS (
                  SELECT 1
                  FROM rag.document_staging s2
                  WHERE s2.document_id = r.id
                    AND s2.document_version = r.document_version
              )
              AND EXISTS (
                  SELECT 1
                  FROM rag.document_chunks c
                  WHERE c.document_id = r.id
                    AND c.document_version = r.document_version
                    AND c.embedding_model = v_doc_embedding_model
              )
          )
      )
    LIMIT 1;

    IF FOUND THEN
        RAISE EXCEPTION 'Duplicate content hash already exists in active/pending/draft version for source % and model %', p_source, v_doc_embedding_model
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
            v_doc_embedding_model,
            COALESCE(v_chunk->'metadata', '{}'::jsonb)
        );
    END LOOP;

    RETURN jsonb_build_object(
        'document_id', v_document_id,
        'document_version', v_document_version,
        'source', p_source,
        'status', 'draft',
        'release_id', p_release_id,
        'embedding_model', v_doc_embedding_model,
        'chunks_staged', v_chunk_count
    );
END;
$function$;

ALTER FUNCTION rag.stage_document_draft(text, text, text, text[], text, text, uuid, jsonb, jsonb, uuid)
    OWNER TO rag_submission_owner;


-- 3. Update rag._validate_staged_document_internal() to also enforce
--    uniform non-empty embedding_model across all chunks in the staged document.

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
    v_model_count bigint;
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
               OR NULLIF(btrim(embedding_model), '') IS NULL
        ),
        COUNT(DISTINCT NULLIF(btrim(embedding_model), ''))
    INTO v_staging_count, v_invalid_count, v_model_count
    FROM rag.document_staging
    WHERE document_id = p_doc.id
      AND document_version = p_doc.document_version;

    IF v_staging_count < 1 THEN
        RAISE EXCEPTION 'No staging chunks exist for document %', p_doc.id;
    END IF;

    IF v_invalid_count > 0 THEN
        RAISE EXCEPTION 'Staging chunk validation failed for document %', p_doc.id;
    END IF;

    IF v_model_count <> 1 THEN
        RAISE EXCEPTION 'All chunks in staged document % must share one embedding model', p_doc.id;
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


-- 4. Update rag.validate_release() to reject releases whose groups mix embedding models.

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
    v_expected_groups text[] := ARRAY[
        'shared',
        'soc_analyst',
        'security_engineer',
        'it_operations',
        'super_admin'
    ]::text[];
    v_item_rec RECORD;
    v_chunks bigint;
    v_release_model_count bigint;
    v_release_embedding_model text;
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

    SELECT
        COUNT(DISTINCT NULLIF(btrim(s.embedding_model), '')),
        MIN(NULLIF(btrim(s.embedding_model), ''))
    INTO v_release_model_count, v_release_embedding_model
    FROM rag.document_release_items i
    JOIN rag.document_registry r ON r.id = i.document_id
    JOIN rag.document_staging s
      ON s.document_id = r.id
     AND s.document_version = r.document_version
    WHERE i.release_id = v_release.id;

    IF v_release_model_count <> 1 OR v_release_embedding_model IS NULL THEN
        RAISE EXCEPTION 'All groups in a release must share the same embedding model';
    END IF;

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
            jsonb_build_object(
                'release_id', v_release.id,
                'group_key', v_item_rec.group_key,
                'embedding_model', v_release_embedding_model
            )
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
            'group_count', v_group_count,
            'embedding_model', v_release_embedding_model
        )
    );

    RETURN jsonb_build_object(
        'release_id', v_release.id,
        'release_name', v_release.release_name,
        'release_type', v_release.release_type,
        'status', 'validated',
        'group_count', v_group_count,
        'embedding_model', v_release_embedding_model,
        'items', v_validated_items
    );
END;
$function$;

ALTER FUNCTION rag.validate_release(uuid, uuid)
    OWNER TO rag_approval_owner;


-- 5. Preserve strict execute privileges on all replaced functions.

REVOKE ALL ON FUNCTION rag.check_duplicate_document(text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.stage_document_draft(text, text, text, text[], text, text, uuid, jsonb, jsonb, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag._validate_staged_document_internal(rag.document_registry, uuid, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.validate_release(uuid, uuid) FROM PUBLIC;

DO $$
DECLARE
    v_role text;
BEGIN
    FOREACH v_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('REVOKE ALL ON FUNCTION rag.check_duplicate_document(text, text, text, text) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.stage_document_draft(text, text, text, text[], text, text, uuid, jsonb, jsonb, uuid) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag._validate_staged_document_internal(rag.document_registry, uuid, jsonb) FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION rag.validate_release(uuid, uuid) FROM %I', v_role);
        END IF;
    END LOOP;
END $$;

GRANT EXECUTE ON FUNCTION rag.check_duplicate_document(text, text, text, text)
    TO rag_ingest, rag_approval_executor;
GRANT EXECUTE ON FUNCTION rag.stage_document_draft(text, text, text, text[], text, text, uuid, jsonb, jsonb, uuid)
    TO rag_ingest;
GRANT EXECUTE ON FUNCTION rag.validate_release(uuid, uuid)
    TO rag_approval_executor;

COMMIT;
