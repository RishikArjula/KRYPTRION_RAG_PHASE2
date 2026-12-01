"""Static structural and security verification for migrations/003_gemini_cross_model_migration.sql."""

from pathlib import Path


MIGRATION_003 = Path(__file__).resolve().parents[1] / "migrations" / "003_gemini_cross_model_migration.sql"


def test_migration_003_preserves_security_and_cross_model_rules():
    sql = MIGRATION_003.read_text(encoding="utf-8")

    # 1. Exact functions added/updated without modifying 001/002
    assert "CREATE OR REPLACE FUNCTION rag._document_version_uses_embedding_model(" in sql
    assert "CREATE OR REPLACE FUNCTION rag.check_duplicate_document(" in sql
    assert "CREATE OR REPLACE FUNCTION rag.stage_document_draft(" in sql
    assert "CREATE OR REPLACE FUNCTION rag._validate_staged_document_internal(" in sql
    assert "CREATE OR REPLACE FUNCTION rag.validate_release(" in sql

    # 2. Preserves SECURITY DEFINER, search_path, ownership, and strict EXECUTE grants
    assert sql.count("\nSECURITY DEFINER\n") == 5
    assert sql.count("SET search_path TO 'pg_catalog', 'rag', 'extensions', 'public', 'pg_temp'") == 5
    assert "OWNER TO rag_submission_owner;" in sql
    assert "OWNER TO rag_approval_owner;" in sql
    assert "ALTER FUNCTION rag._document_version_uses_embedding_model(uuid, integer, text)\n    OWNER TO rag_approval_owner;" in sql
    assert "REVOKE ALL ON FUNCTION rag._document_version_uses_embedding_model(uuid, integer, text) FROM PUBLIC;" in sql
    assert "REVOKE ALL ON FUNCTION rag.check_duplicate_document(text, text, text, text) FROM PUBLIC;" in sql
    assert "REVOKE ALL ON FUNCTION rag.stage_document_draft(text, text, text, text[], text, text, uuid, jsonb, jsonb, uuid) FROM PUBLIC;" in sql
    assert "REVOKE ALL ON FUNCTION rag.validate_release(uuid, uuid) FROM PUBLIC;" in sql
    assert "GRANT EXECUTE ON FUNCTION rag._document_version_uses_embedding_model(uuid, integer, text)\n    TO rag_submission_owner;" in sql
    assert "GRANT EXECUTE ON FUNCTION rag.check_duplicate_document(text, text, text, text)\n    TO rag_ingest, rag_approval_executor;" in sql
    assert "GRANT EXECUTE ON FUNCTION rag.stage_document_draft(text, text, text, text[], text, text, uuid, jsonb, jsonb, uuid)\n    TO rag_ingest;" in sql
    assert "GRANT EXECUTE ON FUNCTION rag.validate_release(uuid, uuid)\n    TO rag_approval_executor;" in sql

    # 3. Duplicate checks scoped by embedding_model via private helper on document_staging / document_chunks
    assert "AND s.embedding_model = v_model" in sql
    assert "AND c.embedding_model = v_model" in sql
    assert "rag._document_version_uses_embedding_model(r.id, r.document_version, v_model)" in sql
    assert "rag._document_version_uses_embedding_model(r.id, r.document_version, v_doc_embedding_model)" in sql
    assert "Duplicate PDF file hash already staged or published for model %" in sql
    assert "Duplicate content hash already exists in active/pending/draft version for source % and model %" in sql

    # 4. Per-document and 5-group model uniformity + 384-d check
    assert "All chunks within a document must share the same embedding model" in sql
    assert "All chunks in staged document % must share one embedding model" in sql
    assert "All groups in a release must share the same embedding model" in sql
    assert "vector_dims(embedding) <> 384" in sql
