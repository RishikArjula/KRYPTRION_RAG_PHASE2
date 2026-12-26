"""Opt-in localhost-only PostgreSQL tests for PDF versioning, retirement, audit, and RLS."""

from __future__ import annotations

import os
import uuid
from urllib.parse import urlparse

import psycopg
import pytest

from src import document_lifecycle, pdf_upload, submission, vector_store as vs_module
from src.config import settings
from src.vector_store import SupabaseVectorStore
from tests.test_super_admin_pdf_upload import _minimal_valid_pdf_bytes


_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_TARGET_PORT = 55434
_TARGET_DB = "kryptrion_004_test"


def _require_local_dsn(env_name: str) -> str:
    dsn = os.environ.get(env_name, "").strip()
    if not dsn:
        pytest.skip(f"{env_name} is not set; skipping local PostgreSQL versioning tests.")
    parsed = urlparse(dsn)
    if (
        parsed.hostname not in _LOCAL_HOSTS
        or parsed.port != _TARGET_PORT
        or parsed.path.lstrip("/") != _TARGET_DB
    ):
        pytest.fail(f"Refusing non-target DSN in {env_name}")
    return dsn


class _FixedAxisEmbedder:
    def __init__(self, axis: int) -> None:
        self.axis = axis

    def _vec(self) -> list[float]:
        v = [0.0] * 384
        v[self.axis] = 1.0
        return v

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vec() for _ in texts]

    def embed_query(self, _text: str) -> list[float]:
        return self._vec()


@pytest.fixture
def local_versioning_env(monkeypatch):
    admin_dsn = _require_local_dsn("KRYPTRION_LOCAL_PG_ADMIN_DSN")
    ingest_dsn = _require_local_dsn("KRYPTRION_LOCAL_PG_INGEST_DSN")
    exec_dsn = _require_local_dsn("KRYPTRION_LOCAL_PG_EXECUTOR_DSN")
    soc_dsn = _require_local_dsn("KRYPTRION_LOCAL_PG_SOC_DSN")
    sec_dsn = _require_local_dsn("KRYPTRION_LOCAL_PG_SEC_DSN")

    monkeypatch.setattr(settings, "EMBEDDING_MODEL", "gemini-embedding-2")
    monkeypatch.setattr(settings, "EMBEDDING_DIMENSIONS", 384)
    monkeypatch.setattr(settings, "RETRIEVER_MAX_DISTANCE", 0.5)
    monkeypatch.setattr(settings, "SUPABASE_DB_URL", ingest_dsn)
    monkeypatch.setattr(settings, "SUPABASE_APPROVAL_DB_URL", exec_dsn)

    for mod in (submission, document_lifecycle, vs_module):
        orig = getattr(
            mod,
            "_parse_submission_database_url"
            if mod is submission
            else "_parse_reader_database_url"
            if mod is vs_module
            else "_database_connection_parameters",
        )
        if mod is document_lifecycle:
            monkeypatch.setattr(
                document_lifecycle,
                "_database_connection_parameters",
                lambda _orig=orig: {**_orig(), "sslmode": "disable"},
            )
        elif mod is submission:
            monkeypatch.setattr(
                submission,
                "_parse_submission_database_url",
                lambda url, _orig=orig: {**_orig(url), "sslmode": "disable"},
            )
        else:
            monkeypatch.setattr(
                vs_module,
                "_parse_reader_database_url",
                lambda url, _orig=orig: {**_orig(url), "sslmode": "disable"},
            )

    created_doc_ids: list[str] = []
    try:
        yield {
            "admin_dsn": admin_dsn,
            "soc_dsn": soc_dsn,
            "sec_dsn": sec_dsn,
            "created_doc_ids": created_doc_ids,
        }
    finally:
        if created_doc_ids:
            with psycopg.connect(admin_dsn, autocommit=True) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "DELETE FROM rag.document_approvals WHERE document_id = ANY(%s::uuid[])",
                        (created_doc_ids,),
                    )
                    cur.execute(
                        "DELETE FROM rag.document_release_items WHERE document_id = ANY(%s::uuid[])",
                        (created_doc_ids,),
                    )
                    cur.execute(
                        "DELETE FROM rag.document_chunks WHERE document_id = ANY(%s::uuid[])",
                        (created_doc_ids,),
                    )
                    cur.execute(
                        "DELETE FROM rag.document_staging WHERE document_id = ANY(%s::uuid[])",
                        (created_doc_ids,),
                    )
                    cur.execute(
                        "DELETE FROM rag.document_lifecycle_audit WHERE document_id = ANY(%s::uuid[])",
                        (created_doc_ids,),
                    )
                    cur.execute(
                        "DELETE FROM rag.document_registry WHERE id = ANY(%s::uuid[])",
                        (created_doc_ids,),
                    )


def test_pdf_versioning_duplicate_failed_update_and_role_isolation(local_versioning_env, monkeypatch):
    env = local_versioning_env
    created = env["created_doc_ids"]
    uploader_id = str(uuid.uuid4())
    approver_id = str(uuid.uuid4())
    tag = uuid.uuid4().hex[:8]
    soc_source = f"ver-{tag}-soc.pdf"
    unrelated_source = f"ver-{tag}-shared.pdf"

    # 1. Stage, validate, and publish an unrelated shared document (must stay active)
    monkeypatch.setattr("src.submission.get_embedding_model", lambda: _FixedAxisEmbedder(20))
    shared_prep = pdf_upload.prepare_single_pdf_submission(
        filename=unrelated_source,
        raw_bytes=_minimal_valid_pdf_bytes("Shared security baseline policy."),
        group_key="shared",
    )
    shared_staged = submission.stage_pdf_draft(
        source=shared_prep["source"],
        document_type=shared_prep["document_type"],
        access_scope=shared_prep["access_scope"],
        allowed_roles=shared_prep["allowed_roles"],
        content_hash=shared_prep["content_hash"],
        file_sha256=shared_prep["file_sha256"],
        uploader_id=uploader_id,
        classification=shared_prep["classification"],
        chunks=shared_prep["chunks"],
    )
    created.append(shared_staged["document_id"])
    document_lifecycle.validate_staged_document(document_id=shared_staged["document_id"], actor_id=approver_id)
    document_lifecycle.publish_document(document_id=shared_staged["document_id"], actor_id=approver_id)

    # 2. Stage, validate, and publish v1 of soc_analyst PDF
    monkeypatch.setattr("src.submission.get_embedding_model", lambda: _FixedAxisEmbedder(21))
    v1_bytes = _minimal_valid_pdf_bytes("SOC Analyst playbook version one.")
    v1_prep = pdf_upload.prepare_single_pdf_submission(
        filename=soc_source,
        raw_bytes=v1_bytes,
        group_key="soc_analyst",
    )
    v1_staged = submission.stage_pdf_draft(
        source=v1_prep["source"],
        document_type=v1_prep["document_type"],
        access_scope=v1_prep["access_scope"],
        allowed_roles=v1_prep["allowed_roles"],
        content_hash=v1_prep["content_hash"],
        file_sha256=v1_prep["file_sha256"],
        uploader_id=uploader_id,
        classification=v1_prep["classification"],
        chunks=v1_prep["chunks"],
    )
    created.append(v1_staged["document_id"])
    assert v1_staged["document_version"] == 1
    document_lifecycle.validate_staged_document(document_id=v1_staged["document_id"], actor_id=approver_id)
    pub_v1 = document_lifecycle.publish_document(document_id=v1_staged["document_id"], actor_id=approver_id)
    assert pub_v1["status"] == "published"

    # 3. Exact duplicate must be rejected without creating duplicate chunks
    dup_res = submission.check_duplicate_document(
        file_sha256=v1_prep["file_sha256"],
        content_hash=v1_prep["content_hash"],
        source=soc_source,
        embedding_model="gemini-embedding-2",
    )
    assert dup_res["duplicate"] is True
    with pytest.raises(submission.DuplicateDocumentError):
        submission.stage_pdf_draft(
            source=v1_prep["source"],
            document_type=v1_prep["document_type"],
            access_scope=v1_prep["access_scope"],
            allowed_roles=v1_prep["allowed_roles"],
            content_hash=v1_prep["content_hash"],
            file_sha256=v1_prep["file_sha256"],
            uploader_id=uploader_id,
            classification=v1_prep["classification"],
            chunks=v1_prep["chunks"],
        )

    with psycopg.connect(env["admin_dsn"], autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT count(*) FROM rag.document_registry WHERE source = %s",
                (soc_source,),
            )
            assert cur.fetchone()[0] == 1
            cur.execute(
                "SELECT count(*) FROM rag.document_chunks WHERE source = %s",
                (soc_source,),
            )
            assert cur.fetchone()[0] == 1

    # 4. Same filename with different content -> v2 supersedes v1 only; unrelated stays active
    v2_prep = pdf_upload.prepare_single_pdf_submission(
        filename=soc_source,
        raw_bytes=_minimal_valid_pdf_bytes("SOC Analyst playbook version two updated."),
        group_key="soc_analyst",
    )
    v2_staged = submission.stage_pdf_draft(
        source=v2_prep["source"],
        document_type=v2_prep["document_type"],
        access_scope=v2_prep["access_scope"],
        allowed_roles=v2_prep["allowed_roles"],
        content_hash=v2_prep["content_hash"],
        file_sha256=v2_prep["file_sha256"],
        uploader_id=uploader_id,
        classification=v2_prep["classification"],
        chunks=v2_prep["chunks"],
    )
    created.append(v2_staged["document_id"])
    assert v2_staged["document_version"] == 2
    document_lifecycle.validate_staged_document(document_id=v2_staged["document_id"], actor_id=approver_id)
    pub_v2 = document_lifecycle.publish_document(document_id=v2_staged["document_id"], actor_id=approver_id)
    assert pub_v2["status"] == "published"
    assert pub_v2["previous_versions_superseded"] == 1

    # 5. Failed v3 staging preserves v2 active and creates no v3 registry record
    bad_chunks = [{**v2_prep["chunks"][0], "embedding_model": "unsupported-model"}]
    with pytest.raises(ValueError, match="unexpected model"):
        submission.stage_pdf_draft(
            source=soc_source,
            document_type=v2_prep["document_type"],
            access_scope=v2_prep["access_scope"],
            allowed_roles=v2_prep["allowed_roles"],
            content_hash="f" * 64,
            file_sha256="e" * 64,
            uploader_id=uploader_id,
            classification=v2_prep["classification"],
            chunks=bad_chunks,
        )

    # 6. Verify DB state & lifecycle audit records
    with psycopg.connect(env["admin_dsn"], autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT document_version, status FROM rag.document_registry WHERE source = %s ORDER BY document_version",
                (soc_source,),
            )
            assert cur.fetchall() == [(1, "superseded"), (2, "published")]

            cur.execute(
                "SELECT document_version, is_active FROM rag.document_chunks WHERE document_id = ANY(%s::uuid[]) ORDER BY document_version",
                ([v1_staged["document_id"], v2_staged["document_id"]],),
            )
            assert cur.fetchall() == [(1, False), (2, True)]

            cur.execute(
                "SELECT is_active FROM rag.document_chunks WHERE document_id = %s::uuid",
                (shared_staged["document_id"],),
            )
            assert cur.fetchall() == [(True,)]

            cur.execute(
                "SELECT action FROM rag.document_lifecycle_audit WHERE document_id = ANY(%s::uuid[]) ORDER BY created_at",
                ([v1_staged["document_id"], v2_staged["document_id"]],),
            )
            actions = {r[0] for r in cur.fetchall()}
            assert {"drafted", "validated", "published", "superseded"} <= actions

    # 7. Verify role-specific & shared retrieval isolation via reader connections
    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FixedAxisEmbedder(21))
    soc_store = SupabaseVectorStore(conninfo=env["soc_dsn"])
    sec_store = SupabaseVectorStore(conninfo=env["sec_dsn"])

    soc_hits = soc_store.similarity_search("SOC Analyst playbook", user_role="soc_analyst", k=5)
    assert len(soc_hits) == 1
    assert "version two updated" in soc_hits[0].page_content
    assert sec_store.similarity_search("SOC Analyst playbook", user_role="security_engineer", k=5) == []

    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FixedAxisEmbedder(20))
    assert len(soc_store.similarity_search("Shared baseline", user_role="soc_analyst", k=5)) == 1
    assert len(sec_store.similarity_search("Shared baseline", user_role="security_engineer", k=5)) == 1
