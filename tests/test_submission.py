
"""Tests for controlled and page-preserving document submission."""

import hashlib

import pytest
from langchain_core.documents import Document

from src.submission import (
    _parse_submission_database_url,
    _prepare_preprocessed_chunks,
    submit_document,
)
from src.knowledge_ingestion import (
    EXPECTED_GROUP_COUNTS,
    prepare_knowledge_submissions,
    preview_knowledge_submissions,
)


TEST_UPLOADER = "11111111-2222-4333-8444-555555555555"


def test_parse_submission_database_url():
    url = (
        "postgresql://rag_ingest:"
        "test%40password@localhost:5432/postgres?sslmode=require"
    )

    result = _parse_submission_database_url(url)

    assert result["host"] == "localhost"
    assert result["port"] == 5432
    assert result["dbname"] == "postgres"
    assert result["user"] == "rag_ingest"
    assert result["password"] == "test@password"
    assert result["sslmode"] == "require"


@pytest.mark.parametrize(
    "url",
    [
        "https://localhost/postgres",
        "postgresql://rag_ingest@localhost/postgres",
        "postgresql://rag_ingest:password@localhost/postgres#fragment",
        "postgresql://rag_ingest:password@localhost/postgres?sslmode=disable",
        "postgresql://rag_ingest:password@localhost/postgres?sslmode=require&options=x",
    ],
)
def test_reject_invalid_database_urls(url):
    with pytest.raises(ValueError):
        _parse_submission_database_url(url)


def test_shared_classification_requires_all_roles():
    from src.classification import validate_document_metadata

    metadata = {
        "source": "synthetic_shared_test",
        "document_type": "cybersecurity_knowledge",
        "access_scope": "shared",
        "allowed_roles": [
            "soc_analyst",
            "security_engineer",
            "it_operations",
        ],
        "classification_status": "approved",
    }

    assert validate_document_metadata(metadata) is False


def test_role_classification_requires_exact_role():
    from src.classification import validate_document_metadata

    metadata = {
        "source": "synthetic_soc_test",
        "document_type": "role_knowledge",
        "access_scope": "role",
        "allowed_roles": ["soc_analyst", "security_engineer"],
        "classification_status": "approved",
        "section": "soc_analyst",
    }

    assert validate_document_metadata(metadata) is False


def test_valid_role_classification():
    from src.classification import validate_document_metadata

    metadata = {
        "source": "synthetic_soc_test",
        "document_type": "role_knowledge",
        "access_scope": "role",
        "allowed_roles": ["soc_analyst"],
        "classification_status": "approved",
        "section": "soc_analyst",
    }

    assert validate_document_metadata(metadata) is True


def test_shared_document_cannot_have_role_section(monkeypatch):
    from src.config import settings

    monkeypatch.setattr(
        settings,
        "SUPABASE_DB_URL",
        "postgresql://test:test@localhost/postgres?sslmode=require",
    )

    with pytest.raises(ValueError, match="section"):
        submit_document(
            source="shared_test",
            content="Synthetic shared cybersecurity content.",
            document_type="cybersecurity_knowledge",
            access_scope="shared",
            allowed_roles=[
                "soc_analyst",
                "security_engineer",
                "it_operations",
                "super_admin",
            ],
            section="soc_analyst",
            uploader_id=TEST_UPLOADER,
        )


def test_invalid_uploader_is_rejected_before_submission(monkeypatch):
    from src.config import settings

    monkeypatch.setattr(
        settings,
        "SUPABASE_DB_URL",
        "postgresql://test:test@localhost/postgres?sslmode=require",
    )

    with pytest.raises(ValueError, match="Uploader"):
        submit_document(
            source="synthetic_test",
            content="Synthetic cybersecurity content.",
            document_type="role_knowledge",
            access_scope="role",
            allowed_roles=["soc_analyst"],
            section="soc_analyst",
            uploader_id="not-a-uuid",
        )


def test_preprocessed_chunks_preserve_original_pages(monkeypatch):
    class FakeEmbeddingModel:
        def embed_documents(self, texts):
            return [[0.1] * 384 for _ in texts]

    monkeypatch.setattr(
        "src.submission.get_embedding_model",
        lambda: FakeEmbeddingModel(),
    )

    content = "SOC investigation procedure."
    content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()

    documents = [
        Document(
            page_content=content,
            metadata={
                "source": "role.pdf",
                "page_number": 8,
                "chunk_index": 2,
                "content_hash": content_hash,
            },
        )
    ]

    classification = {
        "source": "role.pdf::soc_analyst",
        "document_type": "role_knowledge",
        "access_scope": "role",
        "allowed_roles": ["soc_analyst"],
        "classification_status": "approved",
        "section": "soc_analyst",
    }

    chunks = _prepare_preprocessed_chunks(documents, classification)

    assert len(chunks) == 1
    assert chunks[0]["page_number"] == 8
    assert chunks[0]["chunk_index"] == 2
    assert chunks[0]["metadata"]["original_source"] == "role.pdf"
    assert len(chunks[0]["embedding"]) == 384


def test_preprocessed_chunk_hash_mismatch_is_rejected(monkeypatch):
    class FakeEmbeddingModel:
        def embed_documents(self, texts):
            return [[0.1] * 384 for _ in texts]

    monkeypatch.setattr(
        "src.submission.get_embedding_model",
        lambda: FakeEmbeddingModel(),
    )

    document = Document(
        page_content="Original content",
        metadata={
            "source": "role.pdf",
            "page_number": 8,
            "chunk_index": 0,
            "content_hash": "0" * 64,
        },
    )

    classification = {
        "source": "role.pdf::soc_analyst",
        "document_type": "role_knowledge",
        "access_scope": "role",
        "allowed_roles": ["soc_analyst"],
        "classification_status": "approved",
        "section": "soc_analyst",
    }

    with pytest.raises(ValueError, match="hash"):
        _prepare_preprocessed_chunks([document], classification)


def test_knowledge_groups_match_approved_manifest(monkeypatch):
    from src import knowledge_ingestion

    fake_documents = []

    shared_roles = [
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin",
    ]

    # Generate exactly 37 shared chunks.
    for page in range(1, 11):
        if page == 1:
            chunks_on_page = 3
        elif page == 2:
            chunks_on_page = 2
        else:
            chunks_on_page = 4

        for index in range(chunks_on_page):
            content = f"Shared knowledge {page}-{index}"
            content_hash = hashlib.sha256(
                content.encode("utf-8")
            ).hexdigest()

            fake_documents.append(
                Document(
                    page_content=content,
                    metadata={
                        "source": "shared.pdf",
                        "page_number": page,
                        "chunk_index": index,
                        "content_hash": content_hash,
                        "document_type": "cybersecurity_knowledge",
                        "access_scope": "shared",
                        "allowed_roles": shared_roles,
                        "classification_status": "approved",
                    },
                )
            )

    role_counts = {
        "soc_analyst": 30,
        "security_engineer": 23,
        "it_operations": 19,
        "super_admin": 23,
    }

    role_pages = {
        "soc_analyst": 8,
        "security_engineer": 15,
        "it_operations": 21,
        "super_admin": 26,
    }

    # Generate isolated role-specific chunks.
    for role, count in role_counts.items():
        for index in range(count):
            content = f"{role} knowledge {index}"
            content_hash = hashlib.sha256(
                content.encode("utf-8")
            ).hexdigest()

            fake_documents.append(
                Document(
                    page_content=content,
                    metadata={
                        "source": "roles.pdf",
                        "page_number": role_pages[role],
                        "chunk_index": index,
                        "content_hash": content_hash,
                        "document_type": "role_knowledge",
                        "access_scope": "role",
                        "allowed_roles": [role],
                        "classification_status": "approved",
                        "section": role,
                    },
                )
            )

    monkeypatch.setattr(
        knowledge_ingestion,
        "ingest_documents",
        lambda: fake_documents,
    )

    groups = prepare_knowledge_submissions()

    actual = {
        (
            item["classification"]["access_scope"],
            item["group"],
        ): item["chunk_count"]
        for item in groups
    }

    assert actual == EXPECTED_GROUP_COUNTS
    assert len(groups) == 5


def test_preview_does_not_submit_to_database(monkeypatch):
    from src import knowledge_ingestion

    monkeypatch.setattr(
        knowledge_ingestion,
        "prepare_knowledge_submissions",
        lambda: [
            {
                "source": "shared.pdf",
                "original_source": "shared.pdf",
                "group": "shared",
                "classification": {
                    "access_scope": "shared",
                    "allowed_roles": [
                        "soc_analyst",
                        "security_engineer",
                        "it_operations",
                        "super_admin",
                    ],
                },
                "documents": [
                    Document(
                        page_content="Test",
                        metadata={"page_number": 1},
                    )
                ],
                "chunk_count": 1,
            }
        ],
    )

    preview = preview_knowledge_submissions()

    assert len(preview) == 1
    assert preview[0]["chunk_count"] == 1
    assert preview[0]["page_numbers"] == [1]


def test_submit_knowledge_base_is_disabled_by_default(monkeypatch):
    from src import knowledge_ingestion

    called = False

    def fail_if_called(**_kwargs):
        nonlocal called
        called = True
        return []

    monkeypatch.setattr(
        knowledge_ingestion,
        "submit_preprocessed_groups",
        fail_if_called,
    )

    with pytest.warns(DeprecationWarning):
        with pytest.raises(
            knowledge_ingestion.LegacyIngestionDisabledError,
            match="disabled by default in Phase II",
        ):
            knowledge_ingestion.submit_knowledge_base(TEST_UPLOADER)

    assert called is False


def test_submit_knowledge_base_allows_explicit_legacy_opt_in(monkeypatch):
    from src import knowledge_ingestion

    monkeypatch.setattr(
        knowledge_ingestion,
        "prepare_knowledge_submissions",
        lambda: [{"group": "shared"}],
    )
    recorded = {}

    def fake_submit(*, submissions, uploader_id):
        recorded["submissions"] = submissions
        recorded["uploader_id"] = uploader_id
        return [{"status": "pending"}]

    monkeypatch.setattr(
        knowledge_ingestion,
        "submit_preprocessed_groups",
        fake_submit,
    )

    with pytest.warns(DeprecationWarning):
        result = knowledge_ingestion.submit_knowledge_base(
            TEST_UPLOADER,
            allow_legacy_phase1_pending=True,
        )

    assert result == [{"status": "pending"}]
    assert recorded["uploader_id"] == TEST_UPLOADER