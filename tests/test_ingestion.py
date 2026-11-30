
"""Tests for approved document ingestion and role isolation."""

import hashlib

import pytest
from langchain_core.documents import Document

from src.classification import (
    APPROVED_DOCUMENTS,
    ROLE_SECTION_DOCUMENTS,
    get_role_section_classification,
    validate_document_metadata,
)
from src.config import settings
from src.ingest import (
    _extract_role_pages,
    split_documents,
)
from src.vector_store import SupabaseVectorStore


ALL_ROLES = [
    "soc_analyst",
    "security_engineer",
    "it_operations",
    "super_admin",
]


def make_metadata(
    source="test.pdf",
    page_number=1,
    access_scope="shared",
    allowed_roles=None,
):
    if allowed_roles is None:
        allowed_roles = ALL_ROLES.copy()

    metadata = {
        "source": source,
        "page_number": page_number,
        "document_type": "test_document",
        "access_scope": access_scope,
        "allowed_roles": allowed_roles,
        "classification_status": "approved",
    }

    if access_scope == "role" and len(allowed_roles) == 1:
        metadata["section"] = allowed_roles[0]

    return metadata


def make_chunk(metadata=None, content="Test cybersecurity content."):
    chunk_metadata = make_metadata()

    chunk_metadata.update({
        "chunk_index": 0,
        "content_hash": hashlib.sha256(
            content.encode("utf-8")
        ).hexdigest(),
        "embedding_model": settings.EMBEDDING_MODEL,
        "embedding_dimensions": settings.EMBEDDING_DIMENSIONS,
    })

    if metadata:
        chunk_metadata.update(metadata)

    return Document(
        page_content=content,
        metadata=chunk_metadata,
    )


def make_role_pdf_pages():
    """Create marker-complete pages matching the registered role ranges."""

    filename = "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf"
    pages = [
        Document(
            page_content="Introduction pending classification.",
            metadata={
                "source": filename,
                "page_number": 1,
            },
        )
    ]

    for role, section in ROLE_SECTION_DOCUMENTS[filename].items():
        for page_number in range(
            section["start_page"],
            section["end_page"] + 1,
        ):
            content = f"Knowledge content for {role}, page {page_number}."

            if page_number == section["start_page"]:
                content = (
                    f"[ROLE_SECTION_START: {role}]\n" + content
                )

            if page_number == section["end_page"]:
                content += f"\n[ROLE_SECTION_END: {role}]"

            pages.append(
                Document(
                    page_content=content,
                    metadata={
                        "source": filename,
                        "page_number": page_number,
                    },
                )
            )

    return pages


def test_only_expected_shared_pdf_is_approved():
    assert list(APPROVED_DOCUMENTS) == [
        "Cybersecurity_Knowledge_Base_RAG_V2.pdf"
    ]


def test_role_section_page_classification():
    metadata = get_role_section_classification(
        "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf",
        "soc_analyst",
        8,
    )

    assert metadata["access_scope"] == "role"
    assert metadata["allowed_roles"] == ["soc_analyst"]
    assert metadata["section"] == "soc_analyst"
    assert metadata["classification_status"] == "approved"


def test_role_section_rejects_page_outside_range():
    with pytest.raises(PermissionError):
        get_role_section_classification(
            "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf",
            "soc_analyst",
            15,
        )


def test_role_section_rejects_unknown_role():
    with pytest.raises(ValueError):
        get_role_section_classification(
            "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf",
            "unknown_role",
            8,
        )


def test_role_pdf_extracts_isolated_sections():
    filename = "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf"

    extracted = _extract_role_pages(
        make_role_pdf_pages(),
        filename,
    )

    assert len(extracted) == 24

    for page in extracted:
        role = page.metadata["section"]

        assert page.metadata["access_scope"] == "role"
        assert page.metadata["allowed_roles"] == [role]
        assert page.metadata["classification_status"] == "approved"
        assert "ROLE_SECTION_START" not in page.page_content
        assert "ROLE_SECTION_END" not in page.page_content


def test_role_pdf_excludes_introductory_pages():
    filename = "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf"

    extracted = _extract_role_pages(
        make_role_pdf_pages(),
        filename,
    )

    assert all(
        page.metadata["page_number"] >= 8
        for page in extracted
    )


def test_role_pdf_rejects_missing_marker():
    filename = "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf"
    pages = make_role_pdf_pages()

    pages = [
        page for page in pages
        if page.metadata["page_number"] != 8
    ]

    with pytest.raises(ValueError):
        _extract_role_pages(pages, filename)


def test_role_pdf_rejects_unclosed_section():
    filename = "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf"
    pages = make_role_pdf_pages()

    last_page = pages[-1]
    last_page.page_content = last_page.page_content.replace(
        "[ROLE_SECTION_END: super_admin]",
        "",
    )

    with pytest.raises(ValueError):
        _extract_role_pages(pages, filename)


def test_role_pdf_rejects_nested_section():
    filename = "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf"
    pages = make_role_pdf_pages()

    pages[1].page_content += (
        "\n[ROLE_SECTION_START: security_engineer]"
    )

    with pytest.raises(ValueError):
        _extract_role_pages(pages, filename)


def test_split_documents_creates_required_metadata():
    document = Document(
        page_content="Cybersecurity incident response information. " * 20,
        metadata=make_metadata(),
    )

    chunks = split_documents([document])

    assert chunks

    for chunk in chunks:
        assert chunk.metadata["classification_status"] == "approved"
        assert chunk.metadata["access_scope"] == "shared"
        assert chunk.metadata["page_number"] == 1
        assert chunk.metadata["chunk_index"] >= 0
        assert len(chunk.metadata["content_hash"]) == 64
        assert chunk.metadata["embedding_model"] == settings.EMBEDDING_MODEL
        assert (
            chunk.metadata["embedding_dimensions"]
            == settings.EMBEDDING_DIMENSIONS
        )


def test_chunk_indexes_restart_for_each_page():
    first_page = Document(
        page_content="First page cybersecurity information. " * 20,
        metadata=make_metadata(page_number=1),
    )

    second_page = Document(
        page_content="Second page cybersecurity information. " * 20,
        metadata=make_metadata(page_number=2),
    )

    chunks = split_documents([first_page, second_page])

    first_indexes = [
        c.metadata["chunk_index"]
        for c in chunks
        if c.metadata["page_number"] == 1
    ]
    second_indexes = [
        c.metadata["chunk_index"]
        for c in chunks
        if c.metadata["page_number"] == 2
    ]

    assert first_indexes[0] == 0
    assert second_indexes[0] == 0


def test_chunks_never_cross_role_boundaries():
    soc_page = Document(
        page_content="SOC-only content. " * 20,
        metadata={
            "source": "role.pdf",
            "page_number": 8,
            "document_type": "role_knowledge",
            "access_scope": "role",
            "allowed_roles": ["soc_analyst"],
            "classification_status": "approved",
            "section": "soc_analyst",
        },
    )

    engineer_page = Document(
        page_content="Engineer-only content. " * 20,
        metadata={
            "source": "role.pdf",
            "page_number": 15,
            "document_type": "role_knowledge",
            "access_scope": "role",
            "allowed_roles": ["security_engineer"],
            "classification_status": "approved",
            "section": "security_engineer",
        },
    )

    chunks = split_documents([soc_page, engineer_page])

    assert chunks

    for chunk in chunks:
        assert chunk.metadata["allowed_roles"] == [
            chunk.metadata["section"]
        ]


def test_empty_document_list_is_rejected():
    with pytest.raises(ValueError):
        split_documents([])


def test_valid_shared_chunk_passes_validation():
    chunk = make_chunk()
    metadata = SupabaseVectorStore.validate_chunk(chunk, 0)

    assert metadata["access_scope"] == "shared"


def test_valid_role_specific_chunk_passes_validation():
    chunk = make_chunk({
        "access_scope": "role",
        "allowed_roles": ["soc_analyst"],
        "section": "soc_analyst",
    })

    metadata = SupabaseVectorStore.validate_chunk(chunk, 0)

    assert metadata["allowed_roles"] == ["soc_analyst"]


def test_shared_chunk_missing_role_is_rejected():
    chunk = make_chunk({
        "allowed_roles": ["soc_analyst"],
    })

    with pytest.raises(PermissionError):
        SupabaseVectorStore.validate_chunk(chunk, 0)


def test_role_chunk_with_multiple_roles_is_rejected():
    chunk = make_chunk({
        "access_scope": "role",
        "allowed_roles": ["soc_analyst", "security_engineer"],
        "section": "soc_analyst",
    })

    with pytest.raises(PermissionError):
        SupabaseVectorStore.validate_chunk(chunk, 0)


def test_unapproved_chunk_is_rejected():
    chunk = make_chunk({
        "classification_status": "pending",
    })

    with pytest.raises(PermissionError):
        SupabaseVectorStore.validate_chunk(chunk, 0)


def test_invalid_page_number_is_rejected():
    chunk = make_chunk({"page_number": 0})

    with pytest.raises(ValueError):
        SupabaseVectorStore.validate_chunk(chunk, 0)


def test_invalid_content_hash_is_rejected():
    chunk = make_chunk({"content_hash": "invalid"})

    with pytest.raises(ValueError):
        SupabaseVectorStore.validate_chunk(chunk, 0)


def test_wrong_embedding_model_is_rejected():
    chunk = make_chunk({"embedding_model": "incorrect-model"})

    with pytest.raises(ValueError):
        SupabaseVectorStore.validate_chunk(chunk, 0)


def test_wrong_embedding_dimensions_are_rejected():
    chunk = make_chunk({"embedding_dimensions": 768})

    with pytest.raises(ValueError):
        SupabaseVectorStore.validate_chunk(chunk, 0)
