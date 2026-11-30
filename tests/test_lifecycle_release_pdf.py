"""Tests for PDF upload validation, 5-group releases, and Single Super Admin lifecycle."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from src.access_control import can_access_document, filter_authorized_documents
from src.document_lifecycle import (
    DocumentLifecycleError,
    get_release,
    list_releases,
    publish_document,
    publish_release,
    validate_release,
    validate_staged_document,
)
from src.pdf_upload import (
    CANONICAL_GROUPS,
    PdfValidationError,
    prepare_five_group_release_from_combined_pdfs,
    prepare_five_group_release_from_pdfs,
    prepare_single_pdf_submission,
    sanitize_pdf_filename,
    validate_and_extract_pdf_bytes,
)
from src.submission import (
    DuplicateDocumentError,
    check_duplicate_document,
    stage_five_group_release,
    stage_pdf_draft,
)


def make_test_pdf(pages: list[str]) -> bytes:
    """Build a valid minimal multi-page PDF binary with extractable text."""
    objs: list[bytes] = [b"<< /Type /Catalog /Pages 2 0 R >>"]
    page_ids: list[int] = []
    font_id = 3
    next_id = 4
    page_objs: list[tuple[int, bytes]] = []

    for text in pages:
        escaped = (
            text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        )
        stream = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("latin-1")
        content_id = next_id
        page_id = next_id + 1
        next_id += 2
        page_ids.append(page_id)
        page_objs.append(
            (
                content_id,
                b"<< /Length "
                + str(len(stream)).encode("ascii")
                + b" >>\nstream\n"
                + stream
                + b"\nendstream",
            )
        )
        page_objs.append(
            (
                page_id,
                (
                    f"<< /Type /Page /Parent 2 0 R "
                    f"/Resources << /Font << /F1 {font_id} 0 R >> >> "
                    f"/MediaBox [0 0 612 792] /Contents {content_id} 0 R >>"
                ).encode("ascii"),
            )
        )

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objs.append(
        f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode(
            "ascii"
        )
    )
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    for _, body in sorted(page_objs, key=lambda item: item[0]):
        objs.append(body)

    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for idx, body in enumerate(objs, start=1):
        offsets.append(len(buf))
        buf.extend(f"{idx} 0 obj\n".encode("ascii"))
        buf.extend(body)
        buf.extend(b"\nendobj\n")

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for offset in offsets[1:]:
        buf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))

    buf.extend(
        (
            f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


class _StubEmbeddings:
    model_name = "sentence-transformers/all-MiniLM-L6-v2"

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [[0.05] * 384 for _ in texts]


def test_pdf_filename_and_binary_security_checks(monkeypatch):
    valid_pdf = make_test_pdf(["Page one SOC procedures", "Page two triage checklist"])
    parsed = validate_and_extract_pdf_bytes(
        filename="soc_guide.pdf",
        raw_bytes=valid_pdf,
    )
    assert parsed.filename == "soc_guide.pdf"
    assert parsed.page_count == 2
    assert len(parsed.pages) == 2
    assert parsed.pages[0].metadata["page_number"] == 1
    assert parsed.pages[1].metadata["page_number"] == 2
    assert len(parsed.file_sha256) == 64

    for bad_name in ["", "notes.txt", "../evil.pdf", "dir/evil.pdf", "dir\\evil.pdf", "a..pdf"]:
        with pytest.raises(PdfValidationError):
            sanitize_pdf_filename(bad_name)

    with pytest.raises(PdfValidationError, match="empty"):
        validate_and_extract_pdf_bytes(filename="empty.pdf", raw_bytes=b"")

    with pytest.raises(PdfValidationError, match="%PDF-"):
        validate_and_extract_pdf_bytes(filename="fake.pdf", raw_bytes=b"NOT_A_PDF")

    with pytest.raises(PdfValidationError, match="max size"):
        validate_and_extract_pdf_bytes(
            filename="big.pdf",
            raw_bytes=valid_pdf,
            max_bytes=20,
        )

    with pytest.raises(PdfValidationError, match="malformed"):
        validate_and_extract_pdf_bytes(
            filename="corrupt.pdf",
            raw_bytes=b"%PDF-1.4\ncorrupt trailer garbage",
        )

    blank_pdf = make_test_pdf(["   ", ""])
    with pytest.raises(PdfValidationError, match="no extractable text"):
        validate_and_extract_pdf_bytes(filename="blank.pdf", raw_bytes=blank_pdf)

    with pytest.raises(PdfValidationError, match="page limit"):
        validate_and_extract_pdf_bytes(
            filename="many.pdf",
            raw_bytes=valid_pdf,
            max_pages=1,
        )

    fake_encrypted = SimpleNamespace(is_encrypted=True, pages=[])
    monkeypatch.setattr("src.pdf_upload.PdfReader", lambda *_a, **_kw: fake_encrypted)
    with pytest.raises(PdfValidationError, match="encrypted"):
        validate_and_extract_pdf_bytes(filename="locked.pdf", raw_bytes=valid_pdf)


def test_single_pdf_preparation_and_five_group_completeness(monkeypatch):
    monkeypatch.setattr(
        "src.submission.get_embedding_model",
        lambda: _StubEmbeddings(),
    )

    group_pdfs = {
        group_key: (
            f"{group_key}.pdf",
            make_test_pdf([f"Authoritative guidance for {group_key} role."]),
        )
        for group_key in CANONICAL_GROUPS
    }

    single_item = prepare_single_pdf_submission(
        filename="soc.pdf",
        raw_bytes=group_pdfs["soc_analyst"][1],
        group_key="soc_analyst",
    )
    assert single_item["access_scope"] == "role"
    assert single_item["allowed_roles"] == ["soc_analyst"]
    assert single_item["classification"]["section"] == "soc_analyst"
    assert single_item["classification"]["classification_status"] == "approved"
    assert len(single_item["chunks"]) >= 1

    # Incomplete release (missing super_admin) must fail loudly.
    with pytest.raises(PdfValidationError, match="exact canonical groups"):
        prepare_five_group_release_from_pdfs(
            group_files={
                k: v for k, v in group_pdfs.items() if k != "super_admin"
            }
        )

    prepared = prepare_five_group_release_from_pdfs(group_files=group_pdfs)
    assert [item["group_key"] for item in prepared] == list(CANONICAL_GROUPS)


def test_combined_role_pdf_marker_extraction_and_rejection(monkeypatch):
    monkeypatch.setattr(
        "src.submission.get_embedding_model",
        lambda: _StubEmbeddings(),
    )

    shared_bytes = make_test_pdf(["Shared foundational CIA triad policy."])
    role_bytes = make_test_pdf(
        [
            "[ROLE_SECTION_START: soc_analyst]\nSOC alert rule\n[ROLE_SECTION_END: soc_analyst]",
            "[ROLE_SECTION_START: security_engineer]\nCVSS ranking rule\n[ROLE_SECTION_END: security_engineer]",
            "[ROLE_SECTION_START: it_operations]\n3-2-1 backup guideline\n[ROLE_SECTION_END: it_operations]",
            "[ROLE_SECTION_START: super_admin]\nAccount status governance\n[ROLE_SECTION_END: super_admin]",
        ]
    )

    items = prepare_five_group_release_from_combined_pdfs(
        shared_filename="shared.pdf",
        shared_bytes=shared_bytes,
        role_filename="roles.pdf",
        role_bytes=role_bytes,
    )
    assert [item["group_key"] for item in items] == list(CANONICAL_GROUPS)
    assert len({item["file_sha256"] for item in items}) == 5

    # Missing super_admin section must reject combined PDF.
    incomplete_role_pdf = make_test_pdf(
        [
            "[ROLE_SECTION_START: soc_analyst]\nSOC alert rule\n[ROLE_SECTION_END: soc_analyst]",
        ]
    )
    with pytest.raises(PdfValidationError, match="START marker"):
        prepare_five_group_release_from_combined_pdfs(
            shared_filename="shared.pdf",
            shared_bytes=shared_bytes,
            role_filename="incomplete.pdf",
            role_bytes=incomplete_role_pdf,
        )


def test_submission_staging_duplicate_detection_and_atomic_release(monkeypatch):
    monkeypatch.setattr(
        "src.submission.settings.SUPABASE_DB_URL",
        "postgresql://rag_ingest:pw@localhost:5432/kryptrion?sslmode=require",
    )

    executed_calls: list[tuple[str, tuple]] = []

    class FakeCursor:
        def __init__(self, row_factory):
            self._row_factory = row_factory

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def execute(self, sql, params):
            executed_calls.append((sql, params))

        def fetchone(self):
            return (self._row_factory(executed_calls[-1]),)

    class FakeConnection:
        def __init__(self, row_factory):
            self._row_factory = row_factory

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def cursor(self):
            return FakeCursor(self._row_factory)

    monkeypatch.setattr(
        "src.submission.psycopg.connect",
        lambda **_kw: FakeConnection(
            lambda call: (
                {"duplicate": True, "reason": "duplicate_file_sha256"}
                if "check_duplicate_document" in call[0]
                else {"document_id": "11111111-1111-1111-1111-111111111111", "status": "draft"}
            )
        ),
    )

    dup = check_duplicate_document(file_sha256="a" * 64)
    assert dup["duplicate"] is True

    classification = {
        "source": "doc.pdf",
        "document_type": "procedure",
        "access_scope": "role",
        "allowed_roles": ["soc_analyst"],
        "classification_status": "approved",
        "section": "soc_analyst",
    }
    import hashlib

    def _make_valid_chunk(text: str, cls: dict) -> dict:
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return {
            "content": text,
            "page_number": 1,
            "chunk_index": 0,
            "content_hash": digest,
            "embedding": [0.02] * 384,
            "embedding_model": "sentence-transformers/all-MiniLM-L6-v2",
            "metadata": {
                **cls,
                "page": 1,
                "page_number": 1,
                "chunk_index": 0,
                "content_hash": digest,
                "embedding_model": "sentence-transformers/all-MiniLM-L6-v2",
                "embedding_dimensions": 384,
            },
        }

    chunk = _make_valid_chunk("SOC rule text", classification)
    staged = stage_pdf_draft(
        source="doc.pdf",
        document_type="procedure",
        access_scope="role",
        allowed_roles=["soc_analyst"],
        content_hash="c" * 64,
        file_sha256="d" * 64,
        uploader_id="22222222-2222-2222-2222-222222222222",
        classification=classification,
        chunks=[chunk],
    )
    assert staged["status"] == "draft"
    assert "stage_document_draft" in executed_calls[-1][0]

    # UniqueViolation / SQLSTATE 23505 translates cleanly to DuplicateDocumentError.
    class FakeUniqueError(RuntimeError):
        sqlstate = "23505"

    def raise_unique(**_kw):
        raise FakeUniqueError("duplicate key")

    monkeypatch.setattr("src.submission.psycopg.connect", raise_unique)
    with pytest.raises(DuplicateDocumentError):
        stage_pdf_draft(
            source="doc.pdf",
            document_type="procedure",
            access_scope="role",
            allowed_roles=["soc_analyst"],
            content_hash="c" * 64,
            file_sha256="d" * 64,
            uploader_id="22222222-2222-2222-2222-222222222222",
            classification=classification,
            chunks=[chunk],
        )

    # Atomic 5-group release payload builds 5 items cleanly and hits create_release_with_groups once.
    release_items = []
    for idx, group_key in enumerate(CANONICAL_GROUPS):
        cls = (
            {
                "source": f"{group_key}.pdf",
                "document_type": "policy",
                "access_scope": "shared",
                "allowed_roles": sorted(
                    ["soc_analyst", "security_engineer", "it_operations", "super_admin"]
                ),
                "classification_status": "approved",
            }
            if group_key == "shared"
            else {
                "source": f"{group_key}.pdf",
                "document_type": "procedure",
                "access_scope": "role",
                "allowed_roles": [group_key],
                "classification_status": "approved",
                "section": group_key,
            }
        )
        release_items.append(
            {
                "group_key": group_key,
                "source": f"{group_key}.pdf",
                "document_type": cls["document_type"],
                "access_scope": cls["access_scope"],
                "allowed_roles": cls["allowed_roles"],
                "content_hash": f"{idx}" * 64,
                "file_sha256": f"{chr(97 + idx)}" * 64,
                "classification": cls,
                "chunks": [
                    _make_valid_chunk(f"Content for {group_key}", cls)
                ],
            }
        )

    monkeypatch.setattr(
        "src.submission.psycopg.connect",
        lambda **_kw: FakeConnection(
            lambda _call: {
                "release_id": "33333333-3333-3333-3333-333333333333",
                "status": "draft",
                "release_type": "five_group_release",
            }
        ),
    )
    release_res = stage_five_group_release(
        release_name="v2-corpus",
        created_by="22222222-2222-2222-2222-222222222222",
        items=release_items,
    )
    assert release_res["status"] == "draft"
    assert "create_release_with_groups" in executed_calls[-1][0]


def test_single_super_admin_lifecycle_functions_and_dual_control_preserved(
    monkeypatch,
):
    rpc_calls: list[tuple[str, tuple]] = []

    def fake_lifecycle(sql, params=()):
        rpc_calls.append((sql.strip(), params))
        if "admin_list_releases" in sql:
            return [{"release_id": "r1"}]
        return {"status": "ok"}

    monkeypatch.setattr("src.document_lifecycle._call_lifecycle_function", fake_lifecycle)

    actor = "11111111-1111-1111-1111-111111111111"
    doc_id = "22222222-2222-2222-2222-222222222222"
    rel_id = "33333333-3333-3333-3333-333333333333"

    assert validate_staged_document(doc_id, actor, {"pages": 4}) == {"status": "ok"}
    assert "rag.validate_document" in rpc_calls[-1][0]

    assert publish_document(doc_id, actor, "Direct Super Admin release") == {"status": "ok"}
    assert "rag.publish_document" in rpc_calls[-1][0]

    assert validate_release(rel_id, actor) == {"status": "ok"}
    assert "rag.validate_release" in rpc_calls[-1][0]

    assert publish_release(rel_id, actor, "Atomic 5-group cutover") == {"status": "ok"}
    assert "rag.publish_release" in rpc_calls[-1][0]

    assert list_releases() == [{"release_id": "r1"}]
    assert get_release(rel_id) == {"status": "ok"}

    with pytest.raises(ValueError):
        publish_document(doc_id, actor, remarks="x" * 501)

    with pytest.raises(ValueError):
        publish_release("not-a-uuid", actor)

    monkeypatch.setattr(
        "src.document_lifecycle._call_lifecycle_function",
        lambda *_a, **_kw: "bad-string",
    )
    with pytest.raises(DocumentLifecycleError):
        list_releases()

    # Role isolation at retrieval filter time: inactive/archived/superseded chunks stay hidden.
    published_soc_doc = MagicMock(
        metadata={
            "source": "soc.pdf",
            "document_type": "procedure",
            "access_scope": "role",
            "allowed_roles": ["soc_analyst"],
            "classification_status": "approved",
            "section": "soc_analyst",
            "is_active": True,
        }
    )
    archived_soc_doc = MagicMock(
        metadata={
            **published_soc_doc.metadata,
            "is_active": False,
        }
    )
    assert can_access_document("soc_analyst", published_soc_doc.metadata) is True
    assert can_access_document("security_engineer", published_soc_doc.metadata) is False
    assert can_access_document("super_admin", published_soc_doc.metadata) is False
    assert can_access_document("soc_analyst", archived_soc_doc.metadata) is False
    assert filter_authorized_documents(
        [published_soc_doc, archived_soc_doc],
        "soc_analyst",
    ) == [published_soc_doc]


def test_security_review_edge_cases_and_error_translation(monkeypatch):
    import psycopg
    from src.document_lifecycle import (
        LifecycleNotFoundError,
        LifecycleStateError,
        _call_lifecycle_function,
    )

    monkeypatch.setattr(
        "src.submission.settings.SUPABASE_DB_URL",
        "postgresql://rag_ingest:pw@localhost:5432/kryptrion?sslmode=require",
    )
    monkeypatch.setattr(
        "src.submission.get_embedding_model",
        lambda: _StubEmbeddings(),
    )

    # Combined role PDF filename exceeding MAX_SOURCE_LENGTH - max('#role') must raise PdfValidationError.
    shared_bytes = make_test_pdf(["Shared content"])
    role_bytes = make_test_pdf(
        [
            "[ROLE_SECTION_START: soc_analyst]\nSOC rule\n[ROLE_SECTION_END: soc_analyst]",
            "[ROLE_SECTION_START: security_engineer]\nSec rule\n[ROLE_SECTION_END: security_engineer]",
            "[ROLE_SECTION_START: it_operations]\nIT rule\n[ROLE_SECTION_END: it_operations]",
            "[ROLE_SECTION_START: super_admin]\nAdmin rule\n[ROLE_SECTION_END: super_admin]",
        ]
    )
    with pytest.raises(PdfValidationError, match="too long"):
        prepare_five_group_release_from_combined_pdfs(
            shared_filename="shared.pdf",
            shared_bytes=shared_bytes,
            role_filename=("r" * 245) + ".pdf",
            role_bytes=role_bytes,
        )

    # Reject NaN and oversized validation_report before hitting DB.
    with pytest.raises(ValueError, match="finite"):
        validate_staged_document(
            "22222222-2222-2222-2222-222222222222",
            "11111111-1111-1111-1111-111111111111",
            {"score": float("nan")},
        )
    with pytest.raises(ValueError, match="maximum size"):
        validate_staged_document(
            "22222222-2222-2222-2222-222222222222",
            "11111111-1111-1111-1111-111111111111",
            {"blob": "x" * 70000},
        )

    # Duplicate source inside stage_five_group_release fails locally before opening DB.
    cls_shared = {
        "source": "dup.pdf",
        "document_type": "policy",
        "access_scope": "shared",
        "allowed_roles": ["it_operations", "security_engineer", "soc_analyst", "super_admin"],
        "classification_status": "approved",
    }
    cls_role = {
        "source": "dup.pdf",
        "document_type": "procedure",
        "access_scope": "role",
        "allowed_roles": ["soc_analyst"],
        "classification_status": "approved",
        "section": "soc_analyst",
    }
    import hashlib

    dup_items = []
    chunk_digest = hashlib.sha256(b"Valid duplicate source chunk").hexdigest()
    for idx, gk in enumerate(CANONICAL_GROUPS):
        cls = cls_shared if gk == "shared" else {**cls_role, "allowed_roles": [gk], "section": gk}
        dup_items.append(
            {
                "group_key": gk,
                "source": "dup.pdf",
                "document_type": cls["document_type"],
                "access_scope": cls["access_scope"],
                "allowed_roles": cls["allowed_roles"],
                "content_hash": "a" * 64,
                "file_sha256": f"{idx}" * 64,
                "classification": cls,
                "chunks": [
                    {
                        "content": "Valid duplicate source chunk",
                        "page_number": 1,
                        "chunk_index": 0,
                        "content_hash": chunk_digest,
                        "embedding": [0.02] * 384,
                        "embedding_model": "sentence-transformers/all-MiniLM-L6-v2",
                        "metadata": {
                            **cls,
                            "page": 1,
                            "page_number": 1,
                            "chunk_index": 0,
                            "content_hash": chunk_digest,
                            "embedding_model": "sentence-transformers/all-MiniLM-L6-v2",
                            "embedding_dimensions": 384,
                        },
                    }
                ],
            }
        )
    with pytest.raises(ValueError, match="duplicated"):
        stage_five_group_release(
            release_name="dup-rel",
            created_by="11111111-1111-1111-1111-111111111111",
            items=dup_items,
        )

    # Map P0002 -> LifecycleNotFoundError and 22023 -> LifecycleStateError cleanly.
    monkeypatch.setattr(
        "src.document_lifecycle._database_connection_parameters",
        lambda: {"dbname": "x"},
    )

    class _P0002Error(psycopg.Error):
        sqlstate = "P0002"

    class _StateError(psycopg.Error):
        sqlstate = "22023"

    monkeypatch.setattr(
        "src.document_lifecycle.psycopg.connect",
        lambda **_kw: (_ for _ in ()).throw(_P0002Error("Document not found")),
    )
    with pytest.raises(LifecycleNotFoundError):
        _call_lifecycle_function("SELECT 1")

    monkeypatch.setattr(
        "src.document_lifecycle.psycopg.connect",
        lambda **_kw: (_ for _ in ()).throw(_StateError("Only draft documents can be validated")),
    )
    with pytest.raises(LifecycleStateError):
        _call_lifecycle_function("SELECT 1")
